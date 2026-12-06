//! Shop sessions: one yamux CLIENT connection per shop, owned by one driver task, plus the hub that maps names to them.
use super::{metrics::Metrics, wsio::Shared};
use std::{
    collections::{HashMap, VecDeque},
    future::poll_fn,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, RwLock,
    },
    task::Poll,
    time::{Duration, Instant},
};
use tokio::sync::{mpsc, oneshot, Notify, Semaphore};

/// Limits per shop and per node (API.md 3a, relay.go constants). All overridable for tests.
#[derive(Clone, Debug)]
pub struct Limits {
    pub req_body: u64,
    pub resp_body: u64,
    pub streams: usize,
    pub per_minute: u32,
    pub ip_per_minute: u32,
    pub request_time: Duration,
    pub max_held: usize,
    pub hold: Duration,
    pub dropped_window: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            req_body: 1 << 20,
            resp_body: 10 << 20,
            streams: 64,
            per_minute: 3000,
            ip_per_minute: 300,
            request_time: Duration::from_secs(30),
            max_held: 256,
            hold: Duration::from_secs(15),
            dropped_window: Duration::from_secs(120),
        }
    }
}

pub enum Cmd {
    Open(oneshot::Sender<Result<yamux::Stream, OpenError>>),
    /// poll_close: yamux sends GoAway and the websocket closes.
    Close,
}

#[derive(Debug)]
pub enum OpenError {
    Closed,
    Failed,
}

pub struct Session {
    pub id: u64,
    pub name: Arc<str>,
    /// "<name>.<zone>", the Host / X-Forwarded-Host the shop is shown.
    pub host: http::HeaderValue,
    cmd: mpsc::UnboundedSender<Cmd>,
    /// One permit per visitor request in flight (64). The permit lives until the stream is gone, not just until the
    /// response head is written, so the 65th concurrent request is refused for real.
    pub slots: Arc<Semaphore>,
    pub shared: Arc<Shared>,
    /// Cancelled when the session ends or is closed. yamux does not wake the readers of streams that are still open after a
    /// graceful close, so tunnel streams are wrapped in tunnel::Guarded and fail on this instead of hanging.
    pub gone: tokio_util::sync::CancellationToken,
    refusing: std::sync::atomic::AtomicBool,
    window: Mutex<(u64, u32)>,
    per_minute: u32,
    max_slots: usize,
}

fn minute_now() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() / 60).unwrap_or(0) }

impl Session {
    pub fn new(name: Arc<str>, zone: &str, cmd: mpsc::UnboundedSender<Cmd>, shared: Arc<Shared>, limits: &Limits) -> Arc<Session> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Arc::new(Session {
            id: NEXT.fetch_add(1, Ordering::Relaxed),
            host: http::HeaderValue::from_str(&format!("{name}.{zone}")).expect("validated name and zone"),
            name,
            cmd,
            slots: Arc::new(Semaphore::new(limits.streams)),
            shared,
            gone: Default::default(),
            refusing: Default::default(),
            window: Mutex::new((0, 0)),
            per_minute: limits.per_minute,
            max_slots: limits.streams,
        })
    }

    /// Fixed one-minute window, like the Go relay.
    pub fn allow(&self) -> bool {
        let m = minute_now();
        let mut w = self.window.lock().unwrap();
        if w.0 != m { *w = (m, 0); }
        w.1 += 1;
        w.1 <= self.per_minute
    }

    /// Takes new requests. False once the shop sent GoAway, the relay started draining, or the driver is gone.
    pub fn usable(&self) -> bool { !self.shared.is_draining() && !self.refusing.load(Ordering::Acquire) && !self.cmd.is_closed() }
    pub fn stop_new(&self) { self.refusing.store(true, Ordering::Release); }
    pub fn in_flight(&self) -> usize { self.max_slots - self.slots.available_permits() }

    pub async fn open(&self) -> Result<yamux::Stream, OpenError> {
        let (tx, rx) = oneshot::channel();
        self.cmd.send(Cmd::Open(tx)).map_err(|_| OpenError::Closed)?;
        rx.await.unwrap_or(Err(OpenError::Closed))
    }

    /// Close now (replace-on-reconnect, key revoked, shutdown after the drain).
    /// The session takes no new requests from this moment: the driver stops reading Open commands once it is closing, so a
    /// request queued behind Close would wait for its 10 s open timeout.
    pub fn close(&self) { self.stop_new(); self.kill_streams(); let _ = self.cmd.send(Cmd::Close); }
    /// Fail the guarded (tunnel) streams still in flight now: revoke, replace, shutdown after the drain.
    pub fn kill_streams(&self) { self.gone.cancel(); }

    /// Drain: no new requests, wait up to `grace` for the ones in flight, then GoAway + close.
    pub async fn drain(&self, grace: Duration) {
        self.stop_new();
        let _ = tokio::time::timeout(grace, self.slots.acquire_many(self.max_slots as u32)).await;
        self.close();
    }
}

pub enum Lookup {
    Live(Arc<Session>),
    /// A session exists but is draining (shop sent GoAway): a new one is expected soon.
    Draining,
    None,
}

#[derive(Default)]
struct IpWindow {
    minute: u64,
    counts: HashMap<IpAddr, u32>,
}

pub struct Hub {
    map: RwLock<HashMap<Arc<str>, Arc<Session>>>,
    dropped: Mutex<HashMap<Arc<str>, Instant>>,
    wake: Notify,
    held: Semaphore,
    ip: Mutex<IpWindow>,
    pub limits: Limits,
    pub metrics: Arc<Metrics>,
}

impl Hub {
    pub fn new(limits: Limits, metrics: Arc<Metrics>) -> Arc<Hub> {
        Arc::new(Hub { map: Default::default(), dropped: Default::default(), wake: Notify::new(), held: Semaphore::new(limits.max_held), ip: Default::default(), limits, metrics })
    }

    pub fn lookup(&self, name: &str) -> Lookup {
        match self.map.read().unwrap().get(name) {
            Some(s) if s.usable() => Lookup::Live(s.clone()),
            Some(_) => Lookup::Draining,
            None => Lookup::None,
        }
    }

    /// Register `s`; the session it replaces (if any) is closed here: the newer connection wins.
    pub fn insert(&self, s: Arc<Session>) {
        let old = self.map.write().unwrap().insert(s.name.clone(), s);
        if let Some(old) = old {
            self.metrics.replaced_total.fetch_add(1, Ordering::Relaxed);
            old.close();
        }
        self.wake.notify_waiters();
    }

    /// Remove `s`, but only if it is still the registered one (a replaced session must not evict its successor).
    pub fn remove(&self, s: &Arc<Session>) {
        let mut m = self.map.write().unwrap();
        if m.get(&s.name).is_some_and(|cur| cur.id == s.id) {
            m.remove(&s.name);
            drop(m);
            let mut d = self.dropped.lock().unwrap();
            let win = self.limits.dropped_window;
            if d.len() > 1024 { d.retain(|_, t| t.elapsed() < win); }
            d.insert(s.name.clone(), Instant::now());
        }
    }

    pub fn recently_dropped(&self, name: &str) -> bool {
        self.dropped.lock().unwrap().get(name).is_some_and(|t| t.elapsed() < self.limits.dropped_window)
    }

    /// Sessions currently registered.
    pub fn sessions(&self) -> Vec<Arc<Session>> { self.map.read().unwrap().values().cloned().collect() }

    /// Fixed one-minute window per visitor address, node-wide (relay.go ipAllow).
    pub fn ip_allow(&self, ip: IpAddr) -> bool {
        let m = minute_now();
        let mut w = self.ip.lock().unwrap();
        if w.minute != m { w.minute = m; w.counts.clear(); }
        let c = w.counts.entry(ip).or_insert(0);
        *c += 1;
        *c <= self.limits.ip_per_minute
    }

    /// Wait up to the hold time for `name` to (re)connect. Only call for a shop that dropped recently; None when
    /// the node-wide cap on held requests is reached or the time ran out.
    pub async fn hold_for(&self, name: &str) -> Option<Arc<Session>> {
        let _slot = self.held.try_acquire().ok()?;
        self.metrics.holds_total.fetch_add(1, Ordering::Relaxed);
        self.metrics.held.fetch_add(1, Ordering::Relaxed);
        struct Dec<'a>(&'a Metrics);
        impl Drop for Dec<'_> { fn drop(&mut self) { self.0.held.fetch_sub(1, Ordering::Relaxed); } }
        let _dec = Dec(&self.metrics);
        let deadline = tokio::time::Instant::now() + self.limits.hold;
        loop {
            let notified = self.wake.notified();
            tokio::pin!(notified);
            notified.as_mut().enable(); // before the check, so a connect in between is not missed
            if let Lookup::Live(s) = self.lookup(name) { return Some(s); }
            if tokio::time::timeout_at(deadline, notified).await.is_err() { return None; }
        }
    }
}

/// Own the yamux connection until it ends. Opens are served in order; every stream the shop opens is dropped at once
/// (the shop never opens streams to us; this is hashicorp's accept-and-close, so it cannot hold window memory).
pub async fn drive<T>(mut conn: yamux::Connection<T>, mut rx: mpsc::UnboundedReceiver<Cmd>) -> Result<(), yamux::ConnectionError>
where
    T: futures_util::io::AsyncRead + futures_util::io::AsyncWrite + Unpin,
{
    let mut pending: VecDeque<oneshot::Sender<Result<yamux::Stream, OpenError>>> = VecDeque::new();
    let mut closing = false;
    let r = poll_fn(|cx| {
        if !closing {
            loop {
                match rx.poll_recv(cx) {
                    Poll::Ready(Some(Cmd::Open(tx))) => pending.push_back(tx),
                    Poll::Ready(Some(Cmd::Close)) | Poll::Ready(None) => { closing = true; break; }
                    Poll::Pending => break,
                }
            }
        }
        if closing {
            for tx in pending.drain(..) { let _ = tx.send(Err(OpenError::Closed)); }
            return match conn.poll_close(cx) { Poll::Ready(r) => Poll::Ready(r), Poll::Pending => Poll::Pending };
        }
        while let Some(tx) = pending.front() {
            if tx.is_closed() { pending.pop_front(); continue; }
            match conn.poll_new_outbound(cx) {
                Poll::Ready(Ok(stream)) => { let tx = pending.pop_front().unwrap(); let _ = tx.send(Ok(stream)); }
                Poll::Ready(Err(e)) => {
                    for tx in pending.drain(..) { let _ = tx.send(Err(OpenError::Failed)); }
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => break,
            }
        }
        loop {
            match conn.poll_next_inbound(cx) {
                Poll::Ready(Some(Ok(stream))) => drop(stream),
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
                Poll::Ready(None) => return Poll::Ready(Ok(())),
                Poll::Pending => return Poll::Pending,
            }
        }
    })
    .await;
    for tx in pending.drain(..) { let _ = tx.send(Err(OpenError::Closed)); }
    r
}
