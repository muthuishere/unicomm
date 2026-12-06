//! unicomm quic: raw QUIC streams/datagrams and WebTransport, with the same post-quantum TLS policy as the HTTP/3 code.
//!   unicomm quic listen quic://0.0.0.0:4433 --echo           raw QUIC listener (ALPN unicomm/1), echo every stream and datagram
//!   unicomm quic send quic://host:4433 -d hello              one bidirectional stream, prints the reply
//!   unicomm quic send quic://host:4433 -f file --streams 8   8 concurrent streams carrying the same payload
//!   unicomm quic send quic://host:4433 -d hi --datagram      one unreliable datagram (needs a listener with --echo to answer)
//!   unicomm quic ping quic://host:4433 [-c N]                handshake time + stream round-trip times
//!   unicomm quic wt listen webtransport://0.0.0.0:4433 --echo    WebTransport session listener (ALPN h3, extended CONNECT)
//!   unicomm quic wt send webtransport://host:4433/path -d hi [--streams N] [--datagram]
//! Flags: --policy hybrid|pq-required|classical (default hybrid; cnsa2 is NOT supported over QUIC, see below)
//!        --cacert f (trust extra CA; default certs/ca.pem if present) · --alpn x (raw QUIC only, default unicomm/1)
//!        --cert f --key f (listener identity; default: the local dev CA in --cert-dir, default ./certs)
//!        --idle SECS (idle timeout, default 30) · --max-stream BYTES (per-stream cap, default 16 MiB) · --streams N (1..=256)
//! Prints "* quic key_exchange=... post_quantum=... policy=... alpn=..." to stderr (like unicomm curl --http3).
//! Close codes: 0 ok (client done) · 1 protocol error · 2 stream too large (stream reset) · 3 server shutdown.
//! Limits: at most 256 concurrent bidirectional streams, no unidirectional streams on raw QUIC, datagrams are bounded by the
//! path MTU (quinn max_datagram_size), a stream is buffered in memory up to --max-stream.
//! cnsa2: not supported over QUIC. rustls QUIC needs AES-128-GCM to be negotiable and CNSA 2.0 is AES-256 only.
//! WebTransport: see docs/guides/quic-webtransport.md for what is and is not verified (no browser/Go interop check).
use crate::{client_tls, is_pq, quic_client, quic_conn_group, quic_initial_suite, server, Kx, Policy};
use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

pub const DEFAULT_ALPN: &str = "unicomm/1";
pub const DEFAULT_PORT: u16 = 4433;
pub const MAX_STREAM: usize = 16 << 20;
pub const MAX_STREAMS: usize = 256;
pub const DEFAULT_IDLE: Duration = Duration::from_secs(30);
pub const DATAGRAM_TIMEOUT: Duration = Duration::from_secs(3);
/// Application close / reset codes used by this module.
pub mod close_code { pub const OK: u32 = 0; pub const PROTOCOL: u32 = 1; pub const TOO_LARGE: u32 = 2; pub const SHUTDOWN: u32 = 3; }

fn quic_kx(p: Policy) -> Result<Kx> {
    if p == Policy::Cnsa2 {
        bail!("policy cnsa2 is not supported over QUIC: rustls QUIC requires AES-128-GCM to be negotiable, CNSA 2.0 is AES-256 only (use TCP: unicomm curl / unicomm net)");
    }
    Ok(p.kx())
}

fn transport(idle: Duration, uni: bool, keepalive: bool) -> Result<Arc<quinn::TransportConfig>> {
    let mut t = quinn::TransportConfig::default();
    t.max_idle_timeout(Some(idle.try_into().map_err(|e| anyhow!("bad idle timeout: {e}"))?));
    t.max_concurrent_bidi_streams((MAX_STREAMS as u32).into());
    if !uni { t.max_concurrent_uni_streams(0u32.into()); }
    t.datagram_receive_buffer_size(Some(1 << 20));
    if keepalive { t.keep_alive_interval(Some(idle / 3)); }
    Ok(Arc::new(t))
}

fn quinn_server(kx: Kx, alpn: &[&[u8]], ck: Option<(&str, &str)>, idle: Duration, uni: bool) -> Result<quinn::ServerConfig> {
    let tls = server::server_config_with(kx, alpn, ck)?;
    let mut c = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::with_initial(Arc::new(tls), quic_initial_suite())?));
    c.transport_config(transport(idle, uni, false)?);
    Ok(c)
}

fn quinn_client(kx: Kx, cacert: Option<&str>, alpn: &[u8], idle: Duration, uni: bool) -> Result<quinn::ClientConfig> {
    let mut c = quic_client(client_tls(kx, cacert, true, &[alpn])?)?;
    c.transport_config(transport(idle, uni, true)?);
    Ok(c)
}

fn default_ca(cacert: &Option<String>) -> Option<String> {
    cacert.clone().or_else(|| std::path::Path::new("certs/ca.pem").exists().then(|| "certs/ca.pem".to_string()))
}

fn explain(e: &dyn std::fmt::Display, what: &str) -> anyhow::Error {
    let s = e.to_string();
    let l = s.to_ascii_lowercase();
    if l.contains("application protocol") || l.contains("no_application_protocol") || l.contains("0x178") || l.contains("error 120") || l.contains("known protocol") || l.contains("alpn") {
        anyhow!("{what}: ALPN mismatch, the peer does not speak this application protocol ({s})")
    } else if l.contains("nokxgroupsincommon") || l.contains("no kx group") || l.contains("handshake failure") {
        anyhow!("{what}: no key-exchange group in common, the policy refused the peer ({s})")
    } else { anyhow!("{what}: {s}") }
}

// ------------------------------------------------------------------ URLs

pub struct Target { pub scheme: String, pub host: String, pub port: u16, pub path: String }

pub fn parse_target(s: &str) -> Result<Target> {
    let (scheme, rest) = s.split_once("://").map(|(a, b)| (a.to_ascii_lowercase(), b)).unwrap_or(("quic".into(), s));
    let (auth, path) = match rest.find('/') { Some(i) => (&rest[..i], rest[i..].to_string()), None => (rest, "/".to_string()) };
    let (host, port) = if let Some(r) = auth.strip_prefix('[') {
        let (h, p) = r.split_once(']').ok_or(anyhow!("bad IPv6 host in {s}"))?;
        (h.to_string(), p.strip_prefix(':').map(|p| p.parse::<u16>()).transpose().context("bad port")?)
    } else if let Some((h, p)) = auth.rsplit_once(':') { (h.to_string(), Some(p.parse::<u16>().context("bad port")?)) } else { (auth.to_string(), None) };
    if host.is_empty() { bail!("missing host in {s}") }
    Ok(Target { scheme, host, port: port.unwrap_or(DEFAULT_PORT), path })
}

async fn resolve(host: &str, port: u16) -> Result<SocketAddr> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((host, port)).await.with_context(|| format!("cannot resolve {host}"))?.collect();
    // QUIC has no happy-eyeballs here: prefer IPv4 (localhost listeners bind 127.0.0.1).
    addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()).copied().ok_or(anyhow!("no address for {host}"))
}

// ------------------------------------------------------------------ listener

#[derive(Clone)]
pub struct ListenOpts {
    pub addr: SocketAddr, pub policy: Policy, pub alpn: String, pub echo: bool, pub cert_key: Option<(String, String)>,
    pub idle: Duration, pub max_stream: usize, pub webtransport: bool,
}
impl ListenOpts {
    pub fn new(addr: SocketAddr) -> Self {
        Self { addr, policy: Policy::DEFAULT, alpn: DEFAULT_ALPN.into(), echo: false, cert_key: None, idle: DEFAULT_IDLE, max_stream: MAX_STREAM, webtransport: false }
    }
}

#[derive(Default)]
pub struct Stats { pub accepted: AtomicU64, pub refused: AtomicU64, pub streams: AtomicU64, pub datagrams: AtomicU64 }

pub struct Listener { pub addr: SocketAddr, pub stats: Arc<Stats>, stop: Arc<Notify>, task: Option<JoinHandle<()>> }
impl Listener {
    /// Closes the endpoint with close code 3 and waits (bounded) for it to drain.
    pub async fn shutdown(mut self) {
        self.stop.notify_one();
        if let Some(t) = self.task.take() { let _ = tokio::time::timeout(Duration::from_secs(3), t).await; }
    }
    pub async fn wait(&mut self) { if let Some(t) = self.task.as_mut() { let _ = t.await; } }
}
impl Drop for Listener { fn drop(&mut self) { if let Some(t) = &self.task { t.abort(); } } }

pub fn start_listener(o: ListenOpts) -> Result<Listener> {
    let kx = quic_kx(o.policy)?;
    let stats = Arc::new(Stats::default());
    let stop = Arc::new(Notify::new());
    let o = Arc::new(o);
    let ck = o.cert_key.as_ref().map(|(c, k)| (c.as_str(), k.as_str()));
    let (addr, task) = if o.webtransport {
        let qc = quinn_server(kx, &[b"h3"], ck, o.idle, true)?;
        let cfg = wtransport::ServerConfig::builder().with_bind_address(o.addr).build_with_quic_config(qc);
        let ep = wtransport::Endpoint::server(cfg).map_err(|e| anyhow!("bind udp {}: {e}", o.addr))?;
        (ep.local_addr()?, tokio::spawn(wt_accept(ep, o.clone(), stats.clone(), stop.clone(), kx)))
    } else {
        let qc = quinn_server(kx, &[o.alpn.as_bytes()], ck, o.idle, false)?;
        let ep = quinn::Endpoint::server(qc, o.addr).map_err(|e| anyhow!("bind udp {}: {e}", o.addr))?;
        (ep.local_addr()?, tokio::spawn(raw_accept(ep, o.clone(), stats.clone(), stop.clone(), kx)))
    };
    Ok(Listener { addr, stats, stop, task: Some(task) })
}

fn announce(proto: &str, peer: SocketAddr, group: &str, o: &ListenOpts) {
    eprintln!("* {proto} peer={peer} key_exchange={group} post_quantum={} policy={}", is_pq(group), o.policy.name());
}

async fn raw_accept(ep: quinn::Endpoint, o: Arc<ListenOpts>, st: Arc<Stats>, stop: Arc<Notify>, kx: Kx) {
    loop {
        tokio::select! {
            _ = stop.notified() => { ep.close(close_code::SHUTDOWN.into(), b"server shutdown"); let _ = tokio::time::timeout(Duration::from_secs(2), ep.wait_idle()).await; return }
            inc = ep.accept() => {
                let Some(inc) = inc else { return };
                let (o, st) = (o.clone(), st.clone());
                tokio::spawn(async move {
                    let peer = inc.remote_address();
                    match inc.await {
                        Ok(conn) => { st.accepted.fetch_add(1, Ordering::Relaxed); announce("quic", peer, &quic_conn_group(&conn, kx), &o); raw_conn(conn, o, st).await }
                        Err(e) => { st.refused.fetch_add(1, Ordering::Relaxed); eprintln!("* quic refused peer={peer} policy={} error={e}", o.policy.name()) }
                    }
                });
            }
        }
    }
}

async fn raw_conn(conn: quinn::Connection, o: Arc<ListenOpts>, st: Arc<Stats>) {
    loop {
        tokio::select! {
            s = conn.accept_bi() => match s {
                Ok((tx, rx)) => { st.streams.fetch_add(1, Ordering::Relaxed); let o = o.clone(); tokio::spawn(raw_stream(tx, rx, o)); }
                Err(_) => return,
            },
            d = conn.read_datagram() => match d {
                Ok(d) => { st.datagrams.fetch_add(1, Ordering::Relaxed); if o.echo { let _ = conn.send_datagram(d); } }
                Err(_) => return,
            },
        }
    }
}

async fn raw_stream(mut tx: quinn::SendStream, mut rx: quinn::RecvStream, o: Arc<ListenOpts>) {
    match rx.read_to_end(o.max_stream).await {
        Ok(data) => {
            let reply = if o.echo { data } else { format!("received {} bytes\n", data.len()).into_bytes() };
            if tx.write_all(&reply).await.is_ok() { let _ = tx.finish(); }
        }
        Err(quinn::ReadToEndError::TooLong) => { let _ = rx.stop(close_code::TOO_LARGE.into()); let _ = tx.reset(close_code::TOO_LARGE.into()); }
        Err(_) => {}
    }
}

async fn wt_accept(ep: wtransport::Endpoint<wtransport::endpoint::endpoint_side::Server>, o: Arc<ListenOpts>, st: Arc<Stats>, stop: Arc<Notify>, kx: Kx) {
    loop {
        tokio::select! {
            _ = stop.notified() => { ep.close(wtransport::VarInt::from_u32(close_code::SHUTDOWN), b"server shutdown"); let _ = tokio::time::timeout(Duration::from_secs(2), ep.wait_idle()).await; return }
            inc = ep.accept() => {
                let (o, st) = (o.clone(), st.clone());
                tokio::spawn(async move {
                    let peer = inc.remote_address();
                    let res: Result<wtransport::Connection> = async { let req = inc.await?; Ok(req.accept().await?) }.await;
                    let conn = match res {
                        Ok(c) => c,
                        Err(e) => { st.refused.fetch_add(1, Ordering::Relaxed); eprintln!("* webtransport refused peer={peer} policy={} error={e}", o.policy.name()); return }
                    };
                    st.accepted.fetch_add(1, Ordering::Relaxed);
                    announce("webtransport", peer, &quic_conn_group(conn.quic_connection(), kx), &o);
                    wt_conn(conn, o, st).await
                });
            }
        }
    }
}

async fn wt_conn(conn: wtransport::Connection, o: Arc<ListenOpts>, st: Arc<Stats>) {
    loop {
        tokio::select! {
            s = conn.accept_bi() => match s {
                Ok((tx, rx)) => { st.streams.fetch_add(1, Ordering::Relaxed); tokio::spawn(wt_stream(tx, rx, o.clone())); }
                Err(_) => return,
            },
            d = conn.receive_datagram() => match d {
                Ok(d) => { st.datagrams.fetch_add(1, Ordering::Relaxed); if o.echo { let _ = conn.send_datagram(d.payload()); } }
                Err(_) => return,
            },
        }
    }
}

async fn wt_stream(mut tx: wtransport::SendStream, mut rx: wtransport::RecvStream, o: Arc<ListenOpts>) {
    let mut data = Vec::new();
    let mut buf = vec![0u8; 16 << 10];
    loop {
        match rx.read(&mut buf).await {
            Ok(Some(n)) => {
                data.extend_from_slice(&buf[..n]);
                if data.len() > o.max_stream { rx.stop(close_code::TOO_LARGE.into()); let _ = tx.reset(close_code::TOO_LARGE.into()); return }
            }
            Ok(None) => break,
            Err(_) => return,
        }
    }
    let reply = if o.echo { data } else { format!("received {} bytes\n", data.len()).into_bytes() };
    if tx.write_all(&reply).await.is_ok() { let _ = tx.finish().await; }
}

// ------------------------------------------------------------------ client

#[derive(Clone)]
pub struct ClientOpts { pub host: String, pub port: u16, pub path: String, pub policy: Policy, pub alpn: String, pub cacert: Option<String>, pub idle: Duration, pub max_stream: usize }
impl ClientOpts {
    pub fn new(host: &str, port: u16) -> Self {
        Self { host: host.into(), port, path: "/".into(), policy: Policy::DEFAULT, alpn: DEFAULT_ALPN.into(), cacert: None, idle: DEFAULT_IDLE, max_stream: MAX_STREAM }
    }
}

pub struct Session { pub endpoint: quinn::Endpoint, pub conn: quinn::Connection, pub group: String, pub post_quantum: bool, pub policy: Policy, pub alpn: String, pub handshake: Duration }
impl Session {
    pub fn report(&self) -> String { report(&self.group, self.post_quantum, self.policy, &self.alpn, "quic") }
    /// Graceful close with code 0, bounded wait for the peer's ack.
    pub async fn close(self) {
        self.conn.close(close_code::OK.into(), b"done");
        let _ = tokio::time::timeout(Duration::from_secs(2), self.endpoint.wait_idle()).await;
    }
}

fn report(group: &str, pq: bool, policy: Policy, alpn: &str, proto: &str) -> String {
    format!("* {proto} key_exchange={group} post_quantum={pq} policy={} alpn={alpn}", policy.name())
}

fn check_policy(policy: Policy, group: &str) -> Result<bool> {
    let pq = is_pq(group);
    if policy.requires_pq() && !pq { bail!("PQ_REQUIRED: negotiated {group}, not post-quantum, refusing under policy {}", policy.name()) }
    Ok(pq)
}

pub async fn connect(o: &ClientOpts) -> Result<Session> {
    let kx = quic_kx(o.policy)?;
    let addr = resolve(&o.host, o.port).await?;
    let mut ep = quinn::Endpoint::client(if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse()?)?;
    ep.set_default_client_config(quinn_client(kx, default_ca(&o.cacert).as_deref(), o.alpn.as_bytes(), o.idle, false)?);
    let t0 = Instant::now();
    let name = o.host.trim_matches(|c| c == '[' || c == ']');
    let conn = tokio::time::timeout(Duration::from_secs(10), ep.connect(addr, name)?).await
        .map_err(|_| anyhow!("quic connect to {addr}: timed out"))?.map_err(|e| explain(&e, "quic handshake failed"))?;
    let group = quic_conn_group(&conn, kx);
    let post_quantum = match check_policy(o.policy, &group) { Ok(p) => p, Err(e) => { conn.close(close_code::PROTOCOL.into(), b"policy"); return Err(e) } };
    Ok(Session { endpoint: ep, conn, group, post_quantum, policy: o.policy, alpn: o.alpn.clone(), handshake: t0.elapsed() })
}

/// Opens one bidirectional stream per payload, all concurrently, and returns the replies in payload order.
pub async fn exchange(conn: &quinn::Connection, payloads: Vec<Vec<u8>>, max: usize) -> Result<Vec<Vec<u8>>> {
    if payloads.is_empty() || payloads.len() > MAX_STREAMS { bail!("streams must be 1..={MAX_STREAMS}") }
    let mut set = tokio::task::JoinSet::new();
    for (i, p) in payloads.into_iter().enumerate() {
        if p.len() > max { bail!("payload of {} bytes exceeds --max-stream {max}", p.len()) }
        let conn = conn.clone();
        set.spawn(async move {
            let r: Result<Vec<u8>> = async {
                let (mut tx, mut rx) = conn.open_bi().await?;
                tx.write_all(&p).await?;
                tx.finish()?;
                rx.read_to_end(max).await.map_err(|e| match e {
                    quinn::ReadToEndError::Read(quinn::ReadError::Reset(c)) => anyhow!("stream reset by peer with code {c} ({})", if c.into_inner() == close_code::TOO_LARGE as u64 { "too large" } else { "see close_code" }),
                    e => anyhow!("{e}"),
                })
            }.await;
            (i, r)
        });
    }
    let mut out = vec![Vec::new(); set.len()];
    while let Some(j) = set.join_next().await { let (i, r) = j?; out[i] = r.with_context(|| format!("stream {i}"))?; }
    Ok(out)
}

/// Sends one datagram and waits (bounded) for the reply. Needs an echoing peer.
pub async fn datagram_roundtrip(conn: &quinn::Connection, payload: Vec<u8>) -> Result<Vec<u8>> {
    let max = conn.max_datagram_size().ok_or(anyhow!("peer does not support datagrams"))?;
    if payload.len() > max { bail!("datagram of {} bytes exceeds the path limit of {max} bytes", payload.len()) }
    conn.send_datagram(Bytes::from(payload))?;
    let d = tokio::time::timeout(DATAGRAM_TIMEOUT, conn.read_datagram()).await.map_err(|_| anyhow!("no datagram reply within {DATAGRAM_TIMEOUT:?} (is the listener running with --echo?)"))??;
    Ok(d.to_vec())
}

pub struct WtSession { pub endpoint: wtransport::Endpoint<wtransport::endpoint::endpoint_side::Client>, pub conn: wtransport::Connection, pub group: String, pub post_quantum: bool, pub policy: Policy, pub handshake: Duration }
impl WtSession {
    pub fn report(&self) -> String { report(&self.group, self.post_quantum, self.policy, "h3", "webtransport") }
    pub async fn close(self) {
        self.conn.close(wtransport::VarInt::from_u32(close_code::OK), b"done");
        let _ = tokio::time::timeout(Duration::from_secs(2), self.endpoint.wait_idle()).await;
    }
}

pub async fn wt_connect(o: &ClientOpts) -> Result<WtSession> {
    let kx = quic_kx(o.policy)?;
    let qc = quinn_client(kx, default_ca(&o.cacert).as_deref(), b"h3", o.idle, true)?;
    let cfg = wtransport::ClientConfig::builder().with_bind_default().build_with_quic_config(qc);
    let ep = wtransport::Endpoint::client(cfg)?;
    let host = if o.host.contains(':') { format!("[{}]", o.host.trim_matches(|c| c == '[' || c == ']')) } else { o.host.clone() };
    let url = format!("https://{host}:{}{}", o.port, o.path);
    let t0 = Instant::now();
    let conn = tokio::time::timeout(Duration::from_secs(10), ep.connect(url.as_str())).await
        .map_err(|_| anyhow!("webtransport connect to {url}: timed out"))?.map_err(|e| explain(&e, "webtransport handshake failed"))?;
    let group = quic_conn_group(conn.quic_connection(), kx);
    let post_quantum = match check_policy(o.policy, &group) { Ok(p) => p, Err(e) => { conn.close(wtransport::VarInt::from_u32(close_code::PROTOCOL), b"policy"); return Err(e) } };
    Ok(WtSession { endpoint: ep, conn, group, post_quantum, policy: o.policy, handshake: t0.elapsed() })
}

pub async fn wt_exchange(conn: &wtransport::Connection, payloads: Vec<Vec<u8>>, max: usize) -> Result<Vec<Vec<u8>>> {
    if payloads.is_empty() || payloads.len() > MAX_STREAMS { bail!("streams must be 1..={MAX_STREAMS}") }
    let mut set = tokio::task::JoinSet::new();
    for (i, p) in payloads.into_iter().enumerate() {
        if p.len() > max { bail!("payload of {} bytes exceeds --max-stream {max}", p.len()) }
        let conn = conn.clone();
        set.spawn(async move {
            let r: Result<Vec<u8>> = async {
                let (mut tx, mut rx) = conn.open_bi().await?.await?;
                tx.write_all(&p).await?;
                tx.finish().await?;
                let (mut out, mut buf) = (Vec::new(), vec![0u8; 16 << 10]);
                while let Some(n) = rx.read(&mut buf).await.map_err(|e| anyhow!("stream read: {e}"))? {
                    out.extend_from_slice(&buf[..n]);
                    if out.len() > max { bail!("reply exceeds --max-stream {max}") }
                }
                Ok(out)
            }.await;
            (i, r)
        });
    }
    let mut out = vec![Vec::new(); set.len()];
    while let Some(j) = set.join_next().await { let (i, r) = j?; out[i] = r.with_context(|| format!("stream {i}"))?; }
    Ok(out)
}

pub async fn wt_datagram_roundtrip(conn: &wtransport::Connection, payload: Vec<u8>) -> Result<Vec<u8>> {
    let max = conn.max_datagram_size().ok_or(anyhow!("peer does not support datagrams"))?;
    if payload.len() > max { bail!("datagram of {} bytes exceeds the path limit of {max} bytes", payload.len()) }
    conn.send_datagram(payload)?;
    let d = tokio::time::timeout(DATAGRAM_TIMEOUT, conn.receive_datagram()).await.map_err(|_| anyhow!("no datagram reply within {DATAGRAM_TIMEOUT:?} (is the listener running with --echo?)"))??;
    Ok(d.payload().to_vec())
}

// ------------------------------------------------------------------ CLI

const USAGE: &str = "usage: unicomm quic send|listen|ping URL ...   |   unicomm quic wt send|listen URL ...   (unicomm quic --help)";

#[derive(Default)]
struct Args {
    url: Option<String>, data: Option<Vec<u8>>, streams: usize, datagram: bool, alpn: Option<String>, policy: Option<Policy>, cacert: Option<String>,
    echo: bool, cert: Option<String>, key: Option<String>, cert_dir: Option<String>, idle: Option<u64>, max_stream: Option<usize>, count: usize,
}

fn parse_args(a: Vec<String>) -> Result<Args> {
    let mut r = Args { streams: 1, count: 4, ..Default::default() };
    let mut it = a.into_iter();
    let val = |it: &mut std::vec::IntoIter<String>, f: &str| it.next().ok_or(anyhow!("{f} needs a value"));
    while let Some(x) = it.next() {
        match x.as_str() {
            "-d" | "--data" => r.data = Some(val(&mut it, &x)?.into_bytes()),
            "-f" | "--file" => { let p = val(&mut it, &x)?; r.data = Some(std::fs::read(&p).with_context(|| format!("cannot read {p}"))?) }
            "-" => { let mut b = Vec::new(); std::io::Read::read_to_end(&mut std::io::stdin(), &mut b)?; r.data = Some(b) }
            "--streams" => r.streams = val(&mut it, &x)?.parse().context("--streams")?,
            "--datagram" => r.datagram = true,
            "--echo" => r.echo = true,
            "--alpn" => r.alpn = Some(val(&mut it, &x)?),
            "--policy" => { let v = val(&mut it, &x)?; r.policy = Some(Policy::parse(&v).ok_or(anyhow!("unknown policy {v} (hybrid|pq-required|classical)"))?) }
            "--require-pq" => r.policy = Some(Policy::PqRequired),
            "--cacert" => r.cacert = Some(val(&mut it, &x)?),
            "--cert" => r.cert = Some(val(&mut it, &x)?),
            "--key" => r.key = Some(val(&mut it, &x)?),
            "--cert-dir" => r.cert_dir = Some(val(&mut it, &x)?),
            "--idle" => r.idle = Some(val(&mut it, &x)?.parse().context("--idle")?),
            "--max-stream" => r.max_stream = Some(val(&mut it, &x)?.parse().context("--max-stream")?),
            "-c" => r.count = val(&mut it, &x)?.parse().context("-c")?,
            u if !u.starts_with('-') && r.url.is_none() => r.url = Some(u.to_string()),
            u => bail!("unknown argument {u}. {USAGE}"),
        }
    }
    if r.streams == 0 || r.streams > MAX_STREAMS { bail!("--streams must be 1..={MAX_STREAMS}") }
    if r.count == 0 || r.count > 1000 { bail!("-c must be 1..=1000") }
    Ok(r)
}

fn client_opts(a: &Args, wt: bool) -> Result<ClientOpts> {
    let t = parse_target(a.url.as_deref().ok_or(anyhow!("missing URL. {USAGE}"))?)?;
    check_scheme(&t, wt)?;
    let mut o = ClientOpts::new(&t.host, t.port);
    o.path = t.path;
    o.policy = a.policy.unwrap_or(Policy::DEFAULT);
    if let Some(x) = &a.alpn { o.alpn = x.clone() }
    o.cacert = a.cacert.clone();
    if let Some(i) = a.idle { o.idle = Duration::from_secs(i) }
    if let Some(m) = a.max_stream { o.max_stream = m }
    Ok(o)
}

fn check_scheme(t: &Target, wt: bool) -> Result<()> {
    match (wt, t.scheme.as_str()) {
        (false, "quic") | (true, "webtransport" | "wt" | "https") => Ok(()),
        (false, s) => bail!("raw QUIC takes quic://host:port, got {s}:// (WebTransport: unicomm quic wt ...)"),
        (true, s) => bail!("WebTransport takes webtransport://host:port/path or https://..., got {s}://"),
    }
}

fn payload(a: &Args) -> Vec<u8> { a.data.clone().unwrap_or_else(|| b"hello from unicomm quic\n".to_vec()) }

pub async fn run(args: Vec<String>) -> Result<()> {
    let mut a = args.into_iter();
    match a.next().as_deref() {
        None | Some("-h" | "--help" | "help") => { println!("{}", include_str!("quicraw.rs").lines().take_while(|l| l.starts_with("//!")).map(|l| &l[3..]).collect::<Vec<_>>().join("\n")); Ok(()) }
        Some("send") => send_cmd(parse_args(a.collect())?, false).await,
        Some("ping") => ping_cmd(parse_args(a.collect())?).await,
        Some("listen") => listen_cmd(parse_args(a.collect())?, false).await,
        Some("wt") => match a.next().as_deref() {
            Some("send") => send_cmd(parse_args(a.collect())?, true).await,
            Some("listen") => listen_cmd(parse_args(a.collect())?, true).await,
            _ => bail!("{USAGE}"),
        },
        Some(c) => bail!("unknown subcommand {c}. {USAGE}"),
    }
}

fn show(i: usize, n: usize, r: &[u8]) {
    use std::io::Write;
    if n > 1 { eprintln!("* stream {i}: {} bytes", r.len()) }
    let _ = std::io::stdout().write_all(r);
}

async fn send_cmd(a: Args, wt: bool) -> Result<()> {
    let o = client_opts(&a, wt)?;
    let data = payload(&a);
    if wt {
        let s = wt_connect(&o).await?;
        eprintln!("{}", s.report());
        if a.datagram { let r = wt_datagram_roundtrip(&s.conn, data).await; if let Ok(r) = &r { show(0, 1, r) } s.close().await; r.map(|_| ()) }
        else { let r = wt_exchange(&s.conn, vec![data; a.streams], o.max_stream).await; if let Ok(rs) = &r { for (i, x) in rs.iter().enumerate() { show(i, rs.len(), x) } } s.close().await; r.map(|_| ()) }
    } else {
        let s = connect(&o).await?;
        eprintln!("{}", s.report());
        if a.datagram { let r = datagram_roundtrip(&s.conn, data).await; if let Ok(r) = &r { show(0, 1, r) } s.close().await; r.map(|_| ()) }
        else { let r = exchange(&s.conn, vec![data; a.streams], o.max_stream).await; if let Ok(rs) = &r { for (i, x) in rs.iter().enumerate() { show(i, rs.len(), x) } } s.close().await; r.map(|_| ()) }
    }
}

async fn ping_cmd(a: Args) -> Result<()> {
    let o = client_opts(&a, false)?;
    let s = connect(&o).await?;
    eprintln!("{}", s.report());
    println!("handshake {:.2} ms", s.handshake.as_secs_f64() * 1e3);
    let mut rtts = Vec::new();
    for i in 0..a.count {
        let t = Instant::now();
        let msg = format!("ping {i}").into_bytes();
        let r = exchange(&s.conn, vec![msg], o.max_stream).await;
        match r { Ok(_) => { let ms = t.elapsed().as_secs_f64() * 1e3; rtts.push(ms); println!("seq={i} time={ms:.2} ms") } Err(e) => { s.close().await; return Err(e) } }
    }
    let (min, max, avg) = (rtts.iter().cloned().fold(f64::MAX, f64::min), rtts.iter().cloned().fold(0.0, f64::max), rtts.iter().sum::<f64>() / rtts.len() as f64);
    println!("{} streams, rtt min/avg/max = {min:.2}/{avg:.2}/{max:.2} ms", rtts.len());
    s.close().await;
    Ok(())
}

async fn listen_cmd(a: Args, wt: bool) -> Result<()> {
    let t = parse_target(a.url.as_deref().unwrap_or(&format!("{}://0.0.0.0:{DEFAULT_PORT}", if wt { "webtransport" } else { "quic" })))?;
    check_scheme(&t, wt)?;
    if let Some(d) = &a.cert_dir { server::set_cert_dir(d) }
    let addr = resolve(&t.host, t.port).await?;
    let mut o = ListenOpts::new(addr);
    o.policy = a.policy.unwrap_or(Policy::DEFAULT);
    o.echo = a.echo; o.webtransport = wt;
    if let Some(x) = &a.alpn { o.alpn = x.clone() }
    if let Some(i) = a.idle { o.idle = Duration::from_secs(i) }
    if let Some(m) = a.max_stream { o.max_stream = m }
    o.cert_key = match (&a.cert, &a.key) { (Some(c), Some(k)) => Some((c.clone(), k.clone())), (None, None) => None, _ => bail!("--cert and --key go together") };
    let l = start_listener(o.clone())?;
    eprintln!("* {} listening on {} alpn={} policy={} echo={} idle={}s max-stream={}", if wt { "webtransport" } else { "quic" }, l.addr,
        if wt { "h3" } else { &o.alpn }, o.policy.name(), o.echo, o.idle.as_secs(), o.max_stream);
    tokio::signal::ctrl_c().await?;
    eprintln!("* shutting down (close code {})", close_code::SHUTDOWN);
    l.shutdown().await;
    Ok(())
}
