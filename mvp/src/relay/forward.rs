//! The forward leg (loopback or unix socket only): any HTTP request carrying X-Relay-Name: <name> is checked against the
//! allowlist and the limits, written to a new yamux stream as one HTTP/1.1 request (Connection: close), and the
//! shop's response is streamed back. HTTP framing on the stream is hyper's client codec, so chunked / content-length
//! responses are re-framed correctly and the body is never buffered.
use super::{
    allow::public_route,
    session::{Lookup, OpenError, Session},
    shop::valid_name,
    State,
};
use bytes::Bytes;
use http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use pin_project_lite::pin_project;
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    sync::{atomic::{AtomicBool, Ordering::Relaxed}, Arc},
    task::{ready, Context, Poll},
    time::{Duration, Instant},
};
use tokio::time::Sleep;
use tokio_util::compat::FuturesAsyncReadCompatExt;

/// Marks the end of a forwarded request (body done, failed, or the visitor went away).
pub struct Done { st: Arc<State>, t0: Instant }
impl Done { pub fn new(st: Arc<State>, t0: Instant) -> Done { Done { st, t0 } } }
impl Drop for Done { fn drop(&mut self) { self.st.metrics.request_duration.observe(self.t0.elapsed()); } }

pin_project! {
    #[project = RespProj]
    pub enum RespBody {
        Full { body: Full<Bytes> },
        Stream { #[pin] inner: Incoming, left: u64, #[pin] deadline: Sleep, done: Done },
    }
}

impl Body for RespBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        match self.project() {
            RespProj::Full { body } => Pin::new(body).poll_frame(cx).map_err(|e| match e {}),
            RespProj::Stream { inner, left, deadline, .. } => {
                if deadline.poll(cx).is_ready() { return Poll::Ready(Some(Err(io::Error::new(io::ErrorKind::TimedOut, "relay: request time limit")))); }
                match ready!(inner.poll_frame(cx)) {
                    None => Poll::Ready(None),
                    Some(Err(e)) => Poll::Ready(Some(Err(io::Error::other(e)))),
                    Some(Ok(f)) => {
                        if let Some(d) = f.data_ref() {
                            let n = d.len() as u64;
                            if n > *left { return Poll::Ready(Some(Err(io::Error::other("relay: response larger than the limit")))); }
                            *left -= n;
                        }
                        Poll::Ready(Some(Ok(f)))
                    }
                }
            }
        }
    }
    fn is_end_stream(&self) -> bool { match self { RespBody::Full { body } => body.is_end_stream(), RespBody::Stream { inner, .. } => inner.is_end_stream() } }
    fn size_hint(&self) -> SizeHint { match self { RespBody::Full { body } => body.size_hint(), RespBody::Stream { inner, .. } => inner.size_hint() } }
}

pin_project! {
    /// The visitor's request body, capped. `over` tells the handler why the stream failed (413, not 503).
    pub struct ReqBody { #[pin] inner: Incoming, left: u64, over: Arc<AtomicBool> }
}

impl ReqBody {
    pub fn new(inner: Incoming, left: u64, over: Arc<AtomicBool>) -> ReqBody { ReqBody { inner, left, over } }
}

impl Body for ReqBody {
    type Data = Bytes;
    type Error = io::Error;
    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = self.project();
        match ready!(this.inner.poll_frame(cx)) {
            None => Poll::Ready(None),
            Some(Err(e)) => Poll::Ready(Some(Err(io::Error::other(e)))),
            Some(Ok(f)) => {
                if let Some(d) = f.data_ref() {
                    let n = d.len() as u64;
                    if n > *this.left { this.over.store(true, Relaxed); return Poll::Ready(Some(Err(io::Error::other("relay: request body over the limit")))); }
                    *this.left -= n;
                }
                Poll::Ready(Some(Ok(f)))
            }
        }
    }
    fn is_end_stream(&self) -> bool { self.inner.is_end_stream() }
    fn size_hint(&self) -> SizeHint { self.inner.size_hint() }
}

fn full(status: u16, ct: &'static str, body: impl Into<Bytes>) -> Response<RespBody> {
    Response::builder().status(status).header(header::CONTENT_TYPE, ct).body(RespBody::Full { body: Full::new(body.into()) }).unwrap()
}
fn json(status: u16, body: &'static str) -> Response<RespBody> { full(status, "application/json", Bytes::from_static(body.as_bytes())) }

fn offline(st: &State, why: &'static str) -> Response<RespBody> {
    st.metrics.req_offline.fetch_add(1, Relaxed);
    let mut r = json(503, "{\"error\":\"shop_offline\",\"message\":\"This shop is offline right now. It will reply when it is back.\"}");
    r.headers_mut().insert("x-relay-offline", HeaderValue::from_static("1"));
    r.headers_mut().insert("x-relay-reason", HeaderValue::from_static(why));
    r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("30"));
    r
}

/// Headers never sent to the shop: hop-by-hop ones, the relay's own control header, and everything a visitor could send
/// to impersonate the link service or Cloudflare (same list as the Go relay's forwardLocal).
const STRIP_REQ: [&str; 19] = ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade", "expect",
    "x-relay-name", "x-links-relay-hop", "x-ownshop-host", "x-forwarded-for", "forwarded", "x-real-ip", "cf-ray", "cdn-loop", "cf-visitor"];
const STRIP_RESP: [&str; 9] = ["connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"];

fn strip(h: &mut HeaderMap, list: &[&str]) {
    // headers named by Connection are hop-by-hop too
    let extra: Vec<HeaderName> = h.get_all(header::CONNECTION).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok()).collect();
    for n in list { h.remove(*n); }
    for n in extra { h.remove(n); }
    h.remove("cf-ipcountry");
}

/// The shop's session, and how long this call waited for it. Hold only for a shop that dropped a moment ago (a phone
/// switching networks redials in seconds).
pub(super) async fn session_for(st: &State, name: &str) -> (Option<Arc<Session>>, Duration) {
    match st.hub.lookup(name) {
        Lookup::Live(s) => (Some(s), Duration::ZERO),
        other => {
            if !(matches!(other, Lookup::Draining) || st.hub.recently_dropped(name)) { return (None, Duration::ZERO); }
            let t = Instant::now();
            let s = st.hub.hold_for(name).await;
            (s, t.elapsed())
        }
    }
}

pub async fn handle(req: Request<Incoming>, peer: IpAddr, st: Arc<State>) -> Response<RespBody> {
    let t0 = Instant::now();
    let m = &st.metrics;
    let Some(name) = req.headers().get("x-relay-name") else {
        return match (req.method(), req.uri().path()) {
            (&Method::GET | &Method::HEAD, "/up") => full(200, "text/plain", Bytes::from_static(b"ok")),
            (&Method::GET, "/metrics") => full(200, "text/plain; version=0.0.4", st.metrics.render()),
            _ => { m.req_bad.fetch_add(1, Relaxed); json(400, "{\"error\":\"missing_relay_name\"}") }
        };
    };
    let name = match name.to_str().map(str::to_ascii_lowercase) {
        Ok(n) if valid_name(&n) => n,
        _ => { m.req_bad.fetch_add(1, Relaxed); return json(400, "{\"error\":\"invalid_relay_name\"}"); }
    };
    if !public_route(req.method().as_str(), req.uri().path()) {
        m.req_not_found.fetch_add(1, Relaxed);
        return json(404, "{\"error\":\"not_found\"}");
    }
    let lim = &st.hub.limits;
    let declared = req.headers().get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > lim.req_body) { m.req_too_large.fetch_add(1, Relaxed); return json(413, "{\"error\":\"request_too_large\"}"); }
    // Visitor address: CF-Connecting-IP from the trusted front on this leg; the per-address limit applies only when given.
    let visitor = req.headers().get("cf-connecting-ip").filter(|v| v.to_str().ok().is_some_and(|s| s.parse::<IpAddr>().is_ok())).cloned();
    if let Some(ip) = visitor.as_ref().and_then(|v| v.to_str().ok()).and_then(|s| s.parse::<IpAddr>().ok()) {
        if !st.hub.ip_allow(ip) { m.req_rate_limited.fetch_add(1, Relaxed); return rate_limited(); }
    }

    // A session, and a stream on it. One retry: the session may have died between lookup and open.
    let mut got = None;
    let mut rate_checked = false;
    let mut held = Duration::ZERO; // time spent waiting for a redial: not relay overhead, and not part of the 30 s request time
    for _ in 0..2 {
        let (s, h) = session_for(&st, &name).await;
        held += h;
        let Some(s) = s else { return offline(&st, "no_session") };
        if !rate_checked {
            if !s.allow() { m.req_rate_limited.fetch_add(1, Relaxed); return rate_limited(); }
            rate_checked = true;
        }
        let Ok(permit) = s.slots.clone().try_acquire_owned() else {
            m.req_busy.fetch_add(1, Relaxed);
            return json(503, "{\"error\":\"shop_busy\",\"message\":\"This shop is busy right now. Please try again in a moment.\"}");
        };
        match tokio::time::timeout(Duration::from_secs(10), s.open()).await {
            Ok(Ok(stream)) => { got = Some((s, permit, stream)); break; }
            Ok(Err(OpenError::Closed | OpenError::Failed)) | Err(_) => drop(permit),
        }
    }
    let Some((session, permit, stream)) = got else { return offline(&st, "open_failed") };
    let host = session.host.clone();

    let (mut parts, body) = req.into_parts();
    let over = Arc::new(AtomicBool::new(false));
    let is_head = parts.method == Method::HEAD;
    {
        let pq = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        parts.uri = pq.parse().unwrap_or_else(|_| http::Uri::from_static("/"));
        parts.version = Version::HTTP_11;
        parts.extensions.clear();
        strip(&mut parts.headers, &STRIP_REQ);
        let h = &mut parts.headers;
        h.insert(header::HOST, host.clone());
        h.insert("x-forwarded-host", host);
        h.insert("x-forwarded-proto", HeaderValue::from_static("https"));
        h.insert(header::CONNECTION, HeaderValue::from_static("close"));
        h.insert("cf-connecting-ip", visitor.unwrap_or_else(|| HeaderValue::from_str(&peer.to_string()).unwrap()));
    }
    let out = Request::from_parts(parts, ReqBody { inner: body, left: lim.req_body, over: over.clone() });

    let io = TokioIo::new(stream.compat());
    let Ok((mut sender, conn)) = hyper::client::conn::http1::Builder::new().handshake::<_, ReqBody>(io).await else { return offline(&st, "handshake") };
    m.streams.fetch_add(1, Relaxed);
    let st2 = st.clone();
    tokio::spawn(async move {
        let _ = conn.await;
        st2.metrics.streams.fetch_sub(1, Relaxed);
        drop(permit); // the slot is free only once the stream is gone
    });
    m.added_latency.observe(t0.elapsed().saturating_sub(held));

    // The 30 s start when the shop is in hand (the Go relay starts it in forwardLocal, after the hold).
    let deadline = tokio::time::Instant::from_std(t0 + held + lim.request_time);
    let resp = match tokio::time::timeout_at(deadline, sender.send_request(out)).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) if over.load(Relaxed) => { m.req_too_large.fetch_add(1, Relaxed); return json(413, "{\"error\":\"request_too_large\"}"); }
        Ok(Err(_)) => { m.req_failed.fetch_add(1, Relaxed); return offline(&st, "stream_error"); }
        Err(_) => { m.req_failed.fetch_add(1, Relaxed); return offline(&st, "timeout"); }
    };
    let (mut rp, rbody) = resp.into_parts();
    let cl = rp.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    if !is_head && cl.is_some_and(|n| n > lim.resp_body) {
        m.req_failed.fetch_add(1, Relaxed);
        return json(502, "{\"error\":\"response_too_large\"}");
    }
    strip(&mut rp.headers, &STRIP_RESP);
    rp.version = Version::HTTP_11;
    rp.extensions.clear();
    m.req_forwarded.fetch_add(1, Relaxed);
    if rp.status == StatusCode::SWITCHING_PROTOCOLS { return json(502, "{\"error\":\"bad_gateway\"}"); }
    Response::from_parts(rp, RespBody::Stream { inner: rbody, left: lim.resp_body, deadline: tokio::time::sleep_until(deadline), done: Done { st, t0 } })
}

fn rate_limited() -> Response<RespBody> {
    let mut r = json(429, "{\"error\":\"rate_limited\",\"message\":\"Too many requests. Please wait a minute and try again.\"}");
    r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("60"));
    r
}
