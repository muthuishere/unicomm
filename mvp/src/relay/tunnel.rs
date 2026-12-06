//! Tunnel mode: a general HTTP tunnel on top of the shop sessions (see docs/adr/0022-unitunnel.md).
//!
//! The shop leg is unchanged (a "unitunnel" client dials wss://HOST/v1/relay?name=N with a Bearer token and runs the
//! yamux SERVER). What is new is a PUBLIC visitor listener: TLS by its own UniComm policy, requests are routed by
//! "Host: <name>.<zone>" straight to the session of <name> (no separate forward leg, no allowlist unless asked for),
//! WebSocket / Upgrade requests are passed through as a byte pipe, bodies stream both ways, and every refusal is a
//! friendly page. Limits are per name (streams, requests per minute) and per visitor address.
use super::{
    allow::public_route,
    auth::Auth,
    forward::{session_for, Done, ReqBody, RespBody},
    session::OpenError,
    shop::valid_name,
    State,
};
use crate::Policy;
use bytes::Bytes;
use http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode, Version};
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    convert::Infallible,
    net::IpAddr,
    sync::{atomic::{AtomicBool, Ordering::Relaxed}, Arc},
    time::{Duration, Instant},
};
use tokio::{net::TcpListener, sync::OwnedSemaphorePermit};
use tokio_util::compat::FuturesAsyncReadCompatExt;

#[derive(Clone, Debug)]
pub struct TunnelConfig {
    /// Public visitor listener, host:port (port 0 picks one).
    pub listen: String,
    /// http:// instead of https:// on the visitor leg. Local tests only; loopback binds only.
    pub plain: bool,
    /// hybrid (default) or pq-required for the visitor leg. Independent of the client leg's policy.
    pub policy: Policy,
    /// (cert chain PEM, key PEM) for *.<zone>. None: the client leg's certificate.
    pub cert: Option<(String, String)>,
    /// Apply the OwnShop path allowlist (off by default: a tunnel forwards everything).
    pub allowlist: bool,
    /// Request body cap in bytes (0 = unlimited) and response body cap (0 = unlimited).
    pub req_body: u64,
    pub resp_body: u64,
    /// Longest a plain HTTP response may take to finish after its head arrived (SSE / downloads).
    pub stream_max: Duration,
    /// Longest an upgraded (WebSocket) connection may live.
    pub upgrade_max: Duration,
}

impl TunnelConfig {
    pub fn new(listen: &str) -> TunnelConfig {
        TunnelConfig {
            listen: listen.into(),
            plain: false,
            policy: Policy::Hybrid,
            cert: None,
            allowlist: false,
            req_body: 100 << 20,
            resp_body: 0,
            stream_max: Duration::from_secs(3600),
            upgrade_max: Duration::from_secs(86400),
        }
    }
}

pub enum Host {
    /// The zone itself: /up and a landing page.
    Apex,
    /// <name>.<zone>, exactly one valid label.
    Name(String),
    Other,
}

/// Case-insensitive, port and trailing dot stripped; exactly one valid label before the zone.
pub fn classify(host: &str, zone: &str) -> Host {
    let h = host.trim();
    let h = if let Some(rest) = h.strip_prefix('[') { rest.split(']').next().unwrap_or("") } else {
        match h.rsplit_once(':') { Some((a, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => a, _ => h }
    };
    let h = h.trim_end_matches('.').to_ascii_lowercase();
    let zone = zone.trim_end_matches('.').to_ascii_lowercase();
    if h == zone { return Host::Apex; }
    match h.strip_suffix(&zone).and_then(|p| p.strip_suffix('.')) {
        Some(label) if valid_name(label) => Host::Name(label.to_string()),
        _ => Host::Other,
    }
}

fn wants_html(h: &HeaderMap) -> bool {
    match h.get(header::ACCEPT).and_then(|v| v.to_str().ok()) { None => true, Some(a) => a.contains("text/html") || a.contains("*/*") }
}

/// A friendly page for browsers, a small JSON object for everything else. 'detail' is never user input except a validated label.
fn notice(html: bool, status: u16, code: &'static str, title: &str, detail: &str) -> Response<RespBody> {
    let (ct, body) = if html {
        ("text/html; charset=utf-8", format!(
            "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><title>{title}</title>\
             <style>body{{font:16px/1.5 system-ui,sans-serif;max-width:34em;margin:12vh auto;padding:0 1em;color:#111}}h1{{font-size:1.4em;margin:0 0 .4em}}\
             p{{color:#444}}small{{color:#888}}</style><h1>{title}</h1><p>{detail}</p><small>{status} &middot; unitunnel</small></html>"))
    } else {
        ("application/json", serde_json::json!({"error": code, "message": detail}).to_string())
    };
    let mut r = Response::builder().status(status).header(header::CONTENT_TYPE, ct).header(header::CACHE_CONTROL, "no-store")
        .header("x-tunnel-status", code).body(RespBody::Full { body: Full::new(Bytes::from(body)) }).unwrap();
    if status == 502 || status == 503 { r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("5")); }
    if status == 429 { r.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("60")); }
    r
}

fn bare(status: u16, ct: &'static str, body: &'static str) -> Response<RespBody> {
    Response::builder().status(status).header(header::CONTENT_TYPE, ct).body(RespBody::Full { body: Full::new(Bytes::from_static(body.as_bytes())) }).unwrap()
}

fn connection_tokens(h: &HeaderMap) -> Vec<String> {
    h.get_all(header::CONNECTION).iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).map(|t| t.trim().to_ascii_lowercase()).filter(|t| !t.is_empty()).collect()
}

fn is_upgrade(req: &Request<Incoming>) -> bool {
    req.method() == Method::GET && req.headers().contains_key(header::UPGRADE) && connection_tokens(req.headers()).iter().any(|t| t == "upgrade")
}

/// Hop-by-hop and identity headers a visitor could forge. Connection / Upgrade are rebuilt by the caller.
const STRIP_REQ: [&str; 14] = ["keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding", "expect",
    "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto", "x-forwarded-port", "forwarded", "x-real-ip"];
const STRIP_RESP: [&str; 7] = ["keep-alive", "proxy-authenticate", "proxy-authorization", "proxy-connection", "te", "trailer", "transfer-encoding"];

/// Remove hop-by-hop headers (and the ones the Connection header names); keep Upgrade only for a real upgrade.
fn scrub(h: &mut HeaderMap, list: &[&str], keep_upgrade: bool) {
    let named: Vec<HeaderName> = connection_tokens(h).into_iter().filter(|t| !matches!(t.as_str(), "close" | "keep-alive" | "upgrade")).filter_map(|t| HeaderName::from_bytes(t.as_bytes()).ok()).collect();
    for n in list { h.remove(*n); }
    for n in named { h.remove(n); }
    let up = if keep_upgrade { h.get(header::UPGRADE).cloned() } else { None };
    h.remove(header::UPGRADE);
    h.remove(header::CONNECTION);
    if let Some(u) = up { h.insert(header::UPGRADE, u); h.insert(header::CONNECTION, HeaderValue::from_static("Upgrade")); }
}

/// Keeps unicomm_relay_tunnel_upgrades_open honest: decremented when the pipe task ends, however it ends.
struct OpenUpgrade(Arc<State>);
impl Drop for OpenUpgrade { fn drop(&mut self) { self.0.metrics.tunnel_upgrades_open.fetch_sub(1, Relaxed); } }

/// A yamux stream that fails (instead of hanging) once its session is gone: after a graceful close the yamux crate never
/// wakes the readers of streams that were still open, so an in-flight request on a revoked or replaced session would wait
/// for its deadline, and a live SSE or WebSocket pipe for the whole stream limit.
struct Guarded { inner: yamux::Stream, token: tokio_util::sync::CancellationToken, gone: std::pin::Pin<Box<tokio_util::sync::WaitForCancellationFutureOwned>> }

impl Guarded {
    fn new(inner: yamux::Stream, token: tokio_util::sync::CancellationToken) -> Guarded {
        Guarded { inner, gone: Box::pin(token.clone().cancelled_owned()), token }
    }
    /// True once the session is gone; registers the waker otherwise.
    fn dead(&mut self, cx: &mut std::task::Context<'_>) -> bool {
        if self.token.is_cancelled() { return true; }
        let _ = std::future::Future::poll(self.gone.as_mut(), cx);
        self.token.is_cancelled()
    }
}

fn aborted() -> std::io::Error { std::io::Error::new(std::io::ErrorKind::ConnectionAborted, "tunnel session closed") }

impl futures_util::io::AsyncRead for Guarded {
    fn poll_read(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &mut [u8]) -> std::task::Poll<std::io::Result<usize>> {
        if self.dead(cx) { return std::task::Poll::Ready(Err(aborted())); }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl futures_util::io::AsyncWrite for Guarded {
    fn poll_write(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>, buf: &[u8]) -> std::task::Poll<std::io::Result<usize>> {
        if self.dead(cx) { return std::task::Poll::Ready(Err(aborted())); }
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        if self.dead(cx) { return std::task::Poll::Ready(Err(aborted())); }
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_close(mut self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_close(cx)
    }
}

/// The yamux slot lives until the stream is gone, and for an upgraded connection until the pipe ends.
struct Held(#[allow(dead_code)] OwnedSemaphorePermit);

pub async fn serve(l: TcpListener, st: Arc<State>, tc: Arc<TunnelConfig>, tls: Option<tokio_rustls::TlsAcceptor>) {
    loop {
        let Ok((tcp, peer)) = l.accept().await else { tokio::time::sleep(Duration::from_millis(50)).await; continue };
        tcp.set_nodelay(true).ok();
        let (st, tc, tls) = (st.clone(), tc.clone(), tls.clone());
        tokio::spawn(async move {
            match tls {
                None => conn(tcp, peer.ip(), st, tc).await,
                Some(a) => match tokio::time::timeout(Duration::from_secs(10), a.accept(tcp)).await {
                    Ok(Ok(s)) => {
                        let group = s.get_ref().1.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or_else(|| "none".into());
                        let pq = crate::is_pq(&group);
                        st.metrics.visitor_tls_handshake(&group, pq);
                        conn(s, peer.ip(), st, tc).await
                    }
                    Ok(Err(e)) => eprintln!("[relay] visitor tls handshake from {peer} refused: {e}"),
                    Err(_) => eprintln!("[relay] visitor tls handshake from {peer} timed out"),
                },
            }
        });
    }
}

async fn conn<I>(io: I, peer: IpAddr, st: Arc<State>, tc: Arc<TunnelConfig>)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req| { let (st, tc) = (st.clone(), tc.clone()); async move { Ok::<_, Infallible>(handle(req, peer, st, tc).await) } });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(TokioIo::new(io), svc)
        .with_upgrades()
        .await;
}

pub async fn handle(mut req: Request<Incoming>, peer: IpAddr, st: Arc<State>, tc: Arc<TunnelConfig>) -> Response<RespBody> {
    let t0 = Instant::now();
    let m = &st.metrics;
    let html = wants_html(req.headers());
    let host_hdr = req.headers().get(header::HOST).cloned().or_else(|| req.uri().authority().and_then(|a| HeaderValue::from_str(a.as_str()).ok()));
    let host_s = host_hdr.as_ref().and_then(|v| v.to_str().ok()).unwrap_or("");
    let name = match classify(host_s, &st.zone) {
        Host::Apex => {
            return match (req.method(), req.uri().path()) {
                (&Method::GET | &Method::HEAD, "/up") => bare(200, "text/plain", "ok"),
                (&Method::GET, "/") => notice(html, 200, "unitunnel", "unitunnel", "This is a tunnel relay. Tunnels live at https://NAME.this-host."),
                _ => notice(html, 404, "not_found", "Nothing here", "No such page."),
            };
        }
        Host::Name(n) => n,
        Host::Other => { m.req_not_found.fetch_add(1, Relaxed); return notice(html, 404, "unknown_host", "Unknown host", "No tunnel is served under this host name."); }
    };
    // The registry first: an unknown or revoked name is answered at once, never held for a redial.
    if let Auth::Tokens(t) = &st.auth {
        if !t.known(&name) { m.req_not_found.fetch_add(1, Relaxed); return notice(html, 404, "no_such_tunnel", "No such tunnel", &format!("There is no tunnel called {name}.")); }
    }
    if !st.hub.ip_allow(peer) { m.req_rate_limited.fetch_add(1, Relaxed); return notice(html, 429, "rate_limited", "Slow down", "Too many requests from your address. Please wait a minute."); }
    if tc.allowlist && !public_route(req.method().as_str(), req.uri().path()) { m.req_not_found.fetch_add(1, Relaxed); return notice(html, 404, "not_found", "Not found", "This path is not exposed."); }
    let req_cap = if tc.req_body == 0 { u64::MAX } else { tc.req_body };
    let declared = req.headers().get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > req_cap) { m.req_too_large.fetch_add(1, Relaxed); return notice(html, 413, "request_too_large", "Request too large", "The request body is over this tunnel's limit."); }

    let mut got = None;
    let mut rate_checked = false;
    let mut waited = Duration::ZERO;
    for _ in 0..2 {
        // A hold for a redial must not outlive the name: revoking it frees visitors at once.
        let (s, h) = tokio::select! { r = session_for(&st, &name) => r, _ = revoked(&st, &name) => (None, Duration::ZERO) };
        waited += h;
        let Some(s) = s else { return offline_or_gone(&st, html, &name) };
        if !rate_checked {
            if !s.allow() { m.req_rate_limited.fetch_add(1, Relaxed); return notice(html, 429, "rate_limited", "Slow down", "This tunnel is receiving too many requests. Please wait a minute."); }
            rate_checked = true;
        }
        let Ok(permit) = s.slots.clone().try_acquire_owned() else {
            m.req_busy.fetch_add(1, Relaxed);
            return notice(html, 503, "tunnel_busy", "Tunnel busy", "This tunnel is handling as many requests as it is allowed to. Please try again in a moment.");
        };
        match tokio::time::timeout(Duration::from_secs(10), s.open()).await {
            Ok(Ok(stream)) => { got = Some((s, permit, stream)); break; }
            Ok(Err(OpenError::Closed | OpenError::Failed)) | Err(_) => drop(permit),
        }
    }
    let Some((session, permit, stream)) = got else { return offline(&st, html, &name) };
    let held = Arc::new(Held(permit));

    let upgrade = is_upgrade(&req);
    let on_visitor = upgrade.then(|| hyper::upgrade::on(&mut req));
    let (mut parts, body) = req.into_parts();
    let over = Arc::new(AtomicBool::new(false));
    let is_head = parts.method == Method::HEAD;
    let host_val = host_hdr.unwrap_or_else(|| session.host.clone());
    {
        let pq = parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        parts.uri = pq.parse().unwrap_or_else(|_| http::Uri::from_static("/"));
        parts.version = Version::HTTP_11;
        parts.extensions.clear();
        let h = &mut parts.headers;
        scrub(h, &STRIP_REQ, upgrade);
        h.remove("cf-connecting-ip");
        if !upgrade { h.insert(header::CONNECTION, HeaderValue::from_static("close")); }
        h.insert(header::HOST, host_val.clone());
        h.insert("x-forwarded-host", host_val);
        h.insert("x-forwarded-proto", HeaderValue::from_static(if tc.plain { "http" } else { "https" }));
        h.insert("x-forwarded-for", HeaderValue::from_str(&peer.to_string()).unwrap());
    }
    let out = Request::from_parts(parts, ReqBody::new(body, req_cap, over.clone()));

    let io = TokioIo::new(Guarded::new(stream, session.gone.clone()).compat());
    let Ok((mut sender, conn)) = hyper::client::conn::http1::Builder::new().handshake::<_, ReqBody>(io).await else { return offline(&st, html, &name) };
    m.streams.fetch_add(1, Relaxed);
    {
        let (st2, held2) = (st.clone(), held.clone());
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
            st2.metrics.streams.fetch_sub(1, Relaxed);
            drop(held2);
        });
    }
    m.added_latency.observe(t0.elapsed().saturating_sub(waited));

    let head_deadline = Duration::from_secs(st.hub.limits.request_time.as_secs().max(1));
    let mut resp = match tokio::time::timeout(head_deadline, sender.send_request(out)).await {
        Ok(Ok(r)) => r,
        Ok(Err(_)) if over.load(Relaxed) => { m.req_too_large.fetch_add(1, Relaxed); return notice(html, 413, "request_too_large", "Request too large", "The request body is over this tunnel's limit."); }
        Ok(Err(_)) => { m.req_failed.fetch_add(1, Relaxed); return notice(html, 502, "bad_gateway", "Bad gateway", &format!("The app behind {name} closed the connection without answering.")); }
        Err(_) => { m.req_failed.fetch_add(1, Relaxed); return notice(html, 504, "gateway_timeout", "No answer", &format!("The app behind {name} did not answer in time.")); }
    };

    if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        let Some(on_visitor) = on_visitor.filter(|_| upgrade) else { return notice(html, 502, "bad_gateway", "Bad gateway", "The app sent an unexpected protocol switch."); };
        let on_app = hyper::upgrade::on(&mut resp);
        let (rp, _) = resp.into_parts();
        let mut headers = rp.headers;
        headers.remove(header::CONTENT_LENGTH);
        headers.remove(header::TRANSFER_ENCODING);
        let max = tc.upgrade_max;
        let held2 = held.clone();
        m.tunnel_upgrades_total.fetch_add(1, Relaxed);
        m.tunnel_upgrades_open.fetch_add(1, Relaxed);
        let open = OpenUpgrade(st.clone());
        tokio::spawn(async move {
            let (_held, _open) = (held2, open); // both released however this task ends, early return included
            let (Ok(v), Ok(a)) = tokio::join!(on_visitor, on_app) else { return };
            let (mut v, mut a) = (TokioIo::new(v), TokioIo::new(a));
            let _ = tokio::time::timeout(max, tokio::io::copy_bidirectional(&mut v, &mut a)).await;
        });
        m.req_forwarded.fetch_add(1, Relaxed);
        let mut r = Response::new(RespBody::Full { body: Full::new(Bytes::new()) });
        *r.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
        *r.headers_mut() = headers;
        return r;
    }

    let (mut rp, rbody) = resp.into_parts();
    let resp_cap = if tc.resp_body == 0 { u64::MAX } else { tc.resp_body };
    let cl = rp.headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    if !is_head && cl.is_some_and(|n| n > resp_cap) {
        m.req_failed.fetch_add(1, Relaxed);
        return notice(html, 502, "response_too_large", "Response too large", "The app's response is over this tunnel's limit.");
    }
    scrub(&mut rp.headers, &STRIP_RESP, false);
    rp.version = Version::HTTP_11;
    rp.extensions.clear();
    m.req_forwarded.fetch_add(1, Relaxed);
    let deadline = tokio::time::Instant::now() + tc.stream_max;
    Response::from_parts(rp, RespBody::Stream { inner: rbody, left: resp_cap, deadline: tokio::time::sleep_until(deadline), done: Done::new(st, t0) })
}

/// Resolves when the registry no longer knows `name`; never for other auth modes.
async fn revoked(st: &State, name: &str) {
    let Auth::Tokens(t) = &st.auth else { return std::future::pending().await };
    loop {
        tokio::time::sleep(Duration::from_millis(100)).await;
        if !t.known(name) { return; }
    }
}

/// No session: a name the registry no longer knows (revoked while the visitor waited) is a 404, a known one is offline.
fn offline_or_gone(st: &State, html: bool, name: &str) -> Response<RespBody> {
    if let Auth::Tokens(t) = &st.auth {
        if !t.known(name) { st.metrics.req_not_found.fetch_add(1, Relaxed); return notice(html, 404, "no_such_tunnel", "No such tunnel", &format!("There is no tunnel called {name}.")); }
    }
    offline(st, html, name)
}

fn offline(st: &State, html: bool, name: &str) -> Response<RespBody> {
    st.metrics.req_offline.fetch_add(1, Relaxed);
    let mut r = notice(html, 502, "tunnel_offline", "Tunnel offline", &format!("The tunnel {name} is not connected right now. If this is your tunnel, start unitunnel again; this page will work as soon as it is back."));
    r.headers_mut().insert("x-relay-offline", HeaderValue::from_static("1"));
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    fn k(h: &str) -> Option<String> { match classify(h, "tunnel.example.com") { Host::Name(n) => Some(n), _ => None } }
    #[test]
    fn host_routing() {
        assert_eq!(k("rosa.tunnel.example.com").as_deref(), Some("rosa"));
        assert_eq!(k("ROSA.Tunnel.Example.COM:8443").as_deref(), Some("rosa"));
        assert_eq!(k("rosa.tunnel.example.com.").as_deref(), Some("rosa"));
        assert_eq!(k("a.b.tunnel.example.com"), None, "one label only");
        assert_eq!(k("-x.tunnel.example.com").as_deref(), Some("-x"), "valid_name allows it; the registry never will");
        assert_eq!(k("x_y.tunnel.example.com"), None);
        assert_eq!(k("rosatunnel.example.com"), None, "suffix must be a label boundary");
        assert_eq!(k("evil.com"), None);
        assert_eq!(k(""), None);
        assert!(matches!(classify("tunnel.example.com:443", "tunnel.example.com"), Host::Apex));
        assert!(matches!(classify("[::1]:8443", "tunnel.example.com"), Host::Other));
    }
    #[test]
    fn upgrade_headers_survive_scrub_only_when_asked() {
        let mut h = HeaderMap::new();
        h.insert(header::CONNECTION, HeaderValue::from_static("keep-alive, Upgrade, X-Secret"));
        h.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
        h.insert("x-secret", HeaderValue::from_static("1"));
        h.insert("x-forwarded-for", HeaderValue::from_static("6.6.6.6"));
        h.insert("sec-websocket-key", HeaderValue::from_static("abc"));
        let mut a = h.clone();
        scrub(&mut a, &STRIP_REQ, true);
        assert_eq!(a[header::UPGRADE], "websocket");
        assert_eq!(a[header::CONNECTION], "Upgrade");
        assert!(a.get("x-secret").is_none() && a.get("x-forwarded-for").is_none());
        assert_eq!(a["sec-websocket-key"], "abc");
        scrub(&mut h, &STRIP_REQ, false);
        assert!(h.get(header::UPGRADE).is_none() && h.get(header::CONNECTION).is_none());
    }
}
