//! The shop leg: GET /v1/relay?name=<name> with Authorization: Bearer <app key>, upgraded to a websocket whose binary
//! messages are one byte stream carrying a yamux session. The relay is the yamux CLIENT; the shop is the SERVER.
use super::{
    auth::Verdict,
    session::{drive, Session},
    wsio::{Keepalive, Shared, WsIo},
    State,
};
use bytes::Bytes;
use http::{header, HeaderMap, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{convert::Infallible, net::SocketAddr, sync::{atomic::Ordering, Arc}, time::Duration};
use tokio::net::TcpListener;
use tokio_tungstenite::{
    tungstenite::{handshake::derive_accept_key, protocol::{frame::coding::CloseCode, CloseFrame, Role, WebSocketConfig}},
    WebSocketStream,
};

pub const SUBPROTOCOL: &str = "ownshop-relay.v1";
type Resp = Response<Full<Bytes>>;

pub fn log(event: &str, fields: serde_json::Value) {
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    let mut v = serde_json::json!({"ts": ts as u64, "event": event, "service": "unicomm-relay"});
    if let (Some(o), Some(f)) = (v.as_object_mut(), fields.as_object()) { for (k, x) in f { o.insert(k.clone(), x.clone()); } }
    // never panic on a closed stdout (println! would): a log line is not worth a session
    let _ = std::io::Write::write_all(&mut std::io::stdout().lock(), format!("{v}\n").as_bytes());
}

/// Names are DNS labels: lowercase letters, digits, hyphen, 1 to 63.
pub fn valid_name(n: &str) -> bool { !n.is_empty() && n.len() <= 63 && n.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') }

fn err_json(status: u16, code: &str, msg: &str) -> Resp {
    // Same shape as the Go link service's writeErr: {"error":{"code","message","request_id"}}.
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let body = serde_json::json!({"error": {"code": code, "message": msg, "request_id": format!("rl{:08x}", N.fetch_add(1, Ordering::Relaxed))}}).to_string();
    Response::builder().status(status).header(header::CONTENT_TYPE, "application/json").body(Full::new(Bytes::from(body))).unwrap()
}

fn query_name(q: Option<&str>) -> Option<String> {
    q?.split('&').find_map(|kv| kv.strip_prefix("name=")).map(|n| n.to_ascii_lowercase())
}

fn has_token(h: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    h.get_all(name).iter().filter_map(|v| v.to_str().ok()).any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
}

pub async fn serve(l: TcpListener, st: Arc<State>, tls: Option<tokio_rustls::TlsAcceptor>) {
    loop {
        let Ok((tcp, peer)) = l.accept().await else { tokio::time::sleep(Duration::from_millis(50)).await; continue };
        tcp.set_nodelay(true).ok();
        let (st, tls) = (st.clone(), tls.clone());
        tokio::spawn(async move {
            match tls {
                None => conn(TokioIo::new(tcp), st).await,
                Some(a) => match tokio::time::timeout(Duration::from_secs(10), a.accept(tcp)).await {
                    Ok(Ok(s)) => {
                        let c = s.get_ref().1;
                        let group = c.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or_else(|| "none".into());
                        let pq = crate::is_pq(&group);
                        st.metrics.tls_handshake(&group, pq);
                        if !pq { eprintln!("[relay] {peer} negotiated classical key exchange {group}: not post-quantum"); }
                        conn(TokioIo::new(s), st).await
                    }
                    Ok(Err(e)) => eprintln!("[relay] tls handshake from {peer} refused: {e}"),
                    Err(_) => eprintln!("[relay] tls handshake from {peer} timed out"),
                },
            }
        });
    }
}

async fn conn<I>(io: TokioIo<I>, st: Arc<State>)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req| { let st = st.clone(); async move { Ok::<_, Infallible>(handle(req, st).await) } });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(io, svc)
        .with_upgrades()
        .await;
}

async fn handle(mut req: Request<Incoming>, st: Arc<State>) -> Resp {
    let path = req.uri().path();
    if path == "/up" && matches!(*req.method(), Method::GET | Method::HEAD) {
        return Response::new(Full::new(Bytes::from_static(b"ok")));
    }
    if path != "/v1/relay" { return err_json(404, "not_found", "no such route"); }
    if req.method() != Method::GET { return err_json(405, "method_not_allowed", "GET only"); }
    let h = req.headers();
    let key = h.get(header::SEC_WEBSOCKET_KEY).map(|v| v.as_bytes().to_vec());
    let ws_ok = has_token(h, header::CONNECTION, "upgrade")
        && h.get(header::UPGRADE).is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"websocket"))
        && h.get(header::SEC_WEBSOCKET_VERSION).is_some_and(|v| v == "13");
    let Some(ws_key) = key.filter(|_| ws_ok) else { return err_json(426, "upgrade_required", "websocket upgrade required"); };
    let offered = has_token(h, header::SEC_WEBSOCKET_PROTOCOL, SUBPROTOCOL);
    let bearer = h.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer ")).map(str::trim).filter(|k| !k.is_empty()).map(str::to_string);
    let name = query_name(req.uri().query());

    let Some(key) = bearer else { st.metrics.refused_unauthorized.fetch_add(1, Ordering::Relaxed); return err_json(401, "unauthorized", "a valid app key is required"); };
    let Some(name) = name.filter(|n| valid_name(n)) else { st.metrics.refused_not_found.fetch_add(1, Ordering::Relaxed); return err_json(404, "link_not_found", "no live link with that name"); };
    match st.auth.check(&name, &key).await {
        Verdict::Allow => {}
        Verdict::Refuse { status, code, body } => {
            let c = match status { 401 => &st.metrics.refused_unauthorized, 403 => &st.metrics.refused_forbidden, 404 => &st.metrics.refused_not_found, _ => &st.metrics.refused_other };
            c.fetch_add(1, Ordering::Relaxed);
            return match body {
                Some(b) => Response::builder().status(StatusCode::from_u16(status).unwrap_or(StatusCode::BAD_GATEWAY)).header(header::CONTENT_TYPE, "application/json").body(Full::new(b)).unwrap(),
                None => err_json(status, code, match status { 401 => "a valid app key is required", 403 => "this link is turned off", 404 => "no live link with that name", _ => "refused" }),
            };
        }
        Verdict::Unavailable => return err_json(503, "auth_unavailable", "the link service could not be asked right now"),
    }

    let on_upgrade = hyper::upgrade::on(&mut req);
    let accept = derive_accept_key(&ws_key);
    let st2 = st.clone();
    tokio::spawn(async move {
        let Ok(up) = on_upgrade.await else { return };
        let cfg = WebSocketConfig::default()
            .read_buffer_size(4 * 1024) // 10k idle shops: the 128 KiB default would be 1.2 GB
            .write_buffer_size(0)        // WsIo flushes one message at a time
            .max_write_buffer_size(1 << 20)
            .max_message_size(Some(MAX_WS_MESSAGE))
            .max_frame_size(Some(MAX_WS_MESSAGE));
        let mut ws = WebSocketStream::from_raw_socket(TokioIo::new(up), Role::Server, Some(cfg)).await;
        if !offered {
            let _ = ws.close(Some(CloseFrame { code: CloseCode::Policy, reason: format!("subprotocol {SUBPROTOCOL} required").into() })).await;
            return;
        }
        run_session(st2, name, key, ws).await;
    });
    let mut r = Response::builder().status(StatusCode::SWITCHING_PROTOCOLS)
        .header(header::UPGRADE, "websocket").header(header::CONNECTION, "Upgrade").header(header::SEC_WEBSOCKET_ACCEPT, accept);
    if offered { r = r.header(header::SEC_WEBSOCKET_PROTOCOL, SUBPROTOCOL); }
    r.body(Full::new(Bytes::new())).unwrap()
}

/// Streams per session the yamux crate allows: above the 64-request limit, so a stream still being torn down never hits the
/// crate's hard cap (which would kill the whole session).
const MAX_STREAMS: usize = 96;
/// Receive window every stream is guaranteed (yamux wire default) and the extra budget all streams on one session share
/// for auto-tuning (response bytes in flight, per session, beyond the guaranteed windows).
const BASE_WINDOW: usize = 256 * 1024;
const GROWTH_BUDGET: usize = 8 << 20;
/// A shop (hashicorp) writes a data frame of up to the whole window as ONE websocket message, so the largest window a
/// stream can reach (BASE + GROWTH) plus the 12-byte header bounds the message size. Anything bigger is a protocol breach.
const MAX_WS_MESSAGE: usize = BASE_WINDOW + GROWTH_BUDGET + 64 * 1024;

fn yamux_config() -> yamux::Config {
    // hashicorp/yamux defaults on the wire (256 KiB initial window, version 0). This side adds window auto-tuning, bigger
    // data frames (fewer websocket messages) and the stream headroom above. The crate lets a stream's window grow only
    // into (connection cap - max_streams x 256 KiB - what other streams already took), so the cap MUST exceed that product
    // or every stream stays at 256 KiB (about 2.5 MiB/s per stream at 100 ms RTT). Order matters: the crate asserts the cap
    // against the stream count on every setter.
    let mut c = yamux::Config::default();
    c.set_max_num_streams(MAX_STREAMS);
    c.set_max_connection_receive_window(Some(MAX_STREAMS * BASE_WINDOW + GROWTH_BUDGET));
    c.set_split_send_size(64 * 1024);
    c
}

async fn run_session<S>(st: Arc<State>, name: String, key: String, ws: WebSocketStream<S>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let shared = Arc::new(Shared::default());
    let io = WsIo::new(ws, shared.clone(), true, Some(Keepalive { ping_every: st.ping_every, idle_timeout: st.idle_timeout }));
    let conn = yamux::Connection::new(io, yamux_config(), yamux::Mode::Client);
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let session = Session::new(Arc::from(name.as_str()), &st.zone, tx, shared.clone(), &st.hub.limits);
    st.hub.insert(session.clone());
    st.metrics.sessions.fetch_add(1, Ordering::Relaxed);
    st.metrics.sessions_total.fetch_add(1, Ordering::Relaxed);
    log("shop_connected", serde_json::json!({"name": name, "session": session.id}));

    // Helpers that end the session from outside the driver: the shop's GoAway, and the periodic key re-check.
    let watcher = {
        let (s, st) = (session.clone(), st.clone());
        tokio::spawn(async move {
            let recheck = st.recheck;
            let mut next = tokio::time::Instant::now() + recheck;
            loop {
                tokio::select! {
                    _ = s.shared.drain_notify.notified() => {
                        // The shop said GoAway: let its in-flight requests finish, then close.
                        s.drain(Duration::from_secs(30)).await;
                        return;
                    }
                    _ = tokio::time::sleep_until(next), if st.auth_rechecks() => {
                        next += recheck;
                        match st.auth.check(&s.name, &key).await {
                            Verdict::Allow | Verdict::Unavailable => {}
                            Verdict::Refuse { status, .. } => { log("shop_revoked", serde_json::json!({"name": &*s.name, "status": status})); s.close(); return; }
                        }
                    }
                }
            }
        })
    };

    let r = drive(conn, rx).await;
    watcher.abort();
    st.hub.remove(&session);
    st.metrics.sessions.fetch_sub(1, Ordering::Relaxed);
    log("shop_closed", serde_json::json!({"name": &*session.name, "session": session.id, "reason": match r { Ok(()) => "closed".to_string(), Err(e) => e.to_string() }}));
}

/// Bind helper shared with tests.
pub async fn bind(addr: &str) -> anyhow::Result<(TcpListener, SocketAddr)> {
    let l = TcpListener::bind(addr).await?;
    let a = l.local_addr()?;
    Ok((l, a))
}
