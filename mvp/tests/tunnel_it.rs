//! Integration tests for unicomm-relay TUNNEL mode with a Rust fake client (yamux SERVER over a websocket client).
//! The visitor leg runs plain (http://) here; TLS + the Go client are covered by tools/unitunnel/e2e.
use bytes::Bytes;
use futures_util::{future::poll_fn, StreamExt};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{combinators::BoxBody, BodyExt, Full, StreamBody};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{
    convert::Infallible,
    io,
    path::PathBuf,
    sync::{atomic::{AtomicUsize, Ordering::SeqCst}, Arc},
    time::{Duration, Instant},
};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream, sync::Semaphore};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_util::compat::FuturesAsyncReadCompatExt;
use unicomm_core::relay::{self, auth::Auth, tokens, tunnel::TunnelConfig, wsio::{Shared, WsIo}, Config, Relay};

type Body = BoxBody<Bytes, io::Error>;
const ZONE: &str = "tunnel.test";

fn tmpdir(tag: &str) -> PathBuf {
    static N: AtomicUsize = AtomicUsize::new(0);
    let d = std::env::temp_dir().join(format!("tunnel-it-{tag}-{}-{}", std::process::id(), N.fetch_add(1, SeqCst)));
    std::fs::create_dir_all(&d).unwrap();
    d
}

struct Rig { r: Relay, file: PathBuf }

async fn rig(f: impl FnOnce(&mut Config)) -> Rig {
    let file = tmpdir("reg").join("tokens.json");
    let store = Arc::new(tokens::TokenStore::open_with(&file, 20).unwrap());
    let mut c = Config::new(Auth::Tokens(store));
    c.plain = true;
    c.zone = ZONE.into();
    c.recheck = Duration::from_millis(100);
    c.limits.streams = 128;
    c.limits.per_minute = 100_000;
    c.limits.ip_per_minute = 100_000;
    let mut t = TunnelConfig::new("127.0.0.1:0");
    t.plain = true;
    c.tunnel = Some(t);
    f(&mut c);
    Rig { r: relay::start(c).await.unwrap(), file }
}

struct App { gate: Semaphore, hits: AtomicUsize }
impl Default for App { fn default() -> App { App { gate: Semaphore::new(0), hits: AtomicUsize::new(0) } } }

fn full(b: impl Into<Bytes>) -> Body { Full::new(b.into()).map_err(|e| match e {}).boxed() }

async fn app(mut req: Request<Incoming>, st: Arc<App>) -> Result<Response<Body>, Infallible> {
    st.hits.fetch_add(1, SeqCst);
    let path = req.uri().path().to_string();
    let q = req.uri().query().unwrap_or("").to_string();
    let arg = |k: &str| q.split('&').find_map(|kv| kv.strip_prefix(&format!("{k}="))).and_then(|v| v.parse::<usize>().ok());
    Ok(match path.as_str() {
        "/ws" => {
            let on = hyper::upgrade::on(&mut req);
            tokio::spawn(async move {
                if let Ok(up) = on.await {
                    let (mut r, mut w) = tokio::io::split(TokioIo::new(up));
                    let _ = tokio::io::copy(&mut r, &mut w).await;
                }
            });
            Response::builder().status(101).header("connection", "Upgrade").header("upgrade", "websocket").header("sec-websocket-accept", "x").body(full("")).unwrap()
        }
        "/stream" => {
            let s = futures_util::stream::unfold(0u8, |i| async move {
                if i >= 3 { return None; }
                if i > 0 { tokio::time::sleep(Duration::from_millis(150)).await; }
                Some((Ok::<_, io::Error>(http_body::Frame::data(Bytes::from(format!("chunk{i};")))), i + 1))
            });
            Response::new(BodyExt::boxed(StreamBody::new(s)))
        }
        "/big" => {
            let n = arg("n").unwrap_or(0);
            let chunk = Bytes::from(vec![7u8; 64 * 1024]);
            let chunks: Vec<_> = (0..n.div_ceil(chunk.len())).map(|i| { let len = (n - i * chunk.len()).min(chunk.len()); Ok::<_, io::Error>(http_body::Frame::data(chunk.slice(..len))) }).collect();
            Response::builder().header("content-length", n).body(BodyExt::boxed(StreamBody::new(futures_util::stream::iter(chunks)))).unwrap()
        }
        "/stall" => {
            let s = futures_util::stream::once(async { Ok::<_, io::Error>(http_body::Frame::data(Bytes::from_static(b"first;"))) }).chain(futures_util::stream::pending());
            Response::new(BodyExt::boxed(StreamBody::new(s)))
        }
        "/gate" => { let _ = st.gate.acquire().await.map(|p| p.forget()); Response::new(full("released")) }
        "/upload" => {
            let n = req.into_body().collect().await.map(|c| c.to_bytes().len()).unwrap_or(0);
            Response::new(full(n.to_string()))
        }
        _ => {
            let headers: serde_json::Map<String, serde_json::Value> = req.headers().iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("?").into())).collect();
            let j = serde_json::json!({"method": req.method().as_str(), "uri": req.uri().to_string(), "headers": headers});
            Response::builder().header("content-type", "application/json").header("connection", "close").body(full(j.to_string())).unwrap()
        }
    })
}

struct Client { st: Arc<App>, #[allow(dead_code)] task: tokio::task::JoinHandle<()> }

async fn dial(r: &Relay, name: &str, token: &str) -> Result<Client, (u16, String)> {
    let tcp = TcpStream::connect(r.shop_addr).await.unwrap();
    let mut req = format!("ws://127.0.0.1:{}/v1/relay?name={name}", r.shop_addr.port()).into_client_request().unwrap();
    req.headers_mut().insert("Authorization", format!("Bearer {token}").parse().unwrap());
    req.headers_mut().insert("Sec-WebSocket-Protocol", "ownshop-relay.v1".parse().unwrap());
    match tokio_tungstenite::client_async(req, tcp).await {
        Ok((ws, _)) => {
            let st = Arc::new(App::default());
            let io = WsIo::new(ws, Arc::new(Shared::default()), false, None);
            let mut conn = yamux::Connection::new(io, yamux::Config::default(), yamux::Mode::Server);
            let st2 = st.clone();
            let task = tokio::spawn(async move {
                while let Some(Ok(stream)) = poll_fn(|cx| conn.poll_next_inbound(cx)).await {
                    let st = st2.clone();
                    tokio::spawn(async move {
                        let _ = hyper::server::conn::http1::Builder::new()
                            .serve_connection(TokioIo::new(stream.compat()), service_fn(move |r| app(r, st.clone())))
                            .with_upgrades()
                            .await;
                    });
                }
            });
            Ok(Client { st, task })
        }
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => Err((resp.status().as_u16(), String::new())),
        Err(e) => panic!("dial: {e}"),
    }
}

async fn tunnel(g: &Rig, name: &str) -> Client {
    let tok = tokens::add(&g.file, name).unwrap();
    wait_known(g, name).await;
    let c = dial(&g.r, name, &tok).await.map_err(|e| format!("{e:?}")).unwrap();
    for _ in 0..400 {
        if matches!(g.r.hub().lookup(name), relay::session::Lookup::Live(_)) { return c; }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("session never live");
}

async fn wait_known(g: &Rig, name: &str) {
    let relay::auth::Auth::Tokens(t) = &g.r.state.auth else { unreachable!() };
    for _ in 0..400 { if t.known(name) { return; } tokio::time::sleep(Duration::from_millis(10)).await; }
    panic!("registry never learned {name}");
}

struct Reply { status: StatusCode, headers: HeaderMap, body: Bytes }
impl Reply {
    fn text(&self) -> String { String::from_utf8_lossy(&self.body).into_owned() }
    fn json(&self) -> serde_json::Value { serde_json::from_slice(&self.body).unwrap_or_else(|e| panic!("{e}: {}", self.text())) }
}

async fn visit(g: &Rig, host: &str, method: &str, path: &str, hdrs: &[(&str, &str)], body: Vec<u8>) -> Reply {
    let tcp = TcpStream::connect(g.r.public_addr.unwrap()).await.unwrap();
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(conn);
    let mut b = Request::builder().method(method).uri(path).header("host", host);
    for (k, v) in hdrs { b = b.header(*k, *v); }
    let resp = tx.send_request(b.body(Full::new(Bytes::from(body))).unwrap()).await.unwrap();
    let (p, body) = resp.into_parts();
    Reply { status: p.status, headers: p.headers, body: body.collect().await.map(|c| c.to_bytes()).unwrap_or_default() }
}
async fn get(g: &Rig, name: &str, path: &str) -> Reply { visit(g, &format!("{name}.{ZONE}"), "GET", path, &[], vec![]).await }

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn routes_by_host_forwards_everything_and_rewrites_identity() {
    let g = rig(|_| {}).await;
    let c = tunnel(&g, "rosa").await;
    let rep = visit(&g, "ROSA.tunnel.test", "POST", "/admin/x?y=%20z", &[
        ("x-forwarded-for", "6.6.6.6"), ("forwarded", "for=6.6.6.6"), ("x-real-ip", "6.6.6.6"), ("x-forwarded-proto", "ftp"), ("cf-connecting-ip", "6.6.6.6"),
        ("cookie", "a=b"), ("te", "trailers"), ("connection", "x-secret"), ("x-secret", "1"),
    ], b"hi".to_vec()).await;
    assert_eq!(rep.status, 200, "{}", rep.text());
    let j = rep.json();
    let h = &j["headers"];
    assert_eq!(j["method"], "POST");
    assert_eq!(j["uri"], "/admin/x?y=%20z", "no allowlist: /admin goes through");
    assert_eq!(h["host"], "ROSA.tunnel.test", "the visitor's Host is kept");
    assert_eq!(h["x-forwarded-host"], "ROSA.tunnel.test");
    assert_eq!(h["x-forwarded-proto"], "http", "plain test listener; a TLS listener says https");
    assert_eq!(h["x-forwarded-for"], "127.0.0.1", "the TCP peer, never the visitor's claim");
    assert_eq!(h["cookie"], "a=b");
    for gone in ["forwarded", "x-real-ip", "cf-connecting-ip", "te", "x-secret"] { assert!(h.get(gone).is_none(), "{gone} leaked: {h}"); }
    assert_eq!(h["connection"], "close");
    assert_eq!(c.st.hits.load(SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn friendly_pages_unknown_offline_and_wrong_host() {
    let g = rig(|_| {}).await;
    let t = Instant::now();
    let rep = get(&g, "nobody", "/").await;
    assert_eq!(rep.status, 404);
    assert_eq!(rep.headers["x-tunnel-status"], "no_such_tunnel");
    assert!(rep.text().contains("<h1>No such tunnel</h1>"), "{}", rep.text());
    assert!(t.elapsed() < Duration::from_millis(500), "unknown names are never held");
    // registered but not connected: the offline page, 502, no hold (never connected, so not recently dropped)
    tokens::add(&g.file, "sleepy").unwrap();
    wait_known(&g, "sleepy").await;
    let rep = get(&g, "sleepy", "/").await;
    assert_eq!(rep.status, 502);
    assert_eq!(rep.headers["x-tunnel-status"], "tunnel_offline");
    assert!(rep.text().contains("Tunnel offline") && rep.text().contains("sleepy"));
    let rep = visit(&g, "sleepy.tunnel.test", "GET", "/", &[("accept", "application/json")], vec![]).await;
    assert_eq!(rep.status, 502);
    assert_eq!(rep.json()["error"], "tunnel_offline");
    assert_eq!(visit(&g, "evil.example.com", "GET", "/", &[], vec![]).await.status, 404);
    assert_eq!(visit(&g, "a.b.tunnel.test", "GET", "/", &[], vec![]).await.status, 404);
    let up = visit(&g, "tunnel.test", "GET", "/up", &[], vec![]).await;
    assert_eq!((up.status.as_u16(), up.text()), (200, "ok".into()));
    assert_eq!(visit(&g, "tunnel.test", "GET", "/metrics", &[], vec![]).await.status, 404, "/metrics is not on the public listener");
    let m = get_metrics(&g).await;
    assert!(m.contains("unicomm_relay_requests_total{outcome=\"shop_offline\"} 2"), "{m}");
}

async fn get_metrics(g: &Rig) -> String {
    let tcp = TcpStream::connect(&g.r.forward_addr).await.unwrap();
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(conn);
    let resp = tx.send_request(Request::get("/metrics").header("host", "x").body(Full::new(Bytes::new())).unwrap()).await.unwrap();
    String::from_utf8(resp.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bodies_stream_both_ways_and_nothing_caps_them_by_default() {
    let g = rig(|_| {}).await;
    let _c = tunnel(&g, "rosa").await;
    // response streams: the first chunk arrives long before the last
    let tcp = TcpStream::connect(g.r.public_addr.unwrap()).await.unwrap();
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(conn);
    let t = Instant::now();
    let resp = tx.send_request(Request::get("/stream").header("host", "rosa.tunnel.test").body(Full::new(Bytes::new())).unwrap()).await.unwrap();
    let mut body = resp.into_body();
    let first = body.frame().await.unwrap().unwrap();
    let t_first = t.elapsed();
    assert_eq!(first.into_data().unwrap(), "chunk0;");
    let mut rest = vec![];
    while let Some(f) = body.frame().await { rest.extend(f.unwrap().into_data().unwrap()); }
    assert_eq!(rest, b"chunk1;chunk2;");
    assert!(t_first < Duration::from_millis(120) && t.elapsed() >= Duration::from_millis(290), "first {t_first:?} total {:?}", t.elapsed());
    // 25 MiB response (the OwnShop relay would cut it at 10 MiB) and a 20 MiB upload
    let rep = get(&g, "rosa", "/big?n=26214400").await;
    assert_eq!((rep.status.as_u16(), rep.body.len()), (200, 26214400));
    let rep = visit(&g, "rosa.tunnel.test", "POST", "/upload", &[], vec![1u8; 20 << 20]).await;
    assert_eq!((rep.status.as_u16(), rep.text()), (200, (20u64 << 20).to_string()));
    // an explicit cap still applies
    let g2 = rig(|c| { c.tunnel.as_mut().unwrap().req_body = 1000; c.tunnel.as_mut().unwrap().resp_body = 1000; }).await;
    let _c2 = tunnel(&g2, "rosa").await;
    assert_eq!(visit(&g2, "rosa.tunnel.test", "POST", "/upload", &[], vec![0; 2000]).await.status, 413);
    assert_eq!(get(&g2, "rosa", "/big?n=5000").await.status, 502);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn websocket_upgrade_is_a_byte_pipe() {
    let g = rig(|_| {}).await;
    let _c = tunnel(&g, "rosa").await;
    let mut s = TcpStream::connect(g.r.public_addr.unwrap()).await.unwrap();
    s.write_all(b"GET /ws HTTP/1.1\r\nHost: rosa.tunnel.test\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").await.unwrap();
    let mut head = vec![];
    let mut b = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") { s.read_exact(&mut b).await.unwrap(); head.push(b[0]); }
    let head = String::from_utf8(head).unwrap().to_ascii_lowercase();
    assert!(head.starts_with("http/1.1 101"), "{head}");
    assert!(head.contains("upgrade: websocket") && head.contains("connection: upgrade"), "{head}");
    for i in 0..50 {
        let msg = format!("frame-{i}-{}", "x".repeat(i * 100));
        s.write_all(msg.as_bytes()).await.unwrap();
        let mut got = vec![0u8; msg.len()];
        s.read_exact(&mut got).await.unwrap();
        assert_eq!(got, msg.as_bytes());
    }
    let m = get_metrics(&g).await;
    assert!(m.contains("unicomm_relay_tunnel_upgrades_open 1"), "{m}");
    drop(s);
    for _ in 0..100 {
        if get_metrics(&g).await.contains("unicomm_relay_tunnel_upgrades_open 0") { return; }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("upgrade pipe never closed after the visitor left");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_cuts_the_session_at_once_and_blocks_the_redial() {
    let g = rig(|_| {}).await;
    let tok = tokens::add(&g.file, "rosa").unwrap();
    wait_known(&g, "rosa").await;
    let _c = dial(&g.r, "rosa", &tok).await.unwrap();
    for _ in 0..200 { if matches!(g.r.hub().lookup("rosa"), relay::session::Lookup::Live(_)) { break; } tokio::time::sleep(Duration::from_millis(5)).await; }
    assert_eq!(get(&g, "rosa", "/").await.status, 200);
    let t = Instant::now();
    tokens::revoke(&g.file, "rosa").unwrap();
    loop {
        if matches!(g.r.hub().lookup("rosa"), relay::session::Lookup::None) { break; }
        assert!(t.elapsed() < Duration::from_secs(5), "revoked session still live after 5 s");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let cut = t.elapsed();
    let t2 = Instant::now();
    let rep = get(&g, "rosa", "/").await;
    assert_eq!(rep.status, 404, "revoked name: the registry says no, immediately (not a 15 s hold)");
    assert!(t2.elapsed() < Duration::from_millis(500));
    assert_eq!(dial(&g.r, "rosa", &tok).await.err().map(|e| e.0), Some(401), "the old token cannot redial");
    eprintln!("revoke -> session gone in {cut:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn revoke_fails_requests_and_streams_in_flight_at_once() {
    // yamux never wakes the readers of streams still open after a graceful close; the guarded streams must fail instead
    let g = rig(|_| {}).await;
    let c = tunnel(&g, "rosa").await;
    let addr = g.r.public_addr.unwrap();
    // one request waiting for its response head, one streaming a body that never ends
    let head = tokio::spawn(async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(conn);
        let t = Instant::now();
        let r = tx.send_request(Request::get("/gate").header("host", "rosa.tunnel.test").body(Full::new(Bytes::new())).unwrap()).await;
        (r.map(|r| r.status()).ok(), t.elapsed())
    });
    let body = tokio::spawn(async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(conn);
        let resp = tx.send_request(Request::get("/stall").header("host", "rosa.tunnel.test").body(Full::new(Bytes::new())).unwrap()).await.unwrap();
        let mut b = resp.into_body();
        assert_eq!(b.frame().await.unwrap().unwrap().into_data().unwrap(), "first;");
        let t = Instant::now();
        let end = b.frame().await; // pending forever unless the relay cuts it
        (end.is_none() || end.is_some_and(|e| e.is_err()), t.elapsed())
    });
    for _ in 0..200 { if c.st.hits.load(SeqCst) >= 2 { break; } tokio::time::sleep(Duration::from_millis(10)).await; }
    assert_eq!(c.st.hits.load(SeqCst), 2);
    tokens::revoke(&g.file, "rosa").unwrap();
    let (st, took) = tokio::time::timeout(Duration::from_secs(5), head).await.expect("head request hung after the revoke").unwrap();
    assert!(took < Duration::from_secs(4), "{took:?}");
    assert!(st.is_none_or(|s| s == StatusCode::BAD_GATEWAY || s == StatusCode::NOT_FOUND), "{st:?}");
    let (cut, took) = tokio::time::timeout(Duration::from_secs(5), body).await.expect("streaming body hung after the revoke").unwrap();
    assert!(cut && took < Duration::from_secs(4), "{cut} {took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_tunnel_is_held_for_a_redial_but_a_revoked_one_is_not() {
    let g = rig(|c| c.limits.hold = Duration::from_secs(5)).await;
    let tok = tokens::add(&g.file, "rosa").unwrap();
    wait_known(&g, "rosa").await;
    let c = dial(&g.r, "rosa", &tok).await.unwrap();
    for _ in 0..200 { if matches!(g.r.hub().lookup("rosa"), relay::session::Lookup::Live(_)) { break; } tokio::time::sleep(Duration::from_millis(5)).await; }
    // the client drops: a visitor waits for the redial and gets served by it
    c.task.abort();
    drop(c);
    for _ in 0..200 { if matches!(g.r.hub().lookup("rosa"), relay::session::Lookup::None) { break; } tokio::time::sleep(Duration::from_millis(10)).await; }
    let waiter = { let (addr, host) = (g.r.public_addr.unwrap(), "rosa.tunnel.test"); tokio::spawn(async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(conn);
        let t = Instant::now();
        let st = tx.send_request(Request::get("/").header("host", host).body(Full::new(Bytes::new())).unwrap()).await.unwrap().status();
        (st, t.elapsed())
    }) };
    tokio::time::sleep(Duration::from_millis(300)).await;
    let _c2 = dial(&g.r, "rosa", &tok).await.unwrap();
    let (st, took) = waiter.await.unwrap();
    assert_eq!(st, 200, "held visitor served after the redial");
    assert!(took >= Duration::from_millis(250) && took < Duration::from_secs(3), "{took:?}");
    // now drop again and revoke while a visitor is waiting: released at once with 404, not after the 5 s hold
    for _ in 0..200 { if matches!(g.r.hub().lookup("rosa"), relay::session::Lookup::Live(_)) { break; } tokio::time::sleep(Duration::from_millis(10)).await; }
    g.r.hub().sessions().into_iter().for_each(|s| s.close());
    for _ in 0..200 { if matches!(g.r.hub().lookup("rosa"), relay::session::Lookup::None) { break; } tokio::time::sleep(Duration::from_millis(10)).await; }
    let waiter = { let (addr, host) = (g.r.public_addr.unwrap(), "rosa.tunnel.test"); tokio::spawn(async move {
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(conn);
        let t = Instant::now();
        let st = tx.send_request(Request::get("/").header("host", host).body(Full::new(Bytes::new())).unwrap()).await.unwrap().status();
        (st, t.elapsed())
    }) };
    tokio::time::sleep(Duration::from_millis(200)).await;
    tokens::revoke(&g.file, "rosa").unwrap();
    let (st, took) = waiter.await.unwrap();
    assert_eq!(st, 404);
    assert!(took < Duration::from_secs(2), "revoked name was held for {took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_name_limits_busy_rate_and_allowlist() {
    // concurrent streams
    let g = rig(|c| c.limits.streams = 2).await;
    let c = tunnel(&g, "rosa").await;
    let held: Vec<_> = (0..2).map(|_| { let g2 = g.r.public_addr.unwrap(); tokio::spawn(async move {
        let tcp = TcpStream::connect(g2).await.unwrap();
        let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
        tokio::spawn(conn);
        tx.send_request(Request::get("/gate").header("host", "rosa.tunnel.test").body(Full::new(Bytes::new())).unwrap()).await.unwrap().status()
    }) }).collect();
    for _ in 0..200 { if c.st.hits.load(SeqCst) >= 2 { break; } tokio::time::sleep(Duration::from_millis(10)).await; }
    let busy = get(&g, "rosa", "/").await;
    assert_eq!(busy.status, 503);
    assert_eq!(busy.headers["x-tunnel-status"], "tunnel_busy");
    c.st.gate.add_permits(2);
    for h in held { assert_eq!(h.await.unwrap(), 200); }
    assert_eq!(get(&g, "rosa", "/").await.status, 200, "slots come back");
    // per minute
    let g = rig(|c| c.limits.per_minute = 3).await;
    let _c = tunnel(&g, "rosa").await;
    let codes: Vec<_> = futures_util::future::join_all((0..5).map(|_| get(&g, "rosa", "/"))).await.into_iter().map(|r| r.status.as_u16()).collect();
    assert_eq!(codes.iter().filter(|c| **c == 200).count(), 3, "{codes:?}");
    assert_eq!(codes.iter().filter(|c| **c == 429).count(), 2, "{codes:?}");
    // per visitor address
    let g = rig(|c| c.limits.ip_per_minute = 2).await;
    let _c = tunnel(&g, "rosa").await;
    let codes: Vec<_> = futures_util::future::join_all((0..4).map(|_| get(&g, "rosa", "/"))).await.into_iter().map(|r| r.status.as_u16()).collect();
    assert_eq!((codes.iter().filter(|c| **c == 200).count(), codes.iter().filter(|c| **c == 429).count()), (2, 2), "{codes:?}");
    // allowlist is opt-in
    let g = rig(|c| c.tunnel.as_mut().unwrap().allowlist = true).await;
    let _c = tunnel(&g, "rosa").await;
    assert_eq!(get(&g, "rosa", "/admin").await.status, 404);
    assert_eq!(get(&g, "rosa", "/chat").await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_hundred_concurrent_requests_all_succeed_and_are_isolated_per_name() {
    let g = rig(|_| {}).await;
    let _a = tunnel(&g, "alpha").await;
    let _b = tunnel(&g, "bravo").await;
    let rs = futures_util::future::join_all((0..100).map(|i| { let g = &g; async move {
        let n = if i % 2 == 0 { "alpha" } else { "bravo" };
        let r = get(g, n, &format!("/who?i={i}")).await;
        (n, r)
    } })).await;
    for (n, r) in rs {
        assert_eq!(r.status, 200);
        assert_eq!(r.json()["headers"]["host"], format!("{n}.tunnel.test"));
    }
    let m = get_metrics(&g).await;
    assert!(m.contains("unicomm_relay_sessions 2"), "{m}");
    // keep StreamExt in scope for the helper above
    let _ = futures_util::stream::iter([1]).next().await;
}
