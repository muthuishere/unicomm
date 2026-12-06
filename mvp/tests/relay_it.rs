//! Integration tests for unicomm-relay with a Rust fake shop (yamux SERVER over a websocket client).
//! Interop with hashicorp/yamux (the real Go shop client) is checked separately in Go; see mvp/README.md.
use bytes::Bytes;
use futures_util::{future::poll_fn, StreamExt};
use http::{HeaderMap, Request, Response, StatusCode};
use http_body_util::{combinators::BoxBody, BodyExt, Full, StreamBody};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::TokioIo;
use std::{
    convert::Infallible,
    io,
    net::SocketAddr,
    sync::{atomic::{AtomicUsize, Ordering::SeqCst}, Arc, Mutex, Once},
    time::{Duration, Instant},
};
use tokio::{net::TcpStream, sync::Semaphore, task::JoinHandle};
use tokio_tungstenite::{tungstenite::client::IntoClientRequest, WebSocketStream};
use tokio_util::compat::FuturesAsyncReadCompatExt;
use unicomm_core::relay::{
    self,
    auth::Auth,
    wsio::{Shared, WsIo},
    Config, Relay,
};

type Body = BoxBody<Bytes, io::Error>;
const GOAWAY: &[u8] = &[0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

// ---------- relay + fake shop helpers ----------

fn keys() -> Auth { Auth::Keys([("rosa".to_string(), "k-rosa".to_string()), ("other".to_string(), "k-other".to_string())].into()) }

async fn start(f: impl FnOnce(&mut Config)) -> Relay {
    let mut c = Config::new(keys());
    c.plain = true;
    f(&mut c);
    relay::start(c).await.unwrap()
}

struct ShopState {
    hits: AtomicUsize,
    /// requests to /products?gate=1 wait for a permit here
    gate: Semaphore,
    seen: Mutex<Vec<HeaderMap>>,
}
impl Default for ShopState {
    fn default() -> Self { ShopState { hits: AtomicUsize::new(0), gate: Semaphore::new(0), seen: Mutex::new(vec![]) } }
}

struct Shop {
    shared: Arc<Shared>,
    st: Arc<ShopState>,
    task: JoinHandle<()>,
}

fn body_of(b: impl Into<Bytes>) -> Body { Full::new(b.into()).map_err(|e| match e {}).boxed() }

fn pattern(n: usize) -> Vec<u8> { (0..n).map(|i| (i % 251) as u8).collect() }

async fn shop_handler(req: Request<Incoming>, st: Arc<ShopState>) -> Result<Response<Body>, Infallible> {
    st.hits.fetch_add(1, SeqCst);
    st.seen.lock().unwrap().push(req.headers().clone());
    let path = req.uri().path().to_string();
    let q = req.uri().query().unwrap_or("").to_string();
    let arg = |k: &str| q.split('&').find_map(|kv| kv.strip_prefix(&format!("{k}="))).and_then(|v| v.parse::<usize>().ok());
    let method = req.method().to_string();
    let uri = req.uri().to_string();
    let headers: serde_json::Map<String, serde_json::Value> = req.headers().iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("?").into())).collect();
    Ok(match path.as_str() {
        "/products" => {
            if arg("gate").is_some() { let _ = st.gate.acquire().await.map(|p| p.forget()); }
            if let Some(ms) = arg("ms") { tokio::time::sleep(Duration::from_millis(ms as u64)).await; }
            Response::new(body_of("slept"))
        }
        "/chat" if arg("size").is_some() => {
            let n = arg("size").unwrap_or(0);
            Response::builder().header("content-length", n).body(body_of(pattern(n))).unwrap()
        }
        "/img/big" => {
            let n = arg("n").unwrap_or(0);
            Response::builder().header("content-length", n).body(body_of(pattern(n))).unwrap()
        }
        "/img/chunked" => {
            let n = arg("n").unwrap_or(0);
            let data = pattern(n);
            let chunks: Vec<_> = data.chunks(32 * 1024).map(|c| Ok::<_, io::Error>(http_body::Frame::data(Bytes::copy_from_slice(c)))).collect();
            Response::new(BodyExt::boxed(StreamBody::new(futures_util::stream::iter(chunks))))
        }
        "/img/stall" => {
            let s = futures_util::stream::once(async { Ok::<_, io::Error>(http_body::Frame::data(Bytes::from_static(b"0123456789"))) }).chain(futures_util::stream::pending());
            Response::new(BodyExt::boxed(StreamBody::new(s)))
        }
        "/api/image/hang" => { futures_util::future::pending::<()>().await; unreachable!() }
        "/api/me" => Response::builder().status(arg("status").unwrap_or(200) as u16).header("x-shop", "yes").header("connection", "close").body(body_of("me")).unwrap(),
        "/api/send" => {
            let b = req.into_body().collect().await.map(|c| c.to_bytes()).unwrap_or_default();
            let sum: u64 = b.iter().map(|x| *x as u64).sum();
            Response::new(body_of(format!("{{\"len\":{},\"sum\":{sum}}}", b.len())))
        }
        _ => {
            let blen = req.into_body().collect().await.map(|c| c.to_bytes().len()).unwrap_or(0);
            let j = serde_json::json!({"method": method, "uri": uri, "headers": headers, "body_len": blen});
            Response::builder().header("content-type", "application/json").body(body_of(j.to_string())).unwrap()
        }
    })
}

fn spawn_shop<S>(ws: WebSocketStream<S>) -> Shop
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    spawn_shop_with(ws, yamux::Config::default())
}

fn spawn_shop_with<S>(ws: WebSocketStream<S>, cfg: yamux::Config) -> Shop
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let shared = Arc::new(Shared::default());
    let st = Arc::new(ShopState::default());
    let io = WsIo::new(ws, shared.clone(), false, None);
    let mut conn = yamux::Connection::new(io, cfg, yamux::Mode::Server);
    let st2 = st.clone();
    let task = tokio::spawn(async move {
        while let Some(Ok(stream)) = poll_fn(|cx| conn.poll_next_inbound(cx)).await {
            let st = st2.clone();
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream.compat()), service_fn(move |r| shop_handler(r, st.clone())))
                    .await;
            });
        }
    });
    Shop { shared, st, task }
}

fn ws_request(addr: SocketAddr, scheme: &str, host: &str, name: &str, key: Option<&str>, proto: bool) -> http::Request<()> {
    let mut req = format!("{scheme}://{host}:{}/v1/relay?name={name}", addr.port()).into_client_request().unwrap();
    if let Some(k) = key { req.headers_mut().insert("Authorization", format!("Bearer {k}").parse().unwrap()); }
    if proto { req.headers_mut().insert("Sec-WebSocket-Protocol", "ownshop-relay.v1".parse().unwrap()); }
    req
}

/// Dial as a shop. Err(status) when the relay refused before the upgrade.
async fn dial(r: &Relay, name: &str, key: Option<&str>) -> Result<Shop, (u16, String)> {
    let tcp = TcpStream::connect(r.shop_addr).await.unwrap();
    match tokio_tungstenite::client_async(ws_request(r.shop_addr, "ws", "127.0.0.1", name, key, true), tcp).await {
        Ok((ws, resp)) => {
            assert_eq!(resp.headers().get("sec-websocket-protocol").unwrap(), "ownshop-relay.v1");
            Ok(spawn_shop(ws))
        }
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            let b = resp.body().as_ref().map(|b| String::from_utf8_lossy(b).into_owned()).unwrap_or_default();
            Err((resp.status().as_u16(), b))
        }
        Err(e) => panic!("dial: {e}"),
    }
}

async fn shop(r: &Relay, name: &str) -> Shop {
    let key = if name == "rosa" { "k-rosa" } else { "k-other" };
    let s = dial(r, name, Some(key)).await.map_err(|e| format!("{e:?}")).unwrap();
    wait_live(r, name).await;
    s
}

async fn wait_live(r: &Relay, name: &str) {
    for _ in 0..400 {
        if matches!(r.hub().lookup(name), relay::session::Lookup::Live(_)) { return; }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("session {name} never became live");
}

async fn wait_for(what: &str, mut f: impl FnMut() -> bool) {
    for _ in 0..600 {
        if f() { return; }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("timed out waiting for {what}");
}

struct Reply { status: StatusCode, headers: HeaderMap, body: Result<Bytes, String> }
impl Reply {
    fn text(&self) -> String { String::from_utf8_lossy(self.body.as_ref().unwrap()).into_owned() }
    fn json(&self) -> serde_json::Value { serde_json::from_slice(self.body.as_ref().unwrap()).unwrap() }
}

async fn fwd(addr: &str, method: &str, path: &str, hdrs: &[(&str, &str)], body: Vec<u8>) -> Reply {
    let tcp = TcpStream::connect(addr).await.unwrap();
    fwd_on(tcp, method, path, hdrs, body).await
}

async fn fwd_on<I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(io: I, method: &str, path: &str, hdrs: &[(&str, &str)], body: Vec<u8>) -> Reply {
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await.unwrap();
    tokio::spawn(conn);
    let mut b = Request::builder().method(method).uri(path).header("host", "relay");
    for (k, v) in hdrs { b = b.header(*k, *v); }
    let resp = tx.send_request(b.body(Full::new(Bytes::from(body))).unwrap()).await.unwrap();
    let (p, body) = resp.into_parts();
    let body = body.collect().await.map(|c| c.to_bytes()).map_err(|e| e.to_string());
    Reply { status: p.status, headers: p.headers, body }
}

async fn get(r: &Relay, name: &str, path: &str) -> Reply { fwd(&r.forward_addr, "GET", path, &[("x-relay-name", name)], vec![]).await }

// ---------- tests ----------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn roundtrip_rewrites_headers_like_the_go_relay() {
    let r = start(|_| {}).await;
    let s = shop(&r, "rosa").await;
    let rep = fwd(&r.forward_addr, "GET", "/chat?x=1&y=%20z", &[
        ("x-relay-name", "ROSA"), ("cf-connecting-ip", "203.0.113.9"), ("x-forwarded-for", "6.6.6.6"), ("forwarded", "for=6.6.6.6"), ("x-links-relay-hop", "1.abc"),
        ("x-ownshop-host", "evil.example"), ("x-real-ip", "6.6.6.6"), ("cf-ray", "abc"), ("cf-ipcountry", "XX"), ("x-forwarded-proto", "http"), ("cookie", "a=b"), ("accept", "text/html"),
    ], vec![]).await;
    assert_eq!(rep.status, 200, "{}", rep.text());
    let j = rep.json();
    let h = &j["headers"];
    assert_eq!(j["method"], "GET");
    assert_eq!(j["uri"], "/chat?x=1&y=%20z", "origin-form target, query intact");
    assert_eq!(h["host"], "rosa.ownshopai.store");
    assert_eq!(h["x-forwarded-host"], "rosa.ownshopai.store");
    assert_eq!(h["x-forwarded-proto"], "https", "visitor-supplied value is replaced");
    assert_eq!(h["cf-connecting-ip"], "203.0.113.9");
    assert_eq!(h["connection"], "close");
    assert_eq!(h["cookie"], "a=b");
    assert_eq!(h["accept"], "text/html");
    for gone in ["x-relay-name", "x-forwarded-for", "forwarded", "x-links-relay-hop", "x-ownshop-host", "x-real-ip", "cf-ray", "cf-ipcountry"] {
        assert!(h.get(gone).is_none(), "{gone} must not reach the shop: {h}");
    }
    assert_eq!(s.st.hits.load(SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn response_headers_pass_and_hop_by_hop_do_not() {
    let r = start(|_| {}).await;
    let _s = shop(&r, "rosa").await;
    let rep = get(&r, "rosa", "/api/me?status=201").await;
    assert_eq!(rep.status, 201);
    assert_eq!(rep.headers["x-shop"], "yes");
    assert_eq!(rep.text(), "me");
    // the shop said "connection: close"; that must not close the visitor-side keep-alive connection
    let tcp = TcpStream::connect(&r.forward_addr).await.unwrap();
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(conn);
    for _ in 0..3 {
        let req = Request::get("/api/me").header("host", "relay").header("x-relay-name", "rosa").body(Full::new(Bytes::new())).unwrap();
        tx.ready().await.expect("forward leg keeps the connection alive");
        let resp = tx.send_request(req).await.unwrap();
        assert_eq!(resp.status(), 200);
        resp.into_body().collect().await.unwrap();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_allowlisted_paths_reach_the_shop() {
    let r = start(|_| {}).await;
    let s = shop(&r, "rosa").await;
    for (m, p) in [("GET", "/admin"), ("GET", "/api/queue"), ("POST", "/"), ("DELETE", "/chat"), ("GET", "/img/a/b"), ("GET", "/img/..%2f"), ("GET", "/api/image/a.b"), ("PUT", "/api/send")] {
        let rep = fwd(&r.forward_addr, m, p, &[("x-relay-name", "rosa")], vec![]).await;
        assert_eq!(rep.status, 404, "{m} {p}");
    }
    assert_eq!(s.st.hits.load(SeqCst), 0, "refused paths must never reach the shop");
    let rep = get(&r, "rosa", "/chat").await;
    assert_eq!(rep.status, 200);
    let rep = fwd(&r.forward_addr, "HEAD", "/chat", &[("x-relay-name", "rosa")], vec![]).await;
    assert_eq!(rep.status, 200);
    assert_eq!(s.st.hits.load(SeqCst), 2);
    // missing or bad X-Relay-Name
    assert_eq!(fwd(&r.forward_addr, "GET", "/chat", &[], vec![]).await.status, 400);
    assert_eq!(fwd(&r.forward_addr, "GET", "/chat", &[("x-relay-name", "a.b")], vec![]).await.status, 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shop_dial_refusals_before_the_upgrade() {
    let r = start(|_| {}).await;
    let (st, body) = dial(&r, "rosa", None).await.err().unwrap();
    assert_eq!(st, 401, "{body}");
    assert!(body.contains("\"unauthorized\""), "go-shaped error body: {body}");
    assert_eq!(dial(&r, "rosa", Some("wrong")).await.err().unwrap().0, 401);
    let (st, body) = dial(&r, "nobody", Some("k-rosa")).await.err().unwrap();
    assert_eq!(st, 404, "{body}");
    assert!(body.contains("link_not_found"));
    assert_eq!(dial(&r, "bad_name", Some("k-rosa")).await.err().unwrap().0, 404);
    // no subprotocol: upgraded, then closed (policy violation) like the Go server
    let tcp = TcpStream::connect(r.shop_addr).await.unwrap();
    let (mut ws, _) = tokio_tungstenite::client_async(ws_request(r.shop_addr, "ws", "127.0.0.1", "rosa", Some("k-rosa"), false), tcp).await.unwrap();
    match tokio::time::timeout(Duration::from_secs(2), ws.next()).await.unwrap() {
        Some(Ok(tokio_tungstenite::tungstenite::Message::Close(Some(f)))) => assert_eq!(u16::from(f.code), 1008),
        other => panic!("expected close 1008, got {other:?}"),
    }
    // not a websocket upgrade
    let rep = fwd(&r.shop_addr.to_string(), "GET", "/v1/relay?name=rosa", &[("authorization", "Bearer k-rosa")], vec![]).await;
    assert_eq!(rep.status, 426);
    assert_eq!(fwd(&r.shop_addr.to_string(), "GET", "/up", &[], vec![]).await.status, 200);
    assert_eq!(fwd(&r.shop_addr.to_string(), "GET", "/chat", &[], vec![]).await.status, 404, "the shop leg serves nothing else");
    let m = r.metrics().render();
    assert!(m.contains("unicomm_relay_refused_total{status=\"401\"} 2"), "{m}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn newer_connection_replaces_the_older_one() {
    let r = start(|_| {}).await;
    let old = shop(&r, "rosa").await;
    assert_eq!(get(&r, "rosa", "/chat").await.status, 200);
    let new = shop(&r, "rosa").await;
    tokio::time::timeout(Duration::from_secs(3), old.task).await.expect("old session closed").unwrap();
    for _ in 0..5 { assert_eq!(get(&r, "rosa", "/chat").await.status, 200); }
    assert_eq!(old.st.hits.load(SeqCst), 1);
    assert_eq!(new.st.hits.load(SeqCst), 5, "everything after the replace goes to the new session");
    assert_eq!(r.metrics().sessions.load(SeqCst), 1, "the old session's teardown must not evict its successor, or double count");
    assert_eq!(r.metrics().replaced_total.load(SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn never_seen_shop_is_offline_at_once() {
    let r = start(|_| {}).await;
    let t = Instant::now();
    let rep = get(&r, "ghost", "/chat").await;
    assert!(t.elapsed() < Duration::from_millis(500), "no hold for a shop that did not just drop");
    assert_eq!(rep.status, 503);
    assert_eq!(rep.headers["x-relay-offline"], "1");
    assert_eq!(rep.json()["error"], "shop_offline");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_waits_for_a_redial_then_is_served() {
    let r = start(|c| c.limits.hold = Duration::from_secs(5)).await;
    let s = shop(&r, "rosa").await;
    s.task.abort();
    drop(s); // the connection drops
    wait_for("session removal", || matches!(r.hub().lookup("rosa"), relay::session::Lookup::None)).await;
    let t = Instant::now();
    let addr = r.forward_addr.clone();
    let req = tokio::spawn(async move { fwd(&addr, "GET", "/chat", &[("x-relay-name", "rosa")], vec![]).await });
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert!(!req.is_finished(), "the request must be held, not answered");
    let s2 = shop(&r, "rosa").await;
    let rep = req.await.unwrap();
    assert_eq!(rep.status, 200, "{}", rep.text());
    assert!(t.elapsed() >= Duration::from_millis(400) && t.elapsed() < Duration::from_secs(4));
    assert_eq!(s2.st.hits.load(SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn hold_expires_into_shop_offline() {
    let r = start(|c| c.limits.hold = Duration::from_millis(600)).await;
    let s = shop(&r, "rosa").await;
    s.task.abort();
    drop(s);
    wait_for("session removal", || matches!(r.hub().lookup("rosa"), relay::session::Lookup::None)).await;
    let t = Instant::now();
    let rep = get(&r, "rosa", "/chat").await;
    assert!(t.elapsed() >= Duration::from_millis(550) && t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    assert_eq!(rep.status, 503);
    assert_eq!(rep.headers["x-relay-offline"], "1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_65th_concurrent_request_is_refused_not_queued() {
    let r = start(|_| {}).await;
    let s = shop(&r, "rosa").await;
    let mut held = vec![];
    for _ in 0..64 {
        let addr = r.forward_addr.clone();
        held.push(tokio::spawn(async move { fwd(&addr, "GET", "/products?gate=1", &[("x-relay-name", "rosa")], vec![]).await }));
    }
    wait_for("64 in flight", || s.st.hits.load(SeqCst) == 64).await;
    let t = Instant::now();
    let rep = get(&r, "rosa", "/chat").await;
    assert_eq!(rep.status, 503);
    assert_eq!(rep.json()["error"], "shop_busy");
    assert!(rep.headers.get("x-relay-offline").is_none(), "busy is not offline");
    assert!(t.elapsed() < Duration::from_millis(500));
    s.st.gate.add_permits(64);
    for h in held { assert_eq!(h.await.unwrap().status, 200); }
    // slots come back once the streams are gone
    wait_for("slots free", || matches!(r.hub().lookup("rosa"), relay::session::Lookup::Live(ref x) if x.in_flight() == 0)).await;
    assert_eq!(get(&r, "rosa", "/chat").await.status, 200);
    assert_eq!(r.metrics().streams.load(SeqCst), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn per_shop_and_per_visitor_rate_limits() {
    let r = start(|c| { c.limits.per_minute = 5; c.limits.ip_per_minute = 3; }).await;
    let _s = shop(&r, "rosa").await;
    let _o = shop(&r, "other").await;
    // per visitor address (CF-Connecting-IP), counted across shops
    let ip = [("x-relay-name", "rosa"), ("cf-connecting-ip", "198.51.100.7")];
    for _ in 0..3 { assert_eq!(fwd(&r.forward_addr, "GET", "/chat", &ip, vec![]).await.status, 200); }
    let rep = fwd(&r.forward_addr, "GET", "/chat", &[("x-relay-name", "other"), ("cf-connecting-ip", "198.51.100.7")], vec![]).await;
    assert_eq!(rep.status, 429);
    assert!(rep.headers.contains_key("retry-after"));
    // per shop: 5 a minute; rosa already had 3
    for i in 0..2 { assert_eq!(get(&r, "rosa", "/chat").await.status, 200, "{i}"); }
    assert_eq!(get(&r, "rosa", "/chat").await.status, 429);
    assert_eq!(get(&r, "other", "/chat").await.status, 200, "another shop is unaffected");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_and_response_size_limits() {
    let r = start(|c| { c.limits.req_body = 64 * 1024; c.limits.resp_body = 256 * 1024; }).await;
    let s = shop(&r, "rosa").await;
    // request body: declared length over the cap is refused at the relay
    let rep = fwd(&r.forward_addr, "POST", "/api/send", &[("x-relay-name", "rosa")], vec![1; 64 * 1024 + 1]).await;
    assert_eq!(rep.status, 413);
    assert_eq!(s.st.hits.load(SeqCst), 0);
    // exactly at the cap goes through and arrives intact
    let body = pattern(64 * 1024);
    let sum: u64 = body.iter().map(|x| *x as u64).sum();
    let rep = fwd(&r.forward_addr, "POST", "/api/send", &[("x-relay-name", "rosa")], body).await;
    assert_eq!(rep.json(), serde_json::json!({"len": 65536, "sum": sum}));
    // chunked request body over the cap: 413
    let tcp = TcpStream::connect(&r.forward_addr).await.unwrap();
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(conn);
    let chunks: Vec<_> = (0..4).map(|_| Ok::<_, io::Error>(http_body::Frame::data(Bytes::from(vec![7u8; 32 * 1024])))).collect();
    let req = Request::post("/api/send").header("host", "relay").header("x-relay-name", "rosa").body(StreamBody::new(futures_util::stream::iter(chunks))).unwrap();
    let resp = tx.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 413);
    // response: declared length over the cap is a 502; at the cap is fine; streamed over the cap is cut off
    let rep = get(&r, "rosa", "/img/big?n=262145").await;
    assert_eq!(rep.status, 502);
    let rep = get(&r, "rosa", "/img/big?n=262144").await;
    assert_eq!(rep.body.unwrap(), Bytes::from(pattern(262144)));
    let rep = get(&r, "rosa", "/img/chunked?n=300000").await;
    assert!(rep.body.is_err(), "a streamed body over the cap must not complete");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn big_bodies_stream_intact_both_ways() {
    let r = start(|_| {}).await;
    let _s = shop(&r, "rosa").await;
    let n = 8 * 1024 * 1024;
    let t = Instant::now();
    let rep = get(&r, "rosa", &format!("/img/big?n={n}")).await;
    println!("8 MiB response through the relay in {:?} ({:.0} MiB/s)", t.elapsed(), 8.0 / t.elapsed().as_secs_f64());
    assert_eq!(rep.body.unwrap(), Bytes::from(pattern(n)), "content-length response");
    let rep = get(&r, "rosa", &format!("/img/chunked?n={n}")).await;
    assert_eq!(rep.body.unwrap(), Bytes::from(pattern(n)), "chunked response");
    let up = pattern(1 << 20);
    let sum: u64 = up.iter().map(|x| *x as u64).sum();
    let rep = fwd(&r.forward_addr, "POST", "/api/send", &[("x-relay-name", "rosa")], up).await;
    assert_eq!(rep.json(), serde_json::json!({"len": 1 << 20, "sum": sum}));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn request_time_limit_and_visitor_abort_free_the_slot() {
    let r = start(|c| c.limits.request_time = Duration::from_millis(700)).await;
    let _s = shop(&r, "rosa").await;
    let t = Instant::now();
    let rep = get(&r, "rosa", "/api/image/hang").await;
    assert_eq!(rep.status, 503);
    assert!(t.elapsed() < Duration::from_secs(3));
    let rep = get(&r, "rosa", "/img/stall").await;
    assert_eq!(rep.status, 200);
    assert!(rep.body.is_err(), "body stalled past the time limit must be cut");
    // a visitor that leaves mid-response frees the slot
    let tcp = TcpStream::connect(&r.forward_addr).await.unwrap();
    let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    let c = tokio::spawn(conn);
    let req = Request::get("/img/big?n=8000000").header("host", "relay").header("x-relay-name", "rosa").body(Full::new(Bytes::new())).unwrap();
    let resp = tx.send_request(req).await.unwrap();
    assert_eq!(resp.status(), 200);
    drop(resp);
    drop(tx);
    c.abort();
    wait_for("slot freed", || matches!(r.hub().lookup("rosa"), relay::session::Lookup::Live(ref x) if x.in_flight() == 0)).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shop_goaway_drains_in_flight_and_stops_new_requests() {
    let r = start(|c| c.limits.hold = Duration::from_millis(800)).await;
    let s = shop(&r, "rosa").await;
    let addr = r.forward_addr.clone();
    let slow = tokio::spawn(async move { fwd(&addr, "GET", "/products?ms=700", &[("x-relay-name", "rosa")], vec![]).await });
    wait_for("request in flight", || s.st.hits.load(SeqCst) == 1).await;
    s.shared.inject_raw(GOAWAY); // what hashicorp's Shutdown sends
    wait_for("draining seen", || matches!(r.hub().lookup("rosa"), relay::session::Lookup::Draining)).await;
    let rep = get(&r, "rosa", "/chat").await; // new request: no new stream on a draining session; held, then offline
    assert_eq!(rep.status, 503);
    assert_eq!(s.st.hits.load(SeqCst), 1);
    let rep = slow.await.unwrap();
    assert_eq!(rep.status, 200, "the in-flight request must survive the GoAway");
    assert_eq!(rep.text(), "slept");
    // the shop redials and is served again
    let s2 = shop(&r, "rosa").await;
    assert_eq!(get(&r, "rosa", "/chat").await.status, 200);
    assert_eq!(s2.st.hits.load(SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn relay_shutdown_sends_goaway_after_in_flight_finish() {
    let r = start(|_| {}).await;
    let s = shop(&r, "rosa").await;
    let addr = r.forward_addr.clone();
    let slow = tokio::spawn(async move { fwd(&addr, "GET", "/products?ms=500", &[("x-relay-name", "rosa")], vec![]).await });
    wait_for("request in flight", || s.st.hits.load(SeqCst) == 1).await;
    let t = Instant::now();
    r.shutdown(Duration::from_secs(5)).await;
    assert!(t.elapsed() >= Duration::from_millis(300), "shutdown waits for the in-flight request");
    assert_eq!(slow.await.unwrap().status, 200);
    tokio::time::timeout(Duration::from_secs(3), s.task).await.expect("shop saw the session end").unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_silent_shop_is_detected_and_dropped() {
    let r = start(|c| { c.ping_every = Duration::from_millis(150); c.idle_timeout = Duration::from_millis(500); c.limits.hold = Duration::from_millis(200); }).await;
    // connects, upgrades, then never reads again: never answers a ping
    let tcp = TcpStream::connect(r.shop_addr).await.unwrap();
    let (_ws, _) = tokio_tungstenite::client_async(ws_request(r.shop_addr, "ws", "127.0.0.1", "rosa", Some("k-rosa"), true), tcp).await.unwrap();
    wait_live(&r, "rosa").await;
    wait_for("idle session dropped", || r.metrics().sessions.load(SeqCst) == 0).await;
    assert_eq!(get(&r, "rosa", "/chat").await.status, 503);
    // a live shop that answers pings is kept
    let s = shop(&r, "other").await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(get(&r, "other", "/chat").await.status, 200);
    assert_eq!(s.st.hits.load(SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn many_concurrent_requests_across_shops() {
    let r = start(|c| { c.limits.per_minute = 100_000; c.limits.ip_per_minute = 100_000; }).await;
    let a = shop(&r, "rosa").await;
    let b = shop(&r, "other").await;
    let mut hs = vec![];
    for i in 0..600usize {
        let addr = r.forward_addr.clone();
        hs.push(tokio::spawn(async move {
            let name = if i % 2 == 0 { "rosa" } else { "other" };
            let rep = fwd(&addr, "POST", "/api/send", &[("x-relay-name", name)], vec![(i % 251) as u8; 1000 + i]).await;
            assert_eq!(rep.json()["len"], 1000 + i, "request {i}");
        }));
        if i % 40 == 39 { tokio::time::sleep(Duration::from_millis(5)).await; } // stay under the 64-stream cap per shop
    }
    for h in hs { h.await.unwrap(); }
    assert_eq!(a.st.hits.load(SeqCst) + b.st.hits.load(SeqCst), 600);
    wait_for("streams drained", || r.metrics().streams.load(SeqCst) == 0).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn up_and_metrics_on_the_forward_leg() {
    let r = start(|_| {}).await;
    let _s = shop(&r, "rosa").await;
    get(&r, "rosa", "/chat").await;
    get(&r, "rosa", "/admin").await;
    get(&r, "ghost", "/chat").await;
    let up = fwd(&r.forward_addr, "GET", "/up", &[], vec![]).await;
    assert_eq!((up.status.as_u16(), up.text().as_str()), (200, "ok"));
    let m = fwd(&r.forward_addr, "GET", "/metrics", &[], vec![]).await;
    let t = m.text();
    for want in ["unicomm_relay_sessions 1", "unicomm_relay_sessions_total 1", "unicomm_relay_requests_total{outcome=\"forwarded\"} 1", "unicomm_relay_requests_total{outcome=\"not_found\"} 1",
        "unicomm_relay_requests_total{outcome=\"shop_offline\"} 1", "unicomm_relay_added_latency_seconds_count 1", "unicomm_relay_added_latency_seconds_bucket{le=\"+Inf\"} 1"] {
        assert!(t.contains(want), "missing {want} in\n{t}");
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn forward_leg_on_a_unix_socket() {
    let path = std::env::temp_dir().join(format!("relay-it-{}.sock", std::process::id()));
    let p = path.to_string_lossy().to_string();
    let r = start(|c| c.forward_listen = format!("unix:{p}")).await;
    assert_eq!(r.forward_addr, format!("unix:{p}"));
    let s = shop(&r, "rosa").await;
    let io = tokio::net::UnixStream::connect(&path).await.unwrap();
    let rep = fwd_on(io, "GET", "/chat", &[("x-relay-name", "rosa")], vec![]).await;
    assert_eq!(rep.status, 200);
    assert_eq!(s.st.hits.load(SeqCst), 1);
    let _ = std::fs::remove_file(&path);
}

#[tokio::test]
async fn plain_ws_is_refused_on_a_public_bind() {
    let mut c = Config::new(keys());
    c.plain = true;
    c.shop_listen = "0.0.0.0:0".into();
    let e = relay::start(c).await.err().expect("must refuse").to_string();
    assert!(e.contains("may only bind loopback"), "{e}");
}

#[tokio::test]
async fn forward_leg_refuses_a_public_bind() {
    let mut c = Config::new(keys());
    c.plain = true;
    c.forward_listen = "0.0.0.0:0".into();
    let e = relay::start(c).await.err().expect("must refuse").to_string();
    assert!(e.contains("not loopback"), "{e}");
}

// ---------- auth-url ----------

/// A tiny auth service: POST {"name","key"} -> 200, or by name: "off" 403, "ghost" 404, "burst" 429, key "bad" 401. Flips to 403 for
/// everything once `revoke` is set.
async fn auth_server(revoke: Arc<std::sync::atomic::AtomicBool>, calls: Arc<AtomicUsize>) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let (revoke, calls) = (revoke.clone(), calls.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let (revoke, calls) = (revoke.clone(), calls.clone());
                    async move {
                        calls.fetch_add(1, SeqCst);
                        assert_eq!(req.method(), "POST");
                        assert_eq!(req.headers()["content-type"], "application/json");
                        let b = req.into_body().collect().await.unwrap().to_bytes();
                        let v: serde_json::Value = serde_json::from_slice(&b).unwrap();
                        let (name, key) = (v["name"].as_str().unwrap().to_string(), v["key"].as_str().unwrap().to_string());
                        let st = if revoke.load(SeqCst) { 403 } else if key == "bad" { 401 } else { match name.as_str() { "off" => 403, "ghost" => 404, "burst" => 429, _ => 200 } };
                        Ok::<_, Infallible>(Response::builder().status(st).body(Full::new(Bytes::from(format!("{{\"error\":{{\"code\":\"from_auth_{st}\"}}}}")))).unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), svc).await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn auth_url_statuses_pass_straight_through_and_keys_are_rechecked() {
    let revoke = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let a = auth_server(revoke.clone(), calls.clone()).await;
    let mut c = Config::new(Auth::url(&format!("http://{a}/internal/relay-auth"), None).unwrap());
    c.plain = true;
    c.recheck = Duration::from_millis(300);
    c.limits.hold = Duration::from_millis(100);
    let r = relay::start(c).await.unwrap();
    let (st, body) = dial(&r, "off", Some("k")).await.err().unwrap();
    assert_eq!(st, 403);
    assert!(body.contains("from_auth_403"), "the auth service's own body is passed on: {body}");
    assert_eq!(dial(&r, "ghost", Some("k")).await.err().unwrap().0, 404);
    assert_eq!(dial(&r, "rosa", Some("bad")).await.err().unwrap().0, 401);
    assert_eq!(dial(&r, "burst", Some("k")).await.err().unwrap().0, 429);
    let s = dial(&r, "rosa", Some("good")).await.map_err(|e| format!("{e:?}")).unwrap();
    wait_live(&r, "rosa").await;
    assert_eq!(get(&r, "rosa", "/chat").await.status, 200);
    revoke.store(true, SeqCst); // the owner released the link / revoked the key
    tokio::time::timeout(Duration::from_secs(3), s.task).await.expect("revoked session is closed by the re-check").unwrap();
    assert_eq!(get(&r, "rosa", "/chat").await.status, 503);
    // an unreachable auth service is 503, never "allow"
    let mut c = Config::new(Auth::url("http://127.0.0.1:1/x", None).unwrap());
    c.plain = true;
    let r2 = relay::start(c).await.unwrap();
    assert_eq!(dial(&r2, "rosa", Some("k")).await.err().unwrap().0, 503);
}

// ---------- TLS (UniComm policy) ----------

static CERTS: Once = Once::new();
fn certs() {
    CERTS.call_once(|| {
        let d = std::env::temp_dir().join(format!("relay-it-certs-{}", std::process::id()));
        unicomm_core::server::set_cert_dir(d.to_str().unwrap());
        unicomm_core::server::ensure_certs().unwrap();
    });
}

async fn dial_tls(r: &Relay, kx: unicomm_core::Kx) -> Result<(Shop, String), String> {
    let cfg = unicomm_core::client_tls(kx, Some(&format!("{}/ca.pem", unicomm_core::server::cert_dir())), false, &[b"http/1.1"]).map_err(|e| e.to_string())?;
    let tcp = TcpStream::connect(r.shop_addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(cfg).connect(rustls::pki_types::ServerName::try_from("localhost").unwrap(), tcp).await.map_err(|e| e.to_string())?;
    let group = tls.get_ref().1.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or_default();
    let (ws, _) = tokio_tungstenite::client_async(ws_request(r.shop_addr, "wss", "localhost", "rosa", Some("k-rosa"), true), tls).await.map_err(|e| e.to_string())?;
    Ok((spawn_shop(ws), group))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_hybrid_policy_negotiates_post_quantum_and_serves() {
    certs();
    let mut c = Config::new(keys());
    c.policy = unicomm_core::Policy::Hybrid;
    let r = relay::start(c).await.unwrap();
    let (s, group) = dial_tls(&r, unicomm_core::Kx::Prefer).await.unwrap();
    assert!(unicomm_core::is_pq(&group), "hybrid client must get a PQ group, got {group}");
    wait_live(&r, "rosa").await;
    assert_eq!(get(&r, "rosa", "/chat").await.status, 200);
    assert_eq!(s.st.hits.load(SeqCst), 1);
    // a classical-only client is accepted under hybrid and reported as not post-quantum
    let (_s2, g2) = dial_tls(&r, unicomm_core::Kx::Classical).await.unwrap();
    assert!(!unicomm_core::is_pq(&g2), "{g2}");
    let m = r.metrics().render();
    assert!(m.contains("unicomm_relay_tls_handshakes_total{group=\"X25519MLKEM768\",pq=\"true\"} 1"), "{m}");
    assert!(m.contains("pq=\"false\""), "{m}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_with_explicit_cert_and_key_files() {
    certs();
    let d = std::env::temp_dir().join(format!("relay-it-explicit-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let src = unicomm_core::server::cert_dir();
    for f in ["cert.pem", "key.pem"] { std::fs::copy(format!("{src}/{f}"), d.join(f)).unwrap(); }
    let mut c = Config::new(keys());
    c.cert = Some((d.join("cert.pem").to_str().unwrap().into(), d.join("key.pem").to_str().unwrap().into()));
    let r = relay::start(c).await.unwrap();
    let (s, group) = dial_tls(&r, unicomm_core::Kx::Prefer).await.unwrap();
    assert!(unicomm_core::is_pq(&group), "{group}");
    wait_live(&r, "rosa").await;
    assert_eq!(get(&r, "rosa", "/chat").await.status, 200);
    assert_eq!(s.st.hits.load(SeqCst), 1);
    let mut bad = Config::new(keys());
    bad.cert = Some((d.join("nope.pem").to_str().unwrap().into(), d.join("key.pem").to_str().unwrap().into()));
    assert!(relay::start(bad).await.is_err(), "a missing certificate file must fail startup, not fall back to the dev PKI");
    let _ = std::fs::remove_dir_all(&d);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tls_pq_required_refuses_classical_shops() {
    certs();
    let mut c = Config::new(keys());
    c.policy = unicomm_core::Policy::PqRequired;
    let r = relay::start(c).await.unwrap();
    assert!(dial_tls(&r, unicomm_core::Kx::Classical).await.is_err(), "classical client must fail closed");
    let (_s, group) = dial_tls(&r, unicomm_core::Kx::Require).await.unwrap();
    assert!(unicomm_core::is_pq(&group), "{group}");
    let mut c = Config::new(keys());
    c.policy = unicomm_core::Policy::Cnsa2;
    assert!(relay::start(c).await.is_err(), "only hybrid and pq-required are offered");
}

// ---------- window auto-tuning over a slow link ----------

/// TCP forwarder that delays every chunk by `d` (one way), keeping throughput: a stand-in for a WAN between shop and relay.
async fn slow_link(target: SocketAddr, d: Duration) -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    async fn pipe(mut r: tokio::net::tcp::OwnedReadHalf, mut w: tokio::net::tcp::OwnedWriteHalf, d: Duration) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<(tokio::time::Instant, Bytes)>();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 64 * 1024];
            while let Ok(n) = r.read(&mut buf).await {
                if n == 0 || tx.send((tokio::time::Instant::now() + d, Bytes::copy_from_slice(&buf[..n]))).is_err() { break; }
            }
        });
        while let Some((at, b)) = rx.recv().await {
            tokio::time::sleep_until(at).await;
            if w.write_all(&b).await.is_err() { break; }
        }
    }
    tokio::spawn(async move {
        loop {
            let (a, _) = l.accept().await.unwrap();
            a.set_nodelay(true).ok();
            let b = TcpStream::connect(target).await.unwrap();
            b.set_nodelay(true).ok();
            let (ar, aw) = a.into_split();
            let (br, bw) = b.into_split();
            tokio::spawn(pipe(ar, bw, d));
            tokio::spawn(pipe(br, aw, d));
        }
    });
    addr
}

/// A response bigger than the guaranteed 256 KiB window must speed up on a high-latency link: the yamux crate only
/// grows a stream's window when the connection cap leaves headroom (see shop.rs yamux_config). Loopback cannot show this.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn big_response_speeds_up_over_a_slow_link_window_autotune() {
    let r = start(|c| { c.limits.resp_body = 16 << 20; c.limits.request_time = Duration::from_secs(60); }).await;
    let rtt = Duration::from_millis(40);
    let via = slow_link(r.shop_addr, rtt / 2).await;
    let tcp = TcpStream::connect(via).await.unwrap();
    tcp.set_nodelay(true).ok();
    let (ws, _) = tokio_tungstenite::client_async(ws_request(via, "ws", "127.0.0.1", "rosa", Some("k-rosa"), true), tcp).await.unwrap();
    let _s = spawn_shop(ws);
    wait_live(&r, "rosa").await;
    let n = 8 * 1024 * 1024;
    let fixed_window_floor = Duration::from_secs_f64(n as f64 / (256.0 * 1024.0 / rtt.as_secs_f64())); // 256 KiB per round trip
    let mut best = Duration::MAX;
    for _ in 0..3 {
        let t = Instant::now();
        let rep = get(&r, "rosa", &format!("/img/big?n={n}")).await;
        assert_eq!(rep.body.unwrap().len(), n);
        best = best.min(t.elapsed());
    }
    println!("8 MiB over a {rtt:?}-RTT link: {best:?} (a fixed 256 KiB window cannot do better than {fixed_window_floor:?}), {:.1} MiB/s", 8.0 / best.as_secs_f64());
    assert!(best < fixed_window_floor.mul_f64(0.8), "the stream window did not auto-tune: {best:?} vs fixed-window floor {fixed_window_floor:?}");
}

// ---------- footprint ----------

/// RELAY_IDLE_N idle shop sessions against the real binary in another process; prints its RSS per session.
/// Run: ulimit -n 40000; RELAY_IDLE_N=10000 [RELAY_IDLE_TLS=1] cargo test --release --test relay_it idle_sessions_footprint -- --ignored --nocapture
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
#[ignore]
async fn idle_sessions_footprint() {
    let n: usize = std::env::var("RELAY_IDLE_N").ok().and_then(|v| v.parse().ok()).unwrap_or(2000);
    let tls = std::env::var("RELAY_IDLE_TLS").is_ok();
    let dir = std::env::temp_dir().join(format!("relay-idle-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let keys: serde_json::Map<String, serde_json::Value> = (0..n).map(|i| (format!("s{i}"), format!("k{i}").into())).collect();
    std::fs::write(dir.join("keys.json"), serde_json::Value::Object(keys).to_string()).unwrap();
    let mut args = vec!["--listen", "127.0.0.1:0", "--forward-listen", "127.0.0.1:0", "--keys-file", dir.join("keys.json").to_str().unwrap().to_string().leak() as &str, "--ping-secs", "25"];
    let cd = dir.join("certs");
    if tls { args.extend(["--cert-dir", cd.to_str().unwrap().to_string().leak() as &str]); } else { args.push("--plain"); }
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_unicomm-relay")).args(&args).stdout(std::process::Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(child.stdout.take().unwrap()), &mut line).unwrap();
    let ready: serde_json::Value = serde_json::from_str(&line).unwrap();
    let (shop, fwd) = (ready["shop"].as_str().unwrap().to_string(), ready["forward"].as_str().unwrap().to_string());
    let rss = |pid: u32| -> f64 { String::from_utf8(std::process::Command::new("ps").args(["-o", "rss=", "-p", &pid.to_string()]).output().unwrap().stdout).unwrap().trim().parse::<f64>().unwrap_or(0.0) / 1024.0 };
    let base = rss(child.id());
    let kx = unicomm_core::Kx::Prefer;
    let tcfg = tls.then(|| unicomm_core::client_tls(kx, Some(&format!("{}/ca.pem", cd.display())), false, &[b"http/1.1"]).unwrap());
    let t = Instant::now();
    let mut shops = Vec::with_capacity(n);
    let mut joins = vec![];
    for chunk in (0..n).collect::<Vec<_>>().chunks(250) {
        let chunk = chunk.to_vec();
        let (shop, tcfg) = (shop.clone(), tcfg.clone());
        joins.push(tokio::spawn(async move {
            let mut out = vec![];
            for i in chunk {
                let addr: SocketAddr = shop.parse().unwrap();
                let mut req = format!("{}://localhost:{}/v1/relay?name=s{i}", if tcfg.is_some() { "wss" } else { "ws" }, addr.port()).into_client_request().unwrap();
                req.headers_mut().insert("Authorization", format!("Bearer k{i}").parse().unwrap());
                req.headers_mut().insert("Sec-WebSocket-Protocol", "ownshop-relay.v1".parse().unwrap());
                let tcp = TcpStream::connect(addr).await.unwrap();
                out.push(match &tcfg {
                    Some(c) => {
                        let tls = tokio_rustls::TlsConnector::from(c.clone()).connect(rustls::pki_types::ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
                        spawn_shop(tokio_tungstenite::client_async(req, tls).await.unwrap().0)
                    }
                    None => spawn_shop(tokio_tungstenite::client_async(req, tcp).await.unwrap().0),
                });
            }
            out
        }));
    }
    for j in joins { shops.extend(j.await.unwrap()); }
    let connect = t.elapsed();
    for _ in 0..100 {
        let m = fwd_text(&fwd, "/metrics").await;
        if m.contains(&format!("unicomm_relay_sessions {n}\n")) { break; }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let used = rss(child.id());
    let rep = fwd_text_with(&fwd, "/chat", &format!("s{}", n / 2)).await;
    println!("{} sessions ({}) in {:?}: relay RSS {:.0} MiB -> {:.0} MiB = {:.1} KiB per idle session; request to s{} through the full set: {}",
        n, if tls { "wss hybrid" } else { "ws plain" }, connect, base, used, (used - base) * 1024.0 / n as f64, n / 2, rep);
    drop(shops);
    child.kill().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

async fn fwd_text(addr: &str, path: &str) -> String { fwd(addr, "GET", path, &[], vec![]).await.text() }
async fn fwd_text_with(addr: &str, path: &str, name: &str) -> String { let r = fwd(addr, "GET", path, &[("x-relay-name", name)], vec![]).await; format!("{} ({} bytes)", r.status, r.body.map(|b| b.len()).unwrap_or(0)) }

// ---------- memory under load ----------

fn rss_mib(pid: u32) -> f64 { String::from_utf8(std::process::Command::new("ps").args(["-o", "rss=", "-p", &pid.to_string()]).output().unwrap().stdout).unwrap().trim().parse::<f64>().unwrap_or(0.0) / 1024.0 }

/// Closed-loop visitors: `conc` keep-alive connections to the forward leg for `dur`, each request to a random shop, GET /chat?size=size.
async fn load(fwd: String, names: Arc<Vec<String>>, conc: usize, size: usize, dur: Duration) -> usize {
    let end = Instant::now() + dur;
    let mut hs = vec![];
    for v in 0..conc {
        let (fwd, names) = (fwd.clone(), names.clone());
        hs.push(tokio::spawn(async move {
            let tcp = TcpStream::connect(&fwd).await.unwrap();
            tcp.set_nodelay(true).unwrap();
            let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
            tokio::spawn(conn);
            let (mut x, mut done) = (0x9E3779B97F4A7C15u64 ^ (v as u64 + 1), 0usize);
            while Instant::now() < end {
                x ^= x << 13; x ^= x >> 7; x ^= x << 17; // xorshift: a random shop and visitor address per request
                let req = Request::get(format!("/chat?size={size}")).header("host", "x").header("x-relay-name", names[x as usize % names.len()].as_str())
                    .header("cf-connecting-ip", format!("10.{}.{}.{}", (x >> 8) as u8, (x >> 16) as u8, (x >> 24) as u8)).body(Full::new(Bytes::new())).unwrap();
                tx.ready().await.unwrap();
                let resp = tx.send_request(req).await.unwrap();
                assert_eq!(resp.status(), 200);
                assert_eq!(resp.into_body().collect().await.unwrap().to_bytes().len(), size);
                done += 1;
            }
            done
        }));
    }
    let mut n = 0;
    for h in hs { n += h.await.unwrap(); }
    n
}

/// Regression guard for the relay's memory: RSS of the relay (a separate process) after the phases the bench runs at its
/// throughput scale: N idle shops, then 256 visitors on 1 KiB responses, then 32 visitors on 1 MiB responses. The shops
/// send like hashicorp/yamux does (one data frame, one websocket message, per send window). The test fails when the peak RSS
/// is over RELAY_RSS_MAX_MIB (default RSS_BASE_MIB + RSS_PER_SHOP_KIB per shop; measured 70-110 MiB at 1000 shops, the
/// version with tungstenite on the shop leg used 290-860). Env: RELAY_RSS_N (default 1000 or what the fd limit allows),
/// RELAY_RSS_SECS (default 6: the old retention grew with the 1 MiB requests each session had carried; 3 s was not enough to show it), RELAY_BIN=<relay binary> (default: the one cargo built),
/// RELAY_GO_SHOPS=<relaybench binary> to use the real Go shop client instead of the Rust fake shop.
/// Run: cargo test --release --test relay_it rss_after_load -- --nocapture
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn rss_after_load() {
    // 2 sockets per shop (the fake shops live in this process): stay inside the file-descriptor limit
    let nofile: usize = String::from_utf8(std::process::Command::new("sh").args(["-c", "ulimit -n"]).output().unwrap().stdout).unwrap().trim().parse().unwrap_or(256);
    let n: usize = std::env::var("RELAY_RSS_N").ok().and_then(|v| v.parse().ok()).unwrap_or(1000.min(nofile.saturating_sub(300) / 2));
    let secs: u64 = std::env::var("RELAY_RSS_SECS").ok().and_then(|v| v.parse().ok()).unwrap_or(6);
    let go = std::env::var("RELAY_GO_SHOPS").ok();
    let names: Arc<Vec<String>> = Arc::new((0..n).map(|i| if go.is_some() { format!("s{i:05}") } else { format!("s{i}") }).collect());
    let dir = std::env::temp_dir().join(format!("relay-rss-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let keys: serde_json::Map<String, serde_json::Value> = names.iter().enumerate().map(|(i, nm)| (nm.clone(), if go.is_some() { "bench-key".into() } else { format!("k{i}").into() })).collect();
    std::fs::write(dir.join("keys.json"), serde_json::Value::Object(keys).to_string()).unwrap();
    let bin = std::env::var("RELAY_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_unicomm-relay").to_string());
    let mut child = std::process::Command::new(bin)
        .args(["--listen", "127.0.0.1:0", "--forward-listen", "127.0.0.1:0", "--plain", "--keys-file", dir.join("keys.json").to_str().unwrap(), "--per-minute", "100000000", "--ip-per-minute", "100000000"])
        .stdout(std::process::Stdio::piped()).spawn().unwrap();
    let mut line = String::new();
    std::io::BufRead::read_line(&mut std::io::BufReader::new(child.stdout.take().unwrap()), &mut line).unwrap();
    let ready: serde_json::Value = serde_json::from_str(&line).unwrap();
    let (shop, fwd) = (ready["shop"].as_str().unwrap().to_string(), ready["forward"].as_str().unwrap().to_string());
    let base = rss_mib(child.id());
    let mut shops = Vec::new();
    let mut go_child = None;
    if let Some(bin) = &go {
        let mut c = std::process::Command::new(bin).args(["shops", "-url", &format!("ws://{shop}/v1/relay"), "-n", &n.to_string(), "-key", "bench-key"])
            .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).spawn().unwrap();
        let mut l = String::new();
        std::io::BufRead::read_line(&mut std::io::BufReader::new(c.stdout.take().unwrap()), &mut l).unwrap();
        assert!(l.starts_with("READY"), "shops child: {l}");
        go_child = Some(c);
    } else {
        for i in 0..n {
            let addr: SocketAddr = shop.parse().unwrap();
            let mut req = format!("ws://localhost:{}/v1/relay?name=s{i}", addr.port()).into_client_request().unwrap();
            req.headers_mut().insert("Authorization", format!("Bearer k{i}").parse().unwrap());
            req.headers_mut().insert("Sec-WebSocket-Protocol", "ownshop-relay.v1".parse().unwrap());
            // hashicorp/yamux writes one data frame (one websocket message) of up to the whole send window; the crate's default is 16 KiB frames
            let mut cfg = yamux::Config::default();
            cfg.set_split_send_size(1 << 20);
            shops.push(spawn_shop_with(tokio_tungstenite::client_async(req, TcpStream::connect(addr).await.unwrap()).await.unwrap().0, cfg));
        }
    }
    for _ in 0..100 {
        if fwd_text(&fwd, "/metrics").await.contains(&format!("unicomm_relay_sessions {n}\n")) { break; }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let idle = rss_mib(child.id());
    let k1 = load(fwd.clone(), names.clone(), 256, 1024, Duration::from_secs(secs)).await;
    let after_1k = rss_mib(child.id());
    let samp = { let (fwd, pid) = (fwd.clone(), child.id()); tokio::spawn(async move { loop { let m = fwd_text(&fwd, "/metrics").await; let g = |k: &str| m.lines().find(|l| l.starts_with(k)).unwrap_or("").to_string(); eprintln!("SAMPLE rss {:.0} {} {}", rss_mib(pid), g("unicomm_relay_streams "), g("unicomm_relay_requests_total{outcome=\"forwarded\"}")); tokio::time::sleep(Duration::from_millis(500)).await; } }) };
    let m1 = load(fwd.clone(), names.clone(), 32, 1 << 20, Duration::from_secs(secs)).await;
    samp.abort();
    let after_1m = rss_mib(child.id());
    tokio::time::sleep(Duration::from_secs(1)).await;
    let settled = rss_mib(child.id());
    println!("{n} shops ({}): RSS empty {base:.0} MiB, idle {idle:.0}, after 256x1KiB ({k1} req) {after_1k:.0}, after 32x1MiB ({m1} req) {after_1m:.0}, 1 s later {settled:.0} MiB", if go.is_some() { "Go shop client" } else { "Rust fake shop" });
    let peak = after_1k.max(after_1m).max(settled);
    drop(shops);
    if let Some(mut c) = go_child { let _ = c.kill(); }
    child.kill().unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    let max: f64 = std::env::var("RELAY_RSS_MAX_MIB").ok().and_then(|v| v.parse().ok()).unwrap_or(RSS_BASE_MIB + RSS_PER_SHOP_KIB * n as f64 / 1024.0);
    assert!(peak <= max, "relay RSS after load {peak:.0} MiB is over the guard of {max:.0} MiB");
}

const RSS_BASE_MIB: f64 = 50.0;
const RSS_PER_SHOP_KIB: f64 = 100.0;

// ---------- latency ----------

fn pct(v: &mut [Duration], q: f64) -> Duration { v.sort(); v[((v.len() as f64 * q) as usize).min(v.len() - 1)] }

async fn series(addr: String, hdr: Option<&'static str>, n: usize, conc: usize) -> Vec<Duration> {
    let mut hs = vec![];
    for _ in 0..conc {
        let addr = addr.clone();
        hs.push(tokio::spawn(async move {
            let tcp = TcpStream::connect(&addr).await.unwrap();
            tcp.set_nodelay(true).unwrap();
            let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
            tokio::spawn(conn);
            let mut out = Vec::with_capacity(n / conc);
            for i in 0..n / conc + 100 {
                let mut b = Request::get("/api/me").header("host", "x");
                if let Some(h) = hdr { b = b.header("x-relay-name", h); }
                let t = Instant::now();
                tx.ready().await.unwrap();
                let resp = tx.send_request(b.body(Full::new(Bytes::new())).unwrap()).await.unwrap();
                resp.into_body().collect().await.unwrap();
                if i >= 100 { out.push(t.elapsed()); }
            }
            out
        }));
    }
    let mut all = vec![];
    for h in hs { all.extend(h.await.unwrap()); }
    all
}

async fn baseline_server() -> SocketAddr {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            s.set_nodelay(true).unwrap();
            tokio::spawn(hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), service_fn(|_r: Request<Incoming>| async { Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok")))) })));
        }
    });
    a
}

/// What the relay hop adds: the same instant response straight from a hyper server, versus through the relay, both over
/// kept-alive loopback connections: plain ws shop leg sequential, wss (hybrid policy) shop leg sequential, and wss with 16
/// concurrent visitors. Numbers print with --nocapture; the assert is only the washop budget (50 ms) so debug builds pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn relay_hop_latency() {
    certs();
    let base = baseline_server().await.to_string();
    let relax = |c: &mut Config| { c.limits.per_minute = 10_000_000; c.limits.ip_per_minute = 10_000_000; c.limits.streams = 64; };
    let plain = start(relax).await;
    let _s1 = shop(&plain, "rosa").await;
    let mut c = Config::new(keys());
    relax(&mut c);
    let tls = relay::start(c).await.unwrap();
    let (_s2, group) = dial_tls(&tls, unicomm_core::Kx::Prefer).await.unwrap();
    wait_live(&tls, "rosa").await;
    assert!(unicomm_core::is_pq(&group));
    for (label, addr, n, conc) in [("ws  shop leg, sequential", plain.forward_addr.clone(), 4000, 1), ("wss shop leg (hybrid), sequential", tls.forward_addr.clone(), 4000, 1), ("wss shop leg (hybrid), 16 concurrent", tls.forward_addr.clone(), 16_000, 16)] {
        let mut b = series(base.clone(), None, n, conc).await;
        let mut v = series(addr, Some("rosa"), n, conc).await;
        let (b50, b99, v50, v99) = (pct(&mut b, 0.5), pct(&mut b, 0.99), pct(&mut v, 0.5), pct(&mut v, 0.99));
        println!("[{label}] direct p50 {b50:?} p99 {b99:?} | via relay p50 {v50:?} p99 {v99:?} | added p50 {:?} p99 {:?}", v50.saturating_sub(b50), v99.saturating_sub(b99));
        assert!(v99 < Duration::from_millis(50), "washop budget is 50 ms end to end: {label} {v99:?}");
    }
    let h = &tls.metrics().added_latency;
    println!("relay-side added_latency (wss relay, all runs): p50 <= {:?}us p99 <= {:?}us (n={})", h.quantile_us(0.5), h.quantile_us(0.99), h.count());
}
