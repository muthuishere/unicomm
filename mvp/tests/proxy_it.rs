//! End-to-end test of "unicomm serve" + "unicomm connect" (docs/api-to-api.md): a tiny axum upstream, real child
//! processes, real TLS. Run: cargo test --test proxy_it -- --nocapture
use axum::{extract::ws::{Message, WebSocketUpgrade}, response::IntoResponse, routing::{get, post}, Router};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use std::{io::{BufRead, BufReader}, process::{Child, Command, Stdio}, sync::{Arc, Mutex}, time::{Duration, Instant}};
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpStream};
use unicomm_core::Kx;

struct Proc { child: Child, lines: Arc<Mutex<Vec<String>>>, ready: serde_json::Value }
impl Drop for Proc { fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); } }
impl Proc {
    fn port(&self) -> u16 { self.ready["port"].as_u64().unwrap() as u16 }
    fn log_has(&self, needle: &str) -> bool { self.lines.lock().unwrap().iter().any(|l| l.contains(needle)) }
    async fn wait_log(&self, needle: &str) -> bool { for _ in 0..40 { if self.log_has(needle) { return true; } tokio::time::sleep(Duration::from_millis(50)).await; } false }
}
fn spawn(args: &[&str]) -> Proc {
    let mut child = Command::new(env!("CARGO_BIN_EXE_unicomm")).args(args).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let out = child.stdout.take().unwrap();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let (tx, rx) = std::sync::mpsc::channel();
    let l2 = lines.clone();
    std::thread::spawn(move || for l in BufReader::new(out).lines().map_while(Result::ok) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&l) { if v["event"] == "ready" { let _ = tx.send(v); } }
        l2.lock().unwrap().push(l);
    });
    let ready = rx.recv_timeout(Duration::from_secs(30)).expect("no ready line from unicomm");
    Proc { child, lines, ready }
}

async fn upstream() -> u16 {
    let app = Router::new()
        .route("/", get(|| async { "root" }))
        .route("/echo", get(|h: axum::http::HeaderMap| async move { h.iter().map(|(k, v)| format!("{}: {}\n", k, v.to_str().unwrap_or("?"))).collect::<String>() }))
        .route("/len", post(|b: Bytes| async move { format!("len={}", b.len()) }))
        .route("/sse", get(|| async {
            let s = futures_util::stream::unfold(0u8, |i| async move {
                if i == 2 { return None; }
                if i == 1 { tokio::time::sleep(Duration::from_millis(600)).await; }
                Some((Ok::<_, std::io::Error>(Bytes::from(format!("data: {}\n\n", ["one", "two"][i as usize]))), i + 1))
            });
            ([("content-type", "text/event-stream")], axum::body::Body::from_stream(s))
        }))
        .route("/ws", get(|up: WebSocketUpgrade| async move {
            up.on_upgrade(|mut ws| async move { while let Some(Ok(Message::Text(t))) = ws.recv().await { if ws.send(Message::Text(format!("echo:{t}").into())).await.is_err() { break; } } }).into_response()
        }));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, app).await.unwrap(); });
    p
}

async fn raw(port: u16, path: &str, extra: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: legacy.local\r\nConnection: close\r\n{extra}\r\n").as_bytes()).await.unwrap();
    let mut b = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(15), s.read_to_end(&mut b)).await;
    String::from_utf8_lossy(&b).to_lowercase()
}

/// Direct TLS client (HTTP/1.1 or h2) against a serve instance.
async fn tls_conn(port: u16, kx: Kx, ca: &str, alpn: &[u8], client: Option<(&str, &str)>) -> tokio_rustls::client::TlsStream<TcpStream> {
    let cfg = unicomm_core::client_tls_auth(kx, Some(ca), false, &[alpn], client).unwrap();
    let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    tokio_rustls::TlsConnector::from(cfg).connect("localhost".try_into().unwrap(), tcp).await.unwrap()
}

fn free(port: u16) -> bool { std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() }

#[tokio::test]
async fn serve_and_connect_end_to_end() {
    let dir = format!("{}/proxy_it_{}", env!("CARGO_TARGET_TMPDIR"), std::process::id());
    let _ = std::fs::remove_dir_all(&dir);
    let ca = format!("{dir}/ca.pem");
    let up = upstream().await;
    let up_url = format!("http://127.0.0.1:{up}");
    let mut results: Vec<String> = Vec::new();
    macro_rules! ok { ($($t:tt)*) => {{ let m = format!($($t)*); println!("PASS {m}"); results.push(m); }} }

    // A: hybrid listener with HTTP/3 + metrics (first, it creates the dev PKI)
    let a = spawn(&["serve", "--listen", "127.0.0.1:0", "--upstream", &up_url, "--policy", "hybrid", "--cert-dir", &dir, "--http3", "--metrics-path", "/_unicomm/metrics"]);
    // B: classical-only listener (stand-in for a legacy PQ-less server), C: pq-required + mTLS
    let b = spawn(&["serve", "--listen", "127.0.0.1:0", "--upstream", &up_url, "--policy", "classical", "--cert-dir", &dir]);
    let c = spawn(&["serve", "--listen", "127.0.0.1:0", "--upstream", &up_url, "--policy", "pq-required", "--cert-dir", &dir, "--client-ca", &ca]);

    // 1. legacy app -> connect (pq-required) -> serve (hybrid) -> upstream
    let to_a = format!("https://localhost:{}", a.port());
    let cn = spawn(&["connect", "--listen", "127.0.0.1:0", "--to", &to_a, "--policy", "pq-required", "--cacert", &ca]);
    let r = raw(cn.port(), "/echo", "X-UniComm-PQ: false\r\nX-UniComm-Key-Exchange: FAKE\r\nX-Forwarded-For: 6.6.6.6\r\n").await;
    assert!(r.starts_with("http/1.1 200"), "{r}");
    assert!(r.contains("x-unicomm-key-exchange: x25519mlkem768"), "response header from connect: {r}");
    assert!(r.contains("x-unicomm-pq: true") && r.contains("x-forwarded-proto: https") && r.contains("x-forwarded-for: 127.0.0.1"), "{r}");
    assert!(!r.contains("fake") && !r.contains("6.6.6.6") && !r.contains("x-unicomm-pq: false"), "spoofed headers must not reach upstream: {r}");
    assert!(r.contains("host: legacy.local") || r.contains("host: localhost"), "{r}");
    ok!("request round-trips; upstream saw X-UniComm-Key-Exchange: X25519MLKEM768, X-UniComm-PQ: true; spoofed X-UniComm-*/X-Forwarded-For dropped");

    // 1b. a request body round-trips (POST)
    let mut s = TcpStream::connect(("127.0.0.1", cn.port())).await.unwrap();
    let body = "x".repeat(300_000);
    s.write_all(format!("POST /len HTTP/1.1\r\nHost: x\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
    let mut buf = Vec::new(); s.read_to_end(&mut buf).await.unwrap();
    assert!(String::from_utf8_lossy(&buf).contains("len=300000"));
    ok!("300000-byte POST body round-trips");

    // 2. SSE is not buffered: first event arrives long before the second (600 ms apart)
    let mut s = TcpStream::connect(("127.0.0.1", cn.port())).await.unwrap();
    s.write_all(b"GET /sse HTTP/1.1\r\nHost: x\r\nAccept: text/event-stream\r\nConnection: close\r\n\r\n").await.unwrap();
    let t0 = Instant::now();
    let (mut seen, mut t_one, mut t_two) = (String::new(), None, None);
    let mut buf = [0u8; 4096];
    while t_two.is_none() {
        let n = tokio::time::timeout(Duration::from_secs(10), s.read(&mut buf)).await.expect("sse stalled").unwrap();
        if n == 0 { break; }
        seen.push_str(&String::from_utf8_lossy(&buf[..n]));
        if t_one.is_none() && seen.contains("data: one") { t_one = Some(t0.elapsed()); }
        if t_two.is_none() && seen.contains("data: two") { t_two = Some(t0.elapsed()); }
    }
    let (t1, t2) = (t_one.expect("no first event"), t_two.expect("no second event"));
    assert!(t1 < Duration::from_millis(450) && t2 - t1 >= Duration::from_millis(500), "events were buffered: first {t1:?}, second {t2:?}");
    ok!("SSE streams unbuffered through both proxies (first event {t1:?}, second {t2:?})");

    // 3. WebSocket upgrade passes through both legs
    let tcp = TcpStream::connect(("127.0.0.1", cn.port())).await.unwrap();
    let (mut ws, resp) = tokio_tungstenite::client_async(format!("ws://127.0.0.1:{}/ws", cn.port()), tcp).await.unwrap();
    assert_eq!(resp.status().as_u16(), 101);
    for m in ["hello", "second"] {
        ws.send(tokio_tungstenite::tungstenite::Message::Text(m.into())).await.unwrap();
        let got = tokio::time::timeout(Duration::from_secs(5), ws.next()).await.unwrap().unwrap().unwrap();
        assert_eq!(got.into_text().unwrap().as_str(), format!("echo:{m}"));
    }
    ok!("WebSocket upgrade (101) and two echoes through connect -> serve -> upstream");

    // 4. direct clients: serve strips spoofed headers; HTTP/2 works; HTTP/3 works
    let mut t = tls_conn(a.port(), Kx::Prefer, &ca, b"http/1.1", None).await;
    t.write_all(b"GET /echo HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\nX-UniComm-PQ: false\r\nX-UniComm-Policy: evil\r\nX-Forwarded-For: 6.6.6.6\r\n\r\n").await.unwrap();
    let mut buf = Vec::new(); let _ = t.read_to_end(&mut buf).await;
    let r = String::from_utf8_lossy(&buf).to_lowercase();
    assert!(r.contains("x-unicomm-pq: true") && r.contains("x-unicomm-policy: hybrid") && r.contains("host: api.test") && !r.contains("evil") && !r.contains("6.6.6.6"), "{r}");
    ok!("serve strips client-supplied X-UniComm-*/X-Forwarded-For itself (direct TLS client) and keeps the Host header");
    let t = tls_conn(a.port(), Kx::Prefer, &ca, b"h2", None).await;
    assert_eq!(t.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (mut sender, conn) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(t)).await.unwrap();
    tokio::spawn(conn);
    let resp = sender.send_request(http::Request::get("https://localhost/echo").body(Empty::<Bytes>::new()).unwrap()).await.unwrap();
    assert_eq!(resp.status(), 200);
    let body = String::from_utf8_lossy(&resp.into_body().collect().await.unwrap().to_bytes()).to_lowercase();
    assert!(body.contains("x-unicomm-protocol: http/2") && body.contains("x-unicomm-key-exchange: x25519mlkem768"), "{body}");
    ok!("HTTP/2 client -> serve -> HTTP/1.1 upstream (X25519MLKEM768)");
    unicomm_core::server::set_cert_dir(&dir);
    let h3 = unicomm_core::probe::custom("h3", a.port(), Kx::Require, "/", "").await;
    assert!(h3.ok && h3.group.contains("MLKEM") && h3.detail.contains("200") && h3.detail.contains("root"), "{h3:?}");
    ok!("HTTP/3 client (pq-required) -> serve --http3 -> upstream: {} {}", h3.group, h3.detail);

    // 5. metrics + per-handshake JSON log
    let m = raw_tls_get(a.port(), &ca, "/_unicomm/metrics").await;
    assert!(m.contains("unicomm_handshakes_total") && m.contains("x25519mlkem768") && m.contains("unicomm_proxy_requests_total"), "{m}");
    assert!(a.wait_log("\"event\":\"handshake\"").await && a.log_has("\"post_quantum\":true"));
    ok!("handshake JSON log lines (post_quantum:true) and /_unicomm/metrics counters");

    // 6. pq-required connect refuses a classical-only server and logs PQ_REQUIRED
    let to_b = format!("https://localhost:{}", b.port());
    let cb = spawn(&["connect", "--listen", "127.0.0.1:0", "--to", &to_b, "--policy", "pq-required", "--cacert", &ca]);
    let r = raw(cb.port(), "/echo", "").await;
    assert!(r.starts_with("http/1.1 502") && r.contains("pq_required") && !r.contains("x-forwarded-proto"), "{r}");
    assert!(cb.wait_log("\"code\":\"PQ_REQUIRED\"").await);
    ok!("pq-required connect refuses the classical-only listener: 502 PQ_REQUIRED, logged");
    let ch = spawn(&["connect", "--listen", "127.0.0.1:0", "--to", &to_b, "--policy", "hybrid", "--cacert", &ca]);
    let r = raw(ch.port(), "/echo", "").await;
    assert!(r.starts_with("http/1.1 200") && r.contains("x-unicomm-pq: false") && r.contains("x-unicomm-key-exchange: x25519"), "{r}");
    ok!("hybrid connect to the same classical listener works but is reported X-UniComm-PQ: false (hybrid does not prevent downgrade)");

    // 6b. against the real pq-mvp classical demo listener (:8444), when the demo ports are free
    if [8443u16, 8444, 8446, 8088].iter().all(|p| free(*p)) {
        let mut mvp = Command::new(env!("CARGO_BIN_EXE_pq-mvp")).args(["--demo-insecure", "--cert-dir", &dir, "--ui-port", "0"]).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap();
        for _ in 0..100 { if !free(8444) { break; } tokio::time::sleep(Duration::from_millis(100)).await; }
        let cm = spawn(&["connect", "--listen", "127.0.0.1:0", "--to", "https://localhost:8444", "--policy", "pq-required", "--cacert", &ca]);
        let r = raw(cm.port(), "/", "").await;
        let refused = r.starts_with("http/1.1 502") && r.contains("pq_required");
        let _ = mvp.kill(); let _ = mvp.wait();
        assert!(refused, "{r}");
        ok!("pq-required connect refuses the real pq-mvp classical listener :8444 (PQ_REQUIRED)");
    } else { println!("SKIP pq-mvp :8444 check: a demo port (8443/8444/8446/8088) is busy"); }

    // 7. mTLS: no client cert -> rejected; with a cert from the same CA -> 200 and the subject reaches upstream
    let to_c = format!("https://localhost:{}", c.port());
    let cnc = spawn(&["connect", "--listen", "127.0.0.1:0", "--to", &to_c, "--policy", "pq-required", "--cacert", &ca]);
    let r = raw(cnc.port(), "/echo", "").await;
    assert!(r.starts_with("http/1.1 502") && !r.contains("x-forwarded-proto"), "{r}");
    assert!(c.wait_log("\"event\":\"handshake_refused\"").await && c.log_has("client_cert_required"), "{:?}", c.lines.lock().unwrap());
    ok!("mTLS listener rejects a client without a certificate (connect answers 502; serve logs handshake_refused client_cert_required)");
    let (cc, ck) = make_client_cert(&dir);
    let cnm = spawn(&["connect", "--listen", "127.0.0.1:0", "--to", &to_c, "--policy", "pq-required", "--cacert", &ca, "--cert", &cc, "--key", &ck]);
    let r = raw(cnm.port(), "/echo", "").await;
    assert!(r.starts_with("http/1.1 200") && r.contains("x-unicomm-client-subject: cn=test-client") && r.contains("x-unicomm-pq: true"), "{r}");
    ok!("mTLS with a CA-signed client certificate: 200, upstream saw X-UniComm-Client-Subject: CN=test-client");

    // 8. raw TCP mode: TLS-wrap an arbitrary stream (a line echo)
    let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    tokio::spawn(async move { loop { let (mut s, _) = echo.accept().await.unwrap(); tokio::spawn(async move { let mut b = [0u8; 1024]; while let Ok(n) = s.read(&mut b).await { if n == 0 || s.write_all(&b[..n]).await.is_err() { break; } } }); } });
    let st = spawn(&["serve", "--tcp", "--listen", "127.0.0.1:0", "--upstream", &format!("127.0.0.1:{echo_port}"), "--policy", "pq-required", "--cert-dir", &dir]);
    let ct = spawn(&["connect", "--tcp", "--listen", "127.0.0.1:0", "--to", &format!("localhost:{}", st.port()), "--policy", "pq-required", "--cacert", &ca]);
    let mut s = TcpStream::connect(("127.0.0.1", ct.port())).await.unwrap();
    s.write_all(b"SELECT 1;\n").await.unwrap();
    let mut b = [0u8; 64]; let n = tokio::time::timeout(Duration::from_secs(10), s.read(&mut b)).await.unwrap().unwrap();
    assert_eq!(&b[..n], b"SELECT 1;\n");
    assert!(st.wait_log("\"proto\":\"tcp\"").await && st.log_has("X25519MLKEM768"));
    ok!("--tcp mode: bytes echo through connect --tcp -> serve --tcp (X25519MLKEM768)");

    println!("\n{} checks passed", results.len());
}

async fn raw_tls_get(port: u16, ca: &str, path: &str) -> String {
    let mut t = tls_conn(port, Kx::Prefer, ca, b"http/1.1", None).await;
    t.write_all(format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    let mut buf = Vec::new(); let _ = t.read_to_end(&mut buf).await;
    String::from_utf8_lossy(&buf).to_lowercase()
}

/// Client certificate signed by the dev CA that "serve" created in dir (same CA parameters as ensure_certs).
fn make_client_cert(dir: &str) -> (String, String) {
    use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384};
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.distinguished_name.push(DnType::CommonName, "UniComm PQ MVP Local CA (P-384)");
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    let issuer = Issuer::new(ca, KeyPair::from_pem(&std::fs::read_to_string(format!("{dir}/ca-key.pem")).unwrap()).unwrap());
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.distinguished_name.push(DnType::CommonName, "test-client");
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ClientAuth];
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let cert = p.signed_by(&key, &issuer).unwrap();
    let (c, k) = (format!("{dir}/client-cert.pem"), format!("{dir}/client-key.pem"));
    std::fs::write(&c, cert.pem()).unwrap();
    std::fs::write(&k, key.serialize_pem()).unwrap();
    (c, k)
}
