//! gRPC through `unicomm serve` (PQ front, h2c upstream) and `unicomm connect` (h2 + PQ to a remote). Real child processes.
mod grpc_common;
use grpc_common::*;
use prost::Message;
use std::{io::{BufRead, BufReader}, process::{Child, Command, Stdio}, sync::{Arc, Once}, time::Duration};
use unicomm_core::{grpc_server::{self, code, pb::*, GrpcServer, ListenOpts, Running}, Kx, Policy};

struct Proc { child: Child, port: u16 }
impl Drop for Proc { fn drop(&mut self) { let _ = self.child.kill(); let _ = self.child.wait(); } }
fn spawn(args: &[&str]) -> Proc {
    let mut child = Command::new(env!("CARGO_BIN_EXE_unicomm")).args(args).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().unwrap();
    let out = child.stdout.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || for l in BufReader::new(out).lines().map_while(Result::ok) {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&l) { if v["event"] == "ready" { let _ = tx.send(v); } }
    });
    let ready = rx.recv_timeout(Duration::from_secs(30)).expect("no ready line");
    Proc { child, port: ready["port"].as_u64().unwrap() as u16 }
}
fn dir() -> String { format!("{}/proxy_grpc_{}", env!("CARGO_TARGET_TMPDIR"), std::process::id()) }
fn ca() -> String { format!("{}/ca.pem", dir()) }
fn setup() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| { let _ = std::fs::remove_dir_all(dir()); unicomm_core::server::set_cert_dir(&dir()); unicomm_core::server::ensure_certs().unwrap(); });
}
async fn upstream(s: Arc<GrpcServer>, tls: bool) -> (Running, u16) {
    setup();
    let r = grpc_server::start(s, ListenOpts { listen: "127.0.0.1:0".into(), policy: Policy::PqRequired, tls, cert_dir: Some(dir()), grace: Duration::from_secs(2), ..Default::default() }).await.unwrap();
    let p = r.addr.port();
    (r, p)
}
const PQ: &str = "X25519MLKEM768";

/// Echo h2c upstream (1 MiB message limit) and a serve front (hybrid policy, the client demands pq via Kx::Require).
async fn front() -> (Running, Proc, Client) {
    setup();
    let (up, up_port) = upstream(GrpcServer::builder().with_builtin().max_recv_message_size(1 << 20).max_send_message_size(8 << 20).build().unwrap(), false).await;
    let s = spawn(&["serve", "--listen", "127.0.0.1:0", "--upstream", &format!("http://127.0.0.1:{up_port}"), "--policy", "hybrid", "--cert-dir", &dir()]);
    let c = Client::tls(s.port, &ca(), Kx::Require).await;
    (up, s, c)
}

#[tokio::test]
async fn serve_grpc_all_four_kinds_with_trailers() {
    let (_up, _s, c) = front().await;
    assert_eq!(c.kx, PQ, "front leg");
    // unary: status in trailers, upstream saw the front-leg group (client spoof stripped, proxy value wins)
    let o = c.unary("/unicomm.demo.Echo/Say", say("hi"), &[("x-unicomm-key-exchange", "FAKE"), ("x-forwarded-for", "6.6.6.6")]).await;
    let r = reply(&o.msgs[0]);
    assert_eq!((o.code, o.trailers_only, r.text.as_str()), (0, false, "hi"));
    assert_eq!((r.key_exchange.as_str(), r.forwarded_key_exchange.as_str()), ("plaintext", PQ));
    // upstream-set grpc-status and message come back through the proxy
    let o = c.unary("/unicomm.demo.Echo/Say", say("fail:7"), &[]).await;
    assert_eq!((o.code, o.message.as_str()), (code::PERMISSION_DENIED, "requested failure"));
    // server stream: ordered, and not buffered (the first message arrives long before the last)
    let mut call = c.start("/unicomm.demo.Echo/Repeat", &[]);
    call.send(&RepeatRequest { text: "s".into(), count: 4, interval_ms: 400 }); call.finish();
    let mut resp = call.response().await;
    let t = std::time::Instant::now();
    assert_eq!(reply(&resp.next().await.unwrap()).seq, 1);
    assert!(t.elapsed() < Duration::from_millis(350), "first message was held back (buffered)");
    let o = resp.collect().await;
    assert_eq!((o.code, o.msgs.iter().map(|m| reply(m).seq).collect::<Vec<_>>()), (0, vec![2, 3, 4]));
    assert!(o.trailers.is_some());
    // client stream
    let mut call = c.start("/unicomm.demo.Echo/Collect", &[]);
    for t in ["a", "bb", "ccc"] { call.send(&say(t)); }
    call.finish();
    let o = call.response().await.collect().await;
    let r = CollectReply::decode(o.msgs[0].clone()).unwrap();
    assert_eq!((o.code, r.count, r.bytes, r.forwarded_key_exchange.as_str()), (0, 3, 6, PQ));
    // bidi: replies interleave with requests
    let mut call = c.start("/unicomm.demo.Echo/Chat", &[]);
    let mut resp = call.response().await;
    for i in 1..=3u32 { call.send(&say("m")); assert_eq!(reply(&resp.next().await.unwrap()).seq, i); }
    call.finish();
    assert_eq!(resp.collect().await.code, 0);
}

#[tokio::test]
async fn serve_grpc_large_limit_deadline_cancel() {
    let (_up, _s, c) = front().await;
    // 4 MiB response: upstream accepts requests up to 1 MiB, so ask for a big reply via a stream of small requests instead
    let mut call = c.start("/unicomm.demo.Echo/Chat", &[]);
    let mut resp = call.response().await;
    let big = "q".repeat(900 << 10);
    let mut total = 0;
    for _ in 0..5 { call.send(&say(&big)); total += reply(&resp.next().await.unwrap()).text.len(); }
    call.finish();
    assert!(total > 4 << 20);
    // upstream limit surfaces as RESOURCE_EXHAUSTED through the proxy
    let o = c.unary("/unicomm.demo.Echo/Say", say(&"x".repeat(2 << 20)), &[]).await;
    assert_eq!(o.code, code::RESOURCE_EXHAUSTED, "{}", o.message);
    // grpc-timeout is forwarded: the upstream enforces it
    let o = c.unary("/unicomm.demo.Echo/Say", say("sleep:5000"), &[("grpc-timeout", "200m")]).await;
    assert_eq!(o.code, code::DEADLINE_EXCEEDED);
    // cancel propagates to the upstream handler
    let before = grpc_server::echo_cancelled();
    let mut call = c.start("/unicomm.demo.Echo/Repeat", &[]);
    call.send(&RepeatRequest { text: "r".into(), count: 1_000_000, interval_ms: 10 });
    let mut resp = call.response().await;
    assert!(resp.next().await.is_some());
    drop(resp); drop(call);
    for _ in 0..80 { if grpc_server::echo_cancelled() > before { return; } tokio::time::sleep(Duration::from_millis(50)).await; }
    panic!("upstream never saw the cancellation");
}

#[tokio::test]
async fn serve_grpc_four_mib_unary() {
    setup();
    let (_up, up_port) = upstream(GrpcServer::builder().with_builtin().build().unwrap(), false).await;
    let s = spawn(&["serve", "--listen", "127.0.0.1:0", "--upstream", &format!("h2c://127.0.0.1:{up_port}"), "--policy", "pq-required", "--cert-dir", &dir()]);
    let c = Client::tls(s.port, &ca(), Kx::Require).await;
    let o = c.unary("/unicomm.demo.Echo/Say", say(&"w".repeat(4 << 20)), &[]).await;
    assert_eq!(o.code, 0, "{}", o.message);
    assert_eq!(reply(&o.msgs[0]).text.len(), 4 << 20);
}

#[tokio::test]
async fn serve_grpc_upstream_down_is_unavailable() {
    setup();
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let s = spawn(&["serve", "--listen", "127.0.0.1:0", "--upstream", &format!("http://127.0.0.1:{dead}"), "--cert-dir", &dir()]);
    let c = Client::tls(s.port, &ca(), Kx::Require).await;
    let o = c.unary("/unicomm.demo.Echo/Say", say("x"), &[]).await;
    assert_eq!((o.code, o.trailers_only), (code::UNAVAILABLE, true));
    assert_eq!(o.headers.get("content-type").unwrap(), "application/grpc");
    assert!(o.message.contains("cannot reach upstream"), "{}", o.message);
}

#[tokio::test]
async fn connect_grpc_to_a_pq_remote() {
    setup();
    let (_remote, rp) = upstream(GrpcServer::builder().with_builtin().build().unwrap(), true).await;
    let cn = spawn(&["connect", "--listen", "127.0.0.1:0", "--to", &format!("https://localhost:{rp}"), "--policy", "pq-required", "--cacert", &ca()]);
    let c = Client::plain(cn.port).await; // local plain h2c in, PQ h2 out
    let o = c.unary("/unicomm.demo.Echo/Say", say("through connect"), &[]).await;
    let r = reply(&o.msgs[0]);
    assert_eq!((o.code, o.trailers_only, r.text.as_str(), r.key_exchange.as_str()), (0, false, "through connect", PQ));
    assert_eq!(o.headers.get("x-unicomm-key-exchange").unwrap(), PQ);
    let o = c.unary("/unicomm.demo.Echo/Repeat", RepeatRequest { text: "s".into(), count: 3, interval_ms: 5 }, &[]).await;
    assert_eq!((o.code, o.msgs.len()), (0, 3));
    let o = c.unary("/unicomm.demo.Echo/Say", say("fail:3"), &[]).await;
    assert_eq!(o.code, code::INVALID_ARGUMENT);
}
