//! gRPC server (src/grpc_server.rs) over the direct PQ-TLS listener, with an independent hyper test client.
mod grpc_common;
use grpc_common::*;
use bytes::Bytes;
use prost::Message;
use std::{sync::{Arc, Once}, time::{Duration, Instant}};
use unicomm_core::{grpc_server::{self, code, pb::*, Backend, GrpcServer, ListenOpts, Running}, Kx, Policy};

fn dir() -> String { format!("{}/grpc_server_{}", env!("CARGO_TARGET_TMPDIR"), std::process::id()) }
fn ca() -> String { format!("{}/ca.pem", dir()) }
fn setup() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| { let _ = std::fs::remove_dir_all(dir()); unicomm_core::server::set_cert_dir(&dir()); unicomm_core::server::ensure_certs().unwrap(); });
}
async fn listen(s: Arc<GrpcServer>, tls: bool) -> (Running, u16) {
    setup();
    let r = grpc_server::start(s, ListenOpts { listen: "127.0.0.1:0".into(), policy: Policy::PqRequired, tls, cert_dir: Some(dir()), grace: Duration::from_secs(2), ..Default::default() }).await.unwrap();
    let p = r.addr.port();
    (r, p)
}
async fn echo() -> (Running, Client) {
    let (r, p) = listen(GrpcServer::builder().with_builtin().build().unwrap(), true).await;
    let c = Client::tls(p, &ca(), Kx::Require).await;
    (r, c)
}
const PQ: &str = "X25519MLKEM768";

#[tokio::test]
async fn unary_with_trailers_and_pq_key_exchange() {
    let (_r, c) = echo().await;
    assert_eq!(c.kx, PQ);
    let o = c.unary("/unicomm.demo.Echo/Say", say("hello"), &[]).await;
    assert_eq!((o.code, o.trailers_only), (0, false), "status must arrive in trailers");
    assert_eq!(o.headers.get("content-type").unwrap(), "application/grpc");
    let r = reply(&o.msgs[0]);
    assert_eq!((r.text.as_str(), r.key_exchange.as_str()), ("hello", PQ));
    let o = c.unary("/unicomm.demo.Echo/Say", say("fail:5"), &[]).await;
    assert_eq!((o.code, o.message.as_str(), o.trailers_only), (code::NOT_FOUND, "requested failure", true));
    let o = c.unary("/unicomm.demo.Echo/Nope", say("x"), &[]).await;
    assert_eq!(o.code, code::UNIMPLEMENTED);
}

#[tokio::test]
async fn server_stream_in_order() {
    let (_r, c) = echo().await;
    let o = c.unary("/unicomm.demo.Echo/Repeat", RepeatRequest { text: "r".into(), count: 5, interval_ms: 5 }, &[]).await;
    assert_eq!(o.code, 0);
    assert_eq!(o.msgs.iter().map(|m| reply(m).seq).collect::<Vec<_>>(), [1, 2, 3, 4, 5]);
}

#[tokio::test]
async fn client_stream_collect() {
    let (_r, c) = echo().await;
    let mut call = c.start("/unicomm.demo.Echo/Collect", &[]);
    for t in ["a", "bb", "ccc"] { call.send(&say(t)); }
    call.finish();
    let o = call.response().await.collect().await;
    let r = CollectReply::decode(o.msgs[0].clone()).unwrap();
    assert_eq!((o.code, r.count, r.bytes, r.first.as_str(), r.key_exchange.as_str()), (0, 3, 6, "a", PQ));
}

#[tokio::test]
async fn bidi_ping_pong_interleaves() {
    let (_r, c) = echo().await;
    let mut call = c.start("/unicomm.demo.Echo/Chat", &[]);
    let mut resp = call.response_early().await;
    for i in 1..=3u32 {
        call.send(&say(&format!("m{i}")));
        let m = resp.next().await.expect("reply before the next request");
        let r = reply(&m);
        assert_eq!((r.text, r.seq), (format!("m{i}"), i));
    }
    call.finish();
    let o = resp.collect().await;
    assert_eq!((o.code, o.msgs.len()), (0, 0));
}

#[tokio::test]
async fn four_mib_message_both_ways() {
    let (_r, c) = echo().await;
    let big = "x".repeat(4 << 20);
    let o = c.unary("/unicomm.demo.Echo/Say", say(&big), &[]).await;
    assert_eq!(o.code, 0, "{}", o.message);
    assert_eq!(reply(&o.msgs[0]).text.len(), 4 << 20);
}

#[tokio::test]
async fn over_limit_is_resource_exhausted() {
    let (_r, p) = listen(GrpcServer::builder().with_builtin().max_recv_message_size(1 << 20).build().unwrap(), true).await;
    let c = Client::tls(p, &ca(), Kx::Require).await;
    let o = c.unary("/unicomm.demo.Echo/Say", say(&"y".repeat(2 << 20)), &[]).await;
    assert_eq!(o.code, code::RESOURCE_EXHAUSTED, "{}", o.message);
    // the connection stays usable
    assert_eq!(c.unary("/unicomm.demo.Echo/Say", say("small"), &[]).await.code, 0);
    // send limit: the server refuses to emit a message above its own limit
    let (_r2, p2) = listen(GrpcServer::builder().with_builtin().max_send_message_size(1 << 10).build().unwrap(), true).await;
    let c2 = Client::tls(p2, &ca(), Kx::Require).await;
    assert_eq!(c2.unary("/unicomm.demo.Echo/Say", say(&"z".repeat(4096)), &[]).await.code, code::RESOURCE_EXHAUSTED);
}

#[tokio::test]
async fn connection_byte_budget() {
    let (_r, p) = listen(GrpcServer::builder().with_builtin().max_connection_bytes(10_000).build().unwrap(), true).await;
    let c = Client::tls(p, &ca(), Kx::Require).await;
    assert_eq!(c.unary("/unicomm.demo.Echo/Say", say(&"a".repeat(6000)), &[]).await.code, 0);
    assert_eq!(c.unary("/unicomm.demo.Echo/Say", say(&"a".repeat(6000)), &[]).await.code, code::RESOURCE_EXHAUSTED);
}

#[tokio::test]
async fn deadline_exceeded() {
    let (_r, c) = echo().await;
    let t = Instant::now();
    let o = c.unary("/unicomm.demo.Echo/Say", say("sleep:5000"), &[("grpc-timeout", "150m")]).await;
    assert_eq!(o.code, code::DEADLINE_EXCEEDED);
    assert!(t.elapsed() < Duration::from_secs(3));
    // a stream that outlives its deadline ends with DEADLINE_EXCEEDED in the trailers
    let o = c.unary("/unicomm.demo.Echo/Repeat", RepeatRequest { text: "r".into(), count: 1000, interval_ms: 50 }, &[("grpc-timeout", "300m")]).await;
    assert_eq!((o.code, o.trailers_only), (code::DEADLINE_EXCEEDED, false));
    assert!(!o.msgs.is_empty() && o.msgs.len() < 20);
    assert_eq!(c.unary("/unicomm.demo.Echo/Say", say("x"), &[("grpc-timeout", "bogus")]).await.code, code::INVALID_ARGUMENT);
}

#[tokio::test]
async fn client_cancel_reaches_the_handler() {
    let (_r, c) = echo().await;
    let before = grpc_server::echo_cancelled();
    let mut call = c.start("/unicomm.demo.Echo/Repeat", &[]);
    call.send(&RepeatRequest { text: "r".into(), count: 1_000_000, interval_ms: 10 });
    let mut resp = call.response().await;
    assert!(resp.next().await.is_some() && resp.next().await.is_some());
    drop(resp); drop(call); // RST_STREAM
    for _ in 0..60 { if grpc_server::echo_cancelled() > before { return; } tokio::time::sleep(Duration::from_millis(50)).await; }
    panic!("server never saw the cancellation");
}

#[tokio::test]
async fn health_and_reflection() {
    let (_r, c) = echo().await;
    let o = c.unary("/grpc.health.v1.Health/Check", HealthCheckRequest { service: String::new() }, &[]).await;
    assert_eq!(HealthCheckResponse::decode(o.msgs[0].clone()).unwrap().status, 1);
    let o = c.unary("/grpc.health.v1.Health/Check", HealthCheckRequest { service: "unicomm.demo.Echo".into() }, &[]).await;
    assert_eq!(HealthCheckResponse::decode(o.msgs[0].clone()).unwrap().status, 1);
    assert_eq!(c.unary("/grpc.health.v1.Health/Check", HealthCheckRequest { service: "no.Such".into() }, &[]).await.code, code::NOT_FOUND);
    // Watch: first message is the current status, the stream stays open until the client leaves
    let mut call = c.start("/grpc.health.v1.Health/Watch", &[]);
    call.send(&HealthCheckRequest { service: "unicomm.demo.Echo".into() });
    let mut w = call.response().await;
    assert_eq!(HealthCheckResponse::decode(w.next().await.unwrap()).unwrap().status, 1);
    drop(w);
    for path in ["/grpc.reflection.v1.ServerReflection/ServerReflectionInfo", "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo"] {
        use unicomm_core::grpc_server::pb::{reflection_request::MessageRequest as Rq, reflection_response::MessageResponse as Rs};
        let mut call = c.start(path, &[]);
        call.send(&ServerReflectionRequest { host: String::new(), message_request: Some(Rq::ListServices(String::new())) });
        call.send(&ServerReflectionRequest { host: String::new(), message_request: Some(Rq::FileContainingSymbol("unicomm.demo.Echo".into())) });
        call.finish();
        let o = call.response().await.collect().await;
        assert_eq!(o.code, 0);
        let Some(Rs::ListServicesResponse(l)) = ServerReflectionResponse::decode(o.msgs[0].clone()).unwrap().message_response else { panic!() };
        assert!(l.service.iter().any(|s| s.name == "unicomm.demo.Echo") && l.service.iter().any(|s| s.name == "grpc.health.v1.Health"));
        let Some(Rs::FileDescriptorResponse(f)) = ServerReflectionResponse::decode(o.msgs[1].clone()).unwrap().message_response else { panic!() };
        let fd = prost_types::FileDescriptorProto::decode(f.file_descriptor_proto[0].as_slice()).unwrap();
        assert_eq!(fd.service[0].name(), "Echo");
    }
}

#[tokio::test]
async fn mock_service_from_descriptor_set() {
    let mocks: serde_json::Map<String, serde_json::Value> = serde_json::from_str(r#"{"unicomm.demo.Echo/Say": {"text": "canned", "seq": 7},
        "unicomm.demo.Echo.Repeat": [{"text": "one"}, {"text": "two"}], "unicomm.demo.Echo/Collect": {"count": 9}}"#).unwrap();
    let s = GrpcServer::builder().mock_services(grpc_server::ECHO_DESC, &mocks).unwrap().build().unwrap();
    let (_r, p) = listen(s, true).await;
    let c = Client::tls(p, &ca(), Kx::Require).await;
    let o = c.unary("/unicomm.demo.Echo/Say", say("anything"), &[]).await;
    let r = reply(&o.msgs[0]);
    assert_eq!((r.text.as_str(), r.seq), ("canned", 7));
    let o = c.unary("/unicomm.demo.Echo/Repeat", RepeatRequest::default(), &[]).await;
    assert_eq!(o.msgs.iter().map(|m| reply(m).text).collect::<Vec<_>>(), ["one", "two"]);
    assert_eq!(c.unary("/unicomm.demo.Echo/Chat", say("x"), &[]).await.code, code::UNIMPLEMENTED); // no mock given
    let mut call = c.start("/unicomm.demo.Echo/Collect", &[]);
    call.send(&say("a")); call.send(&say("b")); call.finish();
    assert_eq!(CollectReply::decode(call.response().await.collect().await.msgs[0].clone()).unwrap().count, 9);
    // reflection serves the same descriptors; a mock for a method that does not exist is rejected up front
    assert!(GrpcServer::builder().mock_services(grpc_server::ECHO_DESC, &serde_json::from_str(r#"{"a.B/C": {}}"#).unwrap()).is_err());
    assert!(GrpcServer::builder().mock_services(grpc_server::ECHO_DESC, &serde_json::from_str(r#"{"unicomm.demo.Echo/Say": {"nope": 1}}"#).unwrap()).is_err());
}

#[tokio::test]
async fn backend_forwarding_front() {
    let (_up, up_port) = listen(GrpcServer::builder().with_builtin().build().unwrap(), false).await; // h2c echo
    let front = GrpcServer::builder().with_health().backend(&Backend::new(&format!("127.0.0.1:{up_port}"), Policy::Hybrid, None).unwrap()).build().unwrap();
    let (_r, p) = listen(front, true).await;
    let c = Client::tls(p, &ca(), Kx::Require).await;
    assert_eq!(c.kx, PQ);
    let o = c.unary("/unicomm.demo.Echo/Say", say("via front"), &[("x-unicomm-key-exchange", "FAKE")]).await;
    let r = reply(&o.msgs[0]);
    assert_eq!((o.code, o.trailers_only, r.text.as_str()), (0, false, "via front"));
    assert_eq!((r.key_exchange.as_str(), r.forwarded_key_exchange.as_str()), ("plaintext", PQ), "front leg group reaches the backend, client spoof dropped");
    // status and message come back from the backend
    let o = c.unary("/unicomm.demo.Echo/Say", say("fail:9"), &[]).await;
    assert_eq!((o.code, o.message.as_str()), (code::FAILED_PRECONDITION, "requested failure"));
    // streaming through the front, in order; and a client stream
    let o = c.unary("/unicomm.demo.Echo/Repeat", RepeatRequest { text: "s".into(), count: 4, interval_ms: 5 }, &[]).await;
    assert_eq!((o.code, o.msgs.iter().map(|m| reply(m).seq).collect::<Vec<_>>()), (0, vec![1, 2, 3, 4]));
    let mut call = c.start("/unicomm.demo.Echo/Chat", &[]);
    let mut resp = call.response_early().await;
    for i in 1..=2u32 { call.send(&say("p")); assert_eq!(reply(&resp.next().await.unwrap()).seq, i); }
    // deadline reaches the backend
    assert_eq!(c.unary("/unicomm.demo.Echo/Say", say("sleep:5000"), &[("grpc-timeout", "200m")]).await.code, code::DEADLINE_EXCEEDED);
    // local handlers still answer
    assert_eq!(c.unary("/grpc.health.v1.Health/Check", HealthCheckRequest::default(), &[]).await.code, 0);
}

#[tokio::test]
async fn backend_down_is_unavailable() {
    let dead = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let front = GrpcServer::builder().backend(&Backend::new(&format!("127.0.0.1:{dead}"), Policy::Hybrid, None).unwrap()).build().unwrap();
    let (_r, p) = listen(front, true).await;
    let c = Client::tls(p, &ca(), Kx::Require).await;
    let o = c.unary("/x.Y/Z", say("x"), &[]).await;
    assert_eq!((o.code, o.trailers_only), (code::UNAVAILABLE, true));
}

#[tokio::test]
async fn graceful_shutdown_drains_then_closes() {
    let (r, c) = echo().await;
    assert_eq!(c.unary("/unicomm.demo.Echo/Say", say("a"), &[]).await.code, 0);
    let t = Instant::now();
    r.stop().await;
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn non_grpc_request_and_cli_args() {
    let (_r, p) = listen(GrpcServer::builder().with_builtin().build().unwrap(), false).await;
    let c = Client::plain(p).await;
    let o = c.unary("/unicomm.demo.Echo/Say", say("plain h2c"), &[]).await;
    assert_eq!((o.code, reply(&o.msgs[0]).key_exchange.as_str()), (0, "plaintext"));
    grpc_server::run(vec!["--help".into()]).await.unwrap();
    assert!(grpc_server::run(vec!["--mock".into(), r#"{"a.B/C": {}}"#.into()]).await.is_err());
    assert!(grpc_server::run(vec!["--bogus".into()]).await.is_err());
    let _ = Bytes::new();
}
