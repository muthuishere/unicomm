//! Tests for the unicomm gRPC client: an in-test hyper h2 gRPC server (no tonic, no grpc_server.rs) covers every call
//! shape, status/trailers, deadline, cancel, oversize rejection and reflection; TLS tests use unicomm_core's server
//! config (hybrid -> X25519MLKEM768, classical-only server refused by pq-required). Run: cargo test --test grpc_client
use bytes::Bytes;
use futures_util::{stream::BoxStream, StreamExt};
use http::{HeaderMap, HeaderValue, Response};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use prost_reflect::{DescriptorPool, DynamicMessage};
use std::{convert::Infallible, sync::{atomic::{AtomicBool, Ordering}, Arc}, time::{Duration, Instant}};
use tokio::{net::TcpListener, sync::mpsc};
use unicomm_core::grpc::{frame::*, schema::{self, reflection::{self, server_reflection_request::MessageRequest as Req, server_reflection_response::MessageResponse as Resp}}, CallOptions, Client, Code, PolicyRefused};
use unicomm_core::{server::server_config_with, Kx, Policy};

#[derive(Clone, PartialEq, prost::Message)]
struct Msg { #[prost(string, tag = "1")] text: String }
fn msg(t: &str) -> Vec<u8> { Msg { text: t.into() }.encode_to_vec() }
fn text(b: &[u8]) -> String { Msg::decode(b).unwrap().text }

fn fdp() -> prost_types::FileDescriptorProto {
    use prost_types::*;
    let m = |n: &str, cs: bool, ss: bool| MethodDescriptorProto { name: Some(n.into()), input_type: Some(".test.Msg".into()), output_type: Some(".test.Msg".into()), client_streaming: Some(cs), server_streaming: Some(ss), ..Default::default() };
    FileDescriptorProto {
        name: Some("test.proto".into()), package: Some("test".into()), syntax: Some("proto3".into()),
        message_type: vec![DescriptorProto { name: Some("Msg".into()), field: vec![FieldDescriptorProto { name: Some("text".into()), number: Some(1), label: Some(1), r#type: Some(9), json_name: Some("text".into()), ..Default::default() }], ..Default::default() }],
        service: vec![ServiceDescriptorProto { name: Some("Echo".into()), method: vec![m("Unary", false, false), m("ServerStream", false, true), m("ClientStream", true, false), m("Bidi", true, true), m("Slow", false, false), m("Big", false, false), m("Hang", false, true), m("ErrAfter", false, true)], ..Default::default() }],
        ..Default::default()
    }
}

struct Cfg { no_v1: bool, cancelled: Arc<AtomicBool> }
type Body = StreamBody<BoxStream<'static, Result<Frame<Bytes>, Infallible>>>;

fn trailers(code: i32, message: &str, extra: &[(&str, &str)]) -> Frame<Bytes> {
    let mut t = HeaderMap::new();
    t.insert("grpc-status", code.to_string().parse().unwrap());
    if !message.is_empty() { t.insert("grpc-message", percent_encode(message).parse().unwrap()); }
    for (k, v) in extra { t.insert(http::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap()); }
    Frame::trailers(t)
}
fn resp(headers: &[(&str, String)], rx: mpsc::Receiver<Frame<Bytes>>) -> Response<Body> {
    let s: BoxStream<'static, _> = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|f| (Ok(f), rx)) }).boxed();
    let mut r = Response::new(StreamBody::new(s));
    r.headers_mut().insert("content-type", HeaderValue::from_static("application/grpc"));
    for (k, v) in headers { r.headers_mut().insert(http::HeaderName::from_bytes(k.as_bytes()).unwrap(), v.parse().unwrap()); }
    r
}
fn trailers_only(code: i32, message: &str) -> Response<Body> {
    let mut r = Response::new(StreamBody::new(futures_util::stream::empty().boxed()));
    r.headers_mut().insert("content-type", HeaderValue::from_static("application/grpc"));
    r.headers_mut().insert("grpc-status", code.to_string().parse().unwrap());
    r.headers_mut().insert("grpc-message", percent_encode(message).parse().unwrap());
    r
}

struct Reader { body: Incoming, dec: FrameDecoder }
impl Reader {
    fn new(body: Incoming) -> Self { Reader { body, dec: FrameDecoder::new(1 << 24) } }
    async fn next(&mut self) -> Option<Bytes> {
        loop {
            if let Some(m) = self.dec.next_message().unwrap() { return Some(m); }
            match self.body.frame().await { Some(Ok(f)) => { if let Ok(d) = f.into_data() { self.dec.push(&d); } } _ => return None }
        }
    }
}
fn data(m: &[u8]) -> Frame<Bytes> { Frame::data(encode_frame(m)) }

async fn handle(req: http::Request<Incoming>, cfg: Arc<Cfg>) -> Result<Response<Body>, Infallible> {
    let path = req.uri().path().to_string();
    let hdr = |k: &str| req.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    let seen = [("x-seen-timeout", hdr("grpc-timeout")), ("x-seen-md", hdr("x-test")), ("x-seen-bin", hdr("x-test-bin")), ("x-seen-te", hdr("te")), ("x-seen-ct", hdr("content-type"))];
    let mut rd = Reader::new(req.into_body());
    let (tx, rx) = mpsc::channel::<Frame<Bytes>>(16);
    let m = path.rsplit('/').next().unwrap_or("").to_string();
    if path.contains("/grpc.reflection.") {
        if cfg.no_v1 && path.contains(".v1.") { return Ok(trailers_only(12, "unknown service grpc.reflection.v1.ServerReflection")); }
        let f = fdp().encode_to_vec();
        tokio::spawn(async move {
            while let Some(b) = rd.next().await {
                let r = reflection::ServerReflectionRequest::decode(b.as_ref()).unwrap();
                let out = match r.message_request {
                    Some(Req::ListServices(_)) => Resp::ListServicesResponse(reflection::ListServiceResponse { service: vec![reflection::ServiceResponse { name: "test.Echo".into() }, reflection::ServiceResponse { name: "grpc.reflection.v1.ServerReflection".into() }] }),
                    Some(Req::FileContainingSymbol(s)) if s.starts_with("test.") => Resp::FileDescriptorResponse(reflection::FileDescriptorResponse { file_descriptor_proto: vec![f.clone()] }),
                    Some(Req::FileByFilename(n)) if n == "test.proto" => Resp::FileDescriptorResponse(reflection::FileDescriptorResponse { file_descriptor_proto: vec![f.clone()] }),
                    _ => Resp::ErrorResponse(reflection::ErrorResponse { error_code: 5, error_message: "not found".into() }),
                };
                let _ = tx.send(data(&reflection::ServerReflectionResponse { message_response: Some(out), ..Default::default() }.encode_to_vec())).await;
            }
            let _ = tx.send(trailers(0, "", &[])).await;
        });
        return Ok(resp(&[], rx));
    }
    if path == "/grpc.health.v1.Health/Check" {
        let q = rd.next().await.unwrap_or_default();
        let svc = String::from_utf8_lossy(q.get(2..).unwrap_or(&[])).to_string();
        if svc == "unknown" { return Ok(trailers_only(5, "unknown service")); }
        let st = if svc == "down" { 2 } else { 1 };
        let _ = tx.send(data(&[0x08, st])).await; let _ = tx.send(trailers(0, "", &[])).await;
        return Ok(resp(&[], rx));
    }
    if path == "/grpc.health.v1.Health/Watch" {
        tokio::spawn(async move { let _ = tx.send(data(&[0x08, 1])).await; tokio::time::sleep(Duration::from_millis(100)).await; let _ = tx.send(data(&[0x08, 2])).await; let _ = tx.send(trailers(0, "", &[])).await; });
        return Ok(resp(&[], rx));
    }
    match m.as_str() {
        "Unary" => {
            let t = text(&rd.next().await.unwrap_or_default());
            if t == "fail" { return Ok(trailers_only(5, "r\u{e9}sum\u{e9} 100% gone")); }
            let _ = tx.send(data(&msg(&format!("echo:{t}")))).await;
            let _ = tx.send(trailers(0, "", &[("x-trailer", "tv")])).await;
            Ok(resp(&seen, rx))
        }
        "ServerStream" => {
            let n: usize = text(&rd.next().await.unwrap_or_default()).parse().unwrap_or(0);
            tokio::spawn(async move { for i in 0..n { let _ = tx.send(data(&msg(&i.to_string()))).await; } let _ = tx.send(trailers(0, "", &[])).await; });
            Ok(resp(&[], rx))
        }
        "ClientStream" => {
            tokio::spawn(async move {
                let mut all = vec![];
                while let Some(b) = rd.next().await { all.push(text(&b)); }
                let _ = tx.send(data(&msg(&all.join(",")))).await; let _ = tx.send(trailers(0, "", &[])).await;
            });
            Ok(resp(&[], rx))
        }
        "Bidi" => {
            tokio::spawn(async move {
                while let Some(b) = rd.next().await { let _ = tx.send(data(&msg(&format!("echo:{}", text(&b))))).await; }
                let _ = tx.send(trailers(0, "", &[])).await;
            });
            Ok(resp(&[], rx))
        }
        "Slow" => { tokio::spawn(async move { tokio::time::sleep(Duration::from_secs(20)).await; drop(tx); }); Ok(resp(&seen, rx)) }
        "Big" => {
            tokio::spawn(async move {
                let mut f = vec![0u8]; f.extend_from_slice(&(100_000_000u32).to_be_bytes()); f.extend_from_slice(&[7; 10]);
                let _ = tx.send(Frame::data(Bytes::from(f))).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            });
            Ok(resp(&[], rx))
        }
        "Hang" => {
            let flag = cfg.cancelled.clone();
            tokio::spawn(async move {
                let _ = rd.next().await;
                let _ = tx.send(data(&msg("first"))).await;
                loop { match rd.body.frame().await { Some(Ok(_)) => {} Some(Err(_)) | None => break } }
                flag.store(true, Ordering::SeqCst);
            });
            Ok(resp(&[], rx))
        }
        "ErrAfter" => {
            tokio::spawn(async move { let _ = tx.send(data(&msg("one"))).await; let _ = tx.send(trailers(13, "boom", &[])).await; });
            Ok(resp(&[], rx))
        }
        _ => Ok(trailers_only(12, "unknown method")),
    }
}

async fn spawn_server(tls: Option<Arc<rustls::ServerConfig>>, cfg: Cfg) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let cfg = Arc::new(cfg);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else { return };
            let (tls, cfg) = (tls.clone(), cfg.clone());
            tokio::spawn(async move {
                async fn serve<I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(io: I, cfg: Arc<Cfg>) {
                    let svc = hyper::service::service_fn(move |r| handle(r, cfg.clone()));
                    let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new()).serve_connection(TokioIo::new(io), svc).await;
                }
                match tls {
                    Some(c) => { if let Ok(s) = tokio_rustls::TlsAcceptor::from(c).accept(tcp).await { serve(s, cfg).await } }
                    None => serve(tcp, cfg).await,
                }
            });
        }
    });
    port
}
async fn plain() -> (u16, Arc<AtomicBool>) {
    let c = Arc::new(AtomicBool::new(false));
    (spawn_server(None, Cfg { no_v1: false, cancelled: c.clone() }).await, c)
}
fn h2c() -> CallOptions { CallOptions { plaintext: true, policy: Policy::Classical, ..Default::default() } }
async fn connect(port: u16) -> Client { Client::connect(&format!("127.0.0.1:{port}"), &h2c()).await.unwrap() }

// ---------- unit ----------
#[test]
fn frames_split_and_joined() {
    let mut all = encode_frame(b"hello").to_vec(); all.extend_from_slice(&encode_frame(b"")); all.extend_from_slice(&encode_frame(b"world!"));
    let mut d = FrameDecoder::new(100);
    let mut got = vec![];
    for b in &all { d.push(&[*b]); while let Some(m) = d.next_message().unwrap() { got.push(m); } }
    assert_eq!(got, vec![Bytes::from("hello"), Bytes::new(), Bytes::from("world!")]);
    let mut d = FrameDecoder::new(100); d.push(&all);
    assert_eq!(d.next_message().unwrap().unwrap(), "hello"); assert_eq!(d.next_message().unwrap().unwrap(), ""); assert_eq!(d.next_message().unwrap().unwrap(), "world!");
    assert!(d.next_message().unwrap().is_none() && d.pending() == 0);
}
#[test]
fn frame_limits_and_compression() {
    let mut d = FrameDecoder::new(10); d.push(&[0, 0, 0, 1, 0]); // claims 256 bytes, none present: rejected from the header alone
    assert_eq!(d.next_message().unwrap_err().code, Code::ResourceExhausted);
    let mut d = FrameDecoder::new(10); d.push(&[1, 0, 0, 0, 1, 9]);
    assert_eq!(d.next_message().unwrap_err().code, Code::Unimplemented);
}
#[test]
fn timeout_status_and_percent() {
    assert_eq!(encode_timeout(Duration::from_millis(1500)), "1500m");
    assert_eq!(encode_timeout(Duration::from_millis(1501)), "1501m");
    assert_eq!(encode_timeout(Duration::from_secs(100_000)), "100000S");
    assert!(encode_timeout(Duration::from_secs(1 << 40)).len() <= 9);
    assert_eq!(decode_timeout("250m"), Some(Duration::from_millis(250)));
    assert_eq!(percent_decode(&percent_encode("r\u{e9}sum\u{e9} 100% \u{1f600}")), "r\u{e9}sum\u{e9} 100% \u{1f600}");
    assert_eq!(percent_decode("bad%zz%4"), "bad%zz%4");
    assert_eq!(Code::from_i32(99), Code::Unknown); assert_eq!(Code::NotFound.name(), "NOT_FOUND"); assert_eq!(Code::NotFound.exit_code(), 69);
}

// ---------- calls over h2c ----------
#[tokio::test(flavor = "multi_thread")]
async fn unary_metadata_and_trailers() {
    let (port, _) = plain().await;
    let c = connect(port).await;
    let o = CallOptions { timeout: Some(Duration::from_secs(5)), metadata: vec![("X-Test".into(), "v1".into()), ("x-test-bin".into(), "AQID".into())], ..h2c() };
    let mut call = c.call("/test.Echo/Unary", &o).await.unwrap();
    call.send(&msg("hi")).await.unwrap(); call.close_send();
    assert_eq!(text(&call.recv().await.unwrap().unwrap()), "echo:hi");
    assert!(call.recv().await.unwrap().is_none());
    let h: std::collections::HashMap<_, _> = call.receiver().headers().iter().cloned().collect();
    assert_eq!(h["x-seen-md"], "v1"); assert_eq!(h["x-seen-bin"], "AQID"); assert_eq!(h["x-seen-timeout"], "5S"); assert_eq!(h["x-seen-te"], "trailers"); assert_eq!(h["x-seen-ct"], "application/grpc");
    let st = call.receiver().status().unwrap();
    assert!(st.is_ok() && st.metadata.contains(&("x-trailer".into(), "tv".into())), "{st:?}");
    // convenience unary
    assert_eq!(text(&c.unary("/test.Echo/Unary", &msg("x"), &h2c()).await.unwrap()), "echo:x");
    // bad metadata is rejected locally
    let bad = CallOptions { metadata: vec![("grpc-foo".into(), "x".into())], ..h2c() };
    assert_eq!(c.call("/test.Echo/Unary", &bad).await.err().unwrap().code, Code::InvalidArgument);
}

#[tokio::test(flavor = "multi_thread")]
async fn error_status_trailers_only_is_percent_decoded() {
    let (port, _) = plain().await;
    let c = connect(port).await;
    let e = c.unary("/test.Echo/Unary", &msg("fail"), &h2c()).await.unwrap_err();
    assert_eq!((e.code, e.message.as_str()), (Code::NotFound, "r\u{e9}sum\u{e9} 100% gone"));
    let e = c.unary("/test.Echo/Nope", &msg("x"), &h2c()).await.unwrap_err();
    assert_eq!(e.code, Code::Unimplemented);
    // message then error trailers: the message is delivered first
    let mut call = c.call("/test.Echo/ErrAfter", &h2c()).await.unwrap();
    call.send(&msg("")).await.unwrap(); call.close_send();
    assert_eq!(text(&call.recv().await.unwrap().unwrap()), "one");
    let e = call.recv().await.unwrap_err();
    assert_eq!((e.code, e.message.as_str()), (Code::Internal, "boom"));
}

#[tokio::test(flavor = "multi_thread")]
async fn streaming_shapes() {
    let (port, _) = plain().await;
    let c = connect(port).await;
    // server streaming
    let mut call = c.call("/test.Echo/ServerStream", &h2c()).await.unwrap();
    call.send(&msg("5")).await.unwrap(); call.close_send();
    let mut got = vec![]; while let Some(m) = call.recv().await.unwrap() { got.push(text(&m)); }
    assert_eq!(got, ["0", "1", "2", "3", "4"]);
    // client streaming
    let mut call = c.call("/test.Echo/ClientStream", &h2c()).await.unwrap();
    for t in ["a", "b", "c"] { call.send(&msg(t)).await.unwrap(); }
    call.close_send();
    assert_eq!(text(&call.recv().await.unwrap().unwrap()), "a,b,c"); assert!(call.recv().await.unwrap().is_none());
    // bidi: each reply arrives before the next request is sent
    let mut call = c.call("/test.Echo/Bidi", &h2c()).await.unwrap();
    for t in ["x", "y", "z"] { call.send(&msg(t)).await.unwrap(); assert_eq!(text(&call.recv().await.unwrap().unwrap()), format!("echo:{t}")); }
    call.close_send(); assert!(call.recv().await.unwrap().is_none());
    // unary cardinality: a server-streaming method used as unary yields an error
    let e = c.unary("/test.Echo/ServerStream", &msg("2"), &h2c()).await.unwrap_err();
    assert_eq!(e.code, Code::Internal);
    // split halves
    let (tx, mut rx) = c.call("/test.Echo/Bidi", &h2c()).await.unwrap().split();
    let t = tokio::spawn(async move { for i in 0..50 { tx.send(&msg(&i.to_string())).await.unwrap(); } });
    for i in 0..50 { assert_eq!(text(&rx.recv().await.unwrap().unwrap()), format!("echo:{i}")); }
    t.await.unwrap(); assert!(rx.recv().await.unwrap().is_none());
}

#[tokio::test(flavor = "multi_thread")]
async fn deadline_exceeded() {
    let (port, _) = plain().await;
    let c = connect(port).await;
    let t = Instant::now();
    let o = CallOptions { timeout: Some(Duration::from_millis(300)), ..h2c() };
    let e = c.unary("/test.Echo/Slow", &msg("x"), &o).await.unwrap_err();
    assert_eq!(e.code, Code::DeadlineExceeded);
    assert!(t.elapsed() < Duration::from_secs(5));
}

#[tokio::test(flavor = "multi_thread")]
async fn oversize_message_rejected_before_allocation() {
    let (port, _) = plain().await;
    let c = connect(port).await;
    let t = Instant::now();
    let e = c.unary("/test.Echo/Big", &msg("x"), &h2c()).await.unwrap_err(); // header claims 100 MB, 10 bytes follow
    assert_eq!(e.code, Code::ResourceExhausted, "{e}");
    assert!(t.elapsed() < Duration::from_secs(3));
    let small = CallOptions { max_message_size: 4, ..h2c() };
    let call = c.call("/test.Echo/Unary", &small).await.unwrap();
    assert_eq!(call.send(&msg("longer than four")).await.unwrap_err().code, Code::ResourceExhausted);
}

#[tokio::test(flavor = "multi_thread")]
async fn dropping_the_call_cancels_the_stream() {
    let (port, cancelled) = plain().await;
    let c = connect(port).await;
    let mut call = c.call("/test.Echo/Hang", &h2c()).await.unwrap();
    call.send(&msg("go")).await.unwrap();
    assert_eq!(text(&call.recv().await.unwrap().unwrap()), "first");
    assert!(!cancelled.load(Ordering::SeqCst));
    drop(call);
    for _ in 0..40 { if cancelled.load(Ordering::SeqCst) { return; } tokio::time::sleep(Duration::from_millis(50)).await; }
    panic!("server never saw the stream reset");
}

#[tokio::test(flavor = "multi_thread")]
async fn reflection_v1_and_v1alpha_fallback() {
    for no_v1 in [false, true] {
        let port = spawn_server(None, Cfg { no_v1, cancelled: Default::default() }).await;
        let c = connect(port).await;
        let mut r = schema::Reflection::open(&c, &h2c()).await.unwrap();
        assert_eq!(r.version, if no_v1 { "v1alpha" } else { "v1" });
        assert!(r.list_services().await.unwrap().contains(&"test.Echo".to_string()));
        let pool = r.pool_for_symbol("test.Echo").await.unwrap();
        let svc = pool.get_service_by_name("test.Echo").unwrap();
        assert_eq!(svc.methods().count(), 8);
        let d = schema::describe_symbol(&pool, "test.Echo").unwrap();
        assert!(d.contains("rpc Bidi ( stream test.Msg ) returns ( stream test.Msg );"), "{d}");
        assert!(schema::describe_symbol(&pool, "test.Msg").unwrap().contains("string text = 1;"));
        // dynamic json <-> bytes through the reflected schema
        let m = DynamicMessage::deserialize(pool.get_message_by_name("test.Msg").unwrap(), serde_json::json!({"text": "dyn"})).unwrap();
        assert_eq!(text(&c.unary("/test.Echo/Unary", &m.encode_to_vec(), &h2c()).await.unwrap()), "echo:dyn");
    }
}

// ---------- TLS ----------
fn make_pki() -> String {
    use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PKCS_ECDSA_P384_SHA384};
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!("unicomm-grpc-test-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
    std::fs::create_dir_all(&dir).unwrap();
    let ca_params = || { let mut p = CertificateParams::new(Vec::<String>::new()).unwrap(); p.distinguished_name.push(DnType::CommonName, "grpc test CA"); p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained); p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::DigitalSignature]; p };
    let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let ca_pem = ca_params().self_signed(&ca_key).unwrap().pem();
    let issuer = Issuer::new(ca_params(), ca_key);
    let key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384).unwrap();
    let mut p = CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth]; p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    let cert = p.signed_by(&key, &issuer).unwrap();
    let d = dir.to_str().unwrap().to_string();
    std::fs::write(format!("{d}/ca.pem"), ca_pem).unwrap(); std::fs::write(format!("{d}/cert.pem"), cert.pem()).unwrap(); std::fs::write(format!("{d}/key.pem"), key.serialize_pem()).unwrap();
    d
}
async fn tls_server(kx: Kx, dir: &str) -> u16 {
    let cfg = server_config_with(kx, &[b"h2"], Some((&format!("{dir}/cert.pem"), &format!("{dir}/key.pem")))).unwrap();
    spawn_server(Some(Arc::new(cfg)), Cfg { no_v1: false, cancelled: Default::default() }).await
}
fn tls_opts(policy: Policy, dir: &str) -> CallOptions { CallOptions { policy, cacert: Some(format!("{dir}/ca.pem")), ..Default::default() } }

#[tokio::test(flavor = "multi_thread")]
async fn tls_hybrid_negotiates_x25519mlkem768() {
    let dir = make_pki();
    let port = tls_server(Kx::Prefer, &dir).await;
    for policy in [Policy::Hybrid, Policy::PqRequired] {
        let o = tls_opts(policy, &dir);
        let c = Client::connect(&format!("localhost:{port}"), &o).await.unwrap();
        let i = c.conn_info();
        assert_eq!(i.key_exchange, "X25519MLKEM768"); assert!(i.post_quantum); assert_eq!(i.protocol, "h2");
        assert!(i.line().contains("key_exchange=X25519MLKEM768") && i.line().contains(&format!("policy={}", policy.name())));
        assert_eq!(text(&c.unary("/test.Echo/Unary", &msg("pq"), &o).await.unwrap()), "echo:pq");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn pq_required_refuses_classical_server_hybrid_falls_back() {
    let dir = make_pki();
    let port = tls_server(Kx::Classical, &dir).await;
    let e = Client::connect(&format!("localhost:{port}"), &tls_opts(Policy::PqRequired, &dir)).await.err().expect("pq-required must refuse a classical-only server");
    assert!(format!("{e:#}").to_lowercase().contains("tls") || format!("{e:#}").contains("handshake"), "{e:#}");
    let c = Client::connect(&format!("localhost:{port}"), &tls_opts(Policy::Hybrid, &dir)).await.unwrap();
    assert!(!c.conn_info().post_quantum, "{:?}", c.conn_info());
}

#[tokio::test(flavor = "multi_thread")]
async fn plaintext_refused_under_pq_policies() {
    for p in [Policy::PqRequired, Policy::Cnsa2] {
        let e = Client::connect("127.0.0.1:9", &CallOptions { plaintext: true, policy: p, ..Default::default() }).await.err().unwrap();
        assert!(e.downcast_ref::<PolicyRefused>().is_some(), "{e:#}"); // refused before any connect attempt (port 9 is closed)
    }
}

// ---------- CLI (child process) ----------
struct Out { code: i32, out: String, err: String }
async fn cli(args: &[&str]) -> Out {
    let o = tokio::process::Command::new(env!("CARGO_BIN_EXE_unicomm")).arg("grpc").args(args).stdin(std::process::Stdio::null()).output().await.unwrap();
    Out { code: o.status.code().unwrap_or(-1), out: String::from_utf8_lossy(&o.stdout).into(), err: String::from_utf8_lossy(&o.stderr).into() }
}
fn tmp(name: &str) -> String { let d = std::env::temp_dir().join(format!("unicomm-grpc-cli-{}", std::process::id())); std::fs::create_dir_all(&d).unwrap(); d.join(name).to_str().unwrap().into() }

#[tokio::test(flavor = "multi_thread")]
async fn cli_over_pq_tls_with_reflection() {
    let dir = make_pki();
    let port = tls_server(Kx::Prefer, &dir).await;
    let addr = format!("localhost:{port}");
    let ca = format!("{dir}/ca.pem");
    let r = cli(&["call", &addr, "test.Echo/Unary", "-d", r#"{"text":"hi"}"#, "--cacert", &ca, "-m", "x-test:abc"]).await;
    assert_eq!(r.code, 0, "{}", r.err);
    assert_eq!(r.out.trim(), r#"{"text":"echo:hi"}"#);
    assert!(r.err.contains("* h2 key_exchange=X25519MLKEM768") && r.err.contains("post_quantum=true") && r.err.contains("policy=hybrid"), "{}", r.err);
    let r = cli(&["call", &addr, "test.Echo/ServerStream", "-d", r#"{"text":"3"}"#, "--cacert", &ca, "--policy", "pq-required", "--format", "text"]).await;
    assert_eq!(r.out.lines().collect::<Vec<_>>(), ["text:\"0\"", "text:\"1\"", "text:\"2\""], "{}", r.err);
    let r = cli(&["call", &addr, "test.Echo/ClientStream", "-d", r#"{"text":"a"} {"text":"b"}"#, "-d", r#"{"text":"c"}"#, "--cacert", &ca, "--pretty"]).await;
    assert!(r.out.contains("\"a,b,c\""), "{}{}", r.out, r.err);
    let r = cli(&["call", &addr, "test.Echo/Unary", "-d", r#"{"text":"fail"}"#, "--cacert", &ca]).await;
    assert_eq!(r.code, 69); assert!(r.err.contains("NOT_FOUND") && r.err.contains("gone"), "{}", r.err);
    let r = cli(&["call", &addr, "test.Echo/Slow", "-d", "{}", "--cacert", &ca, "--timeout", "300ms"]).await;
    assert_eq!(r.code, 68, "{}", r.err);
    let r = cli(&["list", &addr, "--cacert", &ca]).await;
    assert!(r.out.lines().any(|l| l == "test.Echo"), "{}{}", r.out, r.err);
    let r = cli(&["list", &addr, "test.Echo", "--cacert", &ca, "-l"]).await;
    assert!(r.out.contains("test.Echo/Bidi (stream test.Msg) returns (stream test.Msg)"), "{}{}", r.out, r.err);
    let r = cli(&["describe", &addr, "test.Msg", "--cacert", &ca]).await;
    assert!(r.out.contains("message Msg {") && r.out.contains("string text = 1;"), "{}{}", r.out, r.err);
    let r = cli(&["health", &addr, "--cacert", &ca]).await;
    assert_eq!((r.code, r.out.trim()), (0, r#"{"status":"SERVING"}"#), "{}", r.err);
    let r = cli(&["health", &addr, "--service", "down", "--cacert", &ca]).await;
    assert_eq!((r.code, r.out.trim()), (1, r#"{"status":"NOT_SERVING"}"#));
    let r = cli(&["health", &addr, "--service", "unknown", "--cacert", &ca]).await;
    assert_eq!(r.code, 69);
    let r = cli(&["health", &addr, "--watch", "--cacert", &ca]).await;
    assert_eq!(r.out.lines().collect::<Vec<_>>(), [r#"{"status":"SERVING"}"#, r#"{"status":"NOT_SERVING"}"#], "{}", r.err);
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_pq_required_vs_classical_server_and_plaintext() {
    let dir = make_pki();
    let port = tls_server(Kx::Classical, &dir).await;
    let ca = format!("{dir}/ca.pem");
    let r = cli(&["call", &format!("localhost:{port}"), "test.Echo/Unary", "--raw-hex", "0a0161", "--cacert", &ca, "--policy", "pq-required"]).await;
    assert_eq!(r.code, 1, "{}", r.err); assert!(r.out.is_empty());
    let r = cli(&["call", "127.0.0.1:9", "test.Echo/Unary", "--insecure-plaintext", "--policy", "pq-required", "--raw-hex", "00"]).await;
    assert_eq!(r.code, 3, "{}", r.err);
    let r = cli(&["call"]).await; assert_eq!(r.code, 2);
    let r = cli(&["call", "x:1", "a.B/C", "--bogus"]).await; assert_eq!(r.code, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_schema_sources_and_raw_mode() {
    let (port, _) = plain().await;
    let addr = format!("127.0.0.1:{port}");
    // raw bytes, no schema: Msg{text:"a"}
    let r = cli(&["call", &addr, "test.Echo/Unary", "--insecure-plaintext", "--policy", "classical", "--raw-hex", "0a0161"]).await;
    assert_eq!((r.code, r.out.trim()), (0, "0a066563686f3a61"), "{}", r.err);
    let r = cli(&["call", &addr, "test.Echo/Unary", "--insecure-plaintext", "--raw-base64", "CgFh"]).await;
    assert_eq!(r.out.trim(), "CgZlY2hvOmE=", "{}", r.err);
    // --desc
    let desc = tmp("set.desc");
    std::fs::write(&desc, prost_types::FileDescriptorSet { file: vec![fdp()] }.encode_to_vec()).unwrap();
    let r = cli(&["call", &addr, "test.Echo/Unary", "--insecure-plaintext", "--desc", &desc, "-d", r#"{"text":"d"}"#]).await;
    assert_eq!(r.out.trim(), r#"{"text":"echo:d"}"#, "{}", r.err);
    let r = cli(&["call", &addr, "test.Echo/Unary", "--insecure-plaintext", "--desc", &desc, "-d", r#"{"nope":1}"#]).await;
    assert_eq!(r.code, 1);
    let r = cli(&["list", "-", "--desc", &desc]).await;
    assert!(r.out.contains("test.Echo"), "{}{}", r.out, r.err);
    let r = cli(&["call", &addr, "test.Echo/Unary", "--insecure-plaintext", "--desc", &desc, "-d", r#"{"text":"b"}"#, "--format", "proto-bin"]).await;
    assert_eq!(r.out.as_bytes(), msg("echo:b").as_slice());
    // --proto through protoc (skipped when protoc is missing)
    if schema::find_protoc().is_some() {
        let p = tmp("t.proto");
        std::fs::write(&p, "syntax = \"proto3\";\npackage test;\nmessage Msg { string text = 1; }\nservice Echo { rpc Unary(Msg) returns (Msg); }\n").unwrap();
        let r = cli(&["call", &addr, "test.Echo/Unary", "--insecure-plaintext", "--proto", &p, "-d", r#"{"text":"p"}"#]).await;
        assert_eq!(r.out.trim(), r#"{"text":"echo:p"}"#, "{}", r.err);
        let _ = DescriptorPool::new();
    }
    // metadata with -bin
    let r = cli(&["call", &addr, "test.Echo/Unary", "--insecure-plaintext", "--desc", &desc, "-m", "x-test-bin:AQID", "-v"]).await;
    assert!(r.err.contains("x-seen-bin: AQID"), "{}", r.err);
}
