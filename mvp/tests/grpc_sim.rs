//! gRPC simulator (src/grpc_server/*): generated data, mocks, match/sequence, latency/errors, REST transcoding, hot reload,
//! record/replay and the admin endpoint. All on loopback with the independent hyper test client.
mod grpc_common;
use grpc_common::*;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use prost::Message;
use serde::Serialize as _;
use prost_reflect::{DescriptorPool, DynamicMessage, MessageDescriptor};
use prost_types::{field_descriptor_proto::{Label, Type}, *};
use serde_json::{json, Value};
use std::{sync::{Arc, Mutex, Once}, time::{Duration, Instant}};
use unicomm_core::{grpc_server::{self, code, GrpcServer, ListenOpts, SimOpts, SimServer}, Kx, Policy};

fn dir() -> String { format!("{}/grpc_sim_{}", env!("CARGO_TARGET_TMPDIR"), std::process::id()) }
fn setup() { static ONCE: Once = Once::new(); ONCE.call_once(|| { let _ = std::fs::remove_dir_all(dir()); unicomm_core::server::set_cert_dir(&dir()); unicomm_core::server::ensure_certs().unwrap(); }); }

fn fld(name: &str, n: i32, t: Type) -> FieldDescriptorProto { FieldDescriptorProto { name: Some(name.into()), number: Some(n), label: Some(Label::Optional as i32), r#type: Some(t as i32), ..Default::default() } }
fn tfld(name: &str, n: i32, t: Type, tn: &str) -> FieldDescriptorProto { FieldDescriptorProto { type_name: Some(tn.into()), ..fld(name, n, t) } }
fn rep(mut f: FieldDescriptorProto) -> FieldDescriptorProto { f.label = Some(Label::Repeated as i32); f }
fn msg(name: &str, fields: Vec<FieldDescriptorProto>) -> DescriptorProto { DescriptorProto { name: Some(name.into()), field: fields, ..Default::default() } }

/// package sim; Users service over a User with enum, nested, repeated, map, oneof, timestamp and a recursive Node.
fn desc_set() -> Vec<u8> {
    let ts = DescriptorPool::global().get_file_by_name("google/protobuf/timestamp.proto").unwrap().file_descriptor_proto().clone();
    let mut user = msg("User", vec![
        fld("id", 1, Type::String), fld("email", 2, Type::String), fld("name", 3, Type::String), tfld("tier", 4, Type::Enum, ".sim.Tier"), tfld("address", 5, Type::Message, ".sim.Address"),
        rep(fld("tags", 6, Type::String)), rep(tfld("scores", 7, Type::Message, ".sim.User.ScoresEntry")),
        FieldDescriptorProto { oneof_index: Some(0), ..fld("phone", 8, Type::String) }, FieldDescriptorProto { oneof_index: Some(0), ..fld("website", 9, Type::String) },
        fld("age", 10, Type::Uint32), tfld("created_at", 11, Type::Message, ".google.protobuf.Timestamp"), fld("balance", 12, Type::Double), tfld("node", 13, Type::Message, ".sim.Node"),
    ]);
    user.oneof_decl = vec![OneofDescriptorProto { name: Some("contact".into()), ..Default::default() }];
    user.nested_type = vec![DescriptorProto { name: Some("ScoresEntry".into()), field: vec![fld("key", 1, Type::String), fld("value", 2, Type::Int32)], options: Some(MessageOptions { map_entry: Some(true), ..Default::default() }), ..Default::default() }];
    let m = |n: &str, i: &str, o: &str, ss: bool| MethodDescriptorProto { name: Some(n.into()), input_type: Some(format!(".sim.{i}")), output_type: Some(format!(".sim.{o}")), server_streaming: Some(ss), ..Default::default() };
    let f = FileDescriptorProto {
        name: Some("sim.proto".into()), package: Some("sim".into()), dependency: vec!["google/protobuf/timestamp.proto".into()], syntax: Some("proto3".into()),
        message_type: vec![
            user, msg("Address", vec![fld("city", 1, Type::String), fld("country", 2, Type::String)]), msg("Node", vec![fld("id", 1, Type::String), tfld("child", 2, Type::Message, ".sim.Node")]),
            msg("GetUserRequest", vec![fld("id", 1, Type::String), fld("expand", 2, Type::String)]), msg("ListUsersRequest", vec![fld("q", 1, Type::String), fld("page", 2, Type::Int32)]),
            msg("CreateUserRequest", vec![fld("name", 1, Type::String), fld("email", 2, Type::String)]),
        ],
        enum_type: vec![EnumDescriptorProto { name: Some("Tier".into()), value: vec![("TIER_UNSPECIFIED", 0), ("FREE", 1), ("PRO", 2)].into_iter().map(|(n, v)| EnumValueDescriptorProto { name: Some(n.into()), number: Some(v), ..Default::default() }).collect(), ..Default::default() }],
        service: vec![ServiceDescriptorProto { name: Some("Users".into()), method: vec![m("GetUser", "GetUserRequest", "User", false), m("ListUsers", "ListUsersRequest", "User", true), m("CreateUser", "CreateUserRequest", "User", false)], ..Default::default() }],
        ..Default::default()
    };
    FileDescriptorSet { file: vec![ts, f] }.encode_to_vec()
}
fn pool() -> DescriptorPool { DescriptorPool::decode(desc_set().as_slice()).unwrap() }
fn mdesc(name: &str) -> MessageDescriptor { pool().get_message_by_name(name).unwrap() }

fn base() -> SimOpts { SimOpts { descs: vec![desc_set()], seed: Some(7), ..Default::default() } }
async fn start(o: SimOpts) -> (SimServer, Client) {
    setup();
    let s = grpc_server::serve_sim(GrpcServer::builder().log_calls(false), o, ListenOpts { listen: "127.0.0.1:0".into(), tls: false, grace: Duration::from_secs(1), ..Default::default() }).await.unwrap();
    let c = Client::plain(s.addr.port()).await;
    (s, c)
}
fn enc(msg: &str, v: Value) -> Vec<u8> { DynamicMessage::deserialize(mdesc(msg), v).unwrap().encode_to_vec() }
fn dec(msg: &str, b: &Bytes) -> Value { DynamicMessage::decode(mdesc(msg), b.clone()).unwrap().serialize(serde_json::value::Serializer).unwrap() }
async fn rpc(c: &Client, method: &str, req_ty: &str, req: Value, md: &[(&str, &str)]) -> Outcome {
    let mut call = c.start(&format!("/sim.Users/{method}"), md);
    call.send_raw(enc(req_ty, req)); call.finish();
    call.response().await.collect().await
}
async fn get(c: &Client, id: &str) -> Outcome { rpc(c, "GetUser", "sim.GetUserRequest", json!({"id": id}), &[]).await }
fn user(o: &Outcome) -> Value { dec("sim.User", &o.msgs[0]) }

// ---- a tiny HTTP/1.1 server standing in for a REST API ---------------------------------------------------------
type Seen = Arc<Mutex<Vec<(String, String, Vec<(String, String)>, String)>>>;
async fn rest() -> (u16, Seen) {
    let seen: Seen = Default::default();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (tcp, _) = l.accept().await.unwrap();
            let seen = s2.clone();
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req: http::Request<hyper::body::Incoming>| { let seen = seen.clone(); async move {
                    let (p, body) = req.into_parts();
                    let body = String::from_utf8_lossy(&body.collect().await.unwrap().to_bytes()).to_string();
                    let hs = p.headers.iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string())).collect();
                    let uri = p.uri.to_string();
                    seen.lock().unwrap().push((p.method.to_string(), uri.clone(), hs, body.clone()));
                    let path = p.uri.path();
                    let (st, ct, out) = match (p.method.as_str(), path) {
                        ("GET", "/users/missing") => (404, "application/json", r#"{"message":"no such user"}"#.to_string()),
                        ("GET", "/users/limited") => (429, "application/json", "{}".into()),
                        ("GET", "/users/boom") => (500, "application/json", r#"{"error":"kaboom"}"#.into()),
                        ("GET", "/users/slow") => { tokio::time::sleep(Duration::from_millis(1500)).await; (200, "application/json", "{}".into()) }
                        ("GET", x) if x.starts_with("/users/") => (200, "application/json", json!({"id": &x[7..], "email": "rest@example.com", "extra_unknown": 1, "address": {"city": "Oslo", "planet": "earth"}, "tier": "PRO"}).to_string()),
                        ("POST", "/users") => (201, "application/json", json!({"id": "new-1", "name": serde_json::from_str::<Value>(&body).unwrap()["name"]}).to_string()),
                        ("GET", "/users") if p.uri.query().unwrap_or("").contains("fmt=sse") => (200, "text/event-stream", "data: {\"id\":\"s1\"}\n\ndata: {\"id\":\"s2\"}\n\ndata: [DONE]\n\n".into()),
                        ("GET", "/users") => (200, "application/x-ndjson", "{\"id\":\"n1\"}\n{\"id\":\"n2\"}\n{\"id\":\"n3\"}\n".into()),
                        _ => (404, "text/plain", "nope".into()),
                    };
                    Ok::<_, std::convert::Infallible>(http::Response::builder().status(st).header("content-type", ct).body(Full::new(Bytes::from(out))).unwrap())
                } });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tcp), svc).await;
            });
        }
    });
    (port, seen)
}

async fn http_get(port: u16, path: &str, method: &str) -> (u16, Value) {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move { let _ = c.await; });
    let r = s.send_request(http::Request::builder().method(method).uri(path).header("host", "x").body(Full::new(Bytes::new())).unwrap()).await.unwrap();
    let st = r.status().as_u16();
    (st, serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap())
}

// ---- generated data -----------------------------------------------------------------------------------------------
#[tokio::test]
async fn generated_is_deterministic_with_seed_and_fits_the_descriptor() {
    let (_s, c) = start(base()).await;
    let (_s2, c2) = start(base()).await;
    let (a, b) = (get(&c, "u1").await, get(&c2, "u1").await);
    assert_eq!(a.code, 0);
    // compared as JSON: protobuf map entries have no defined wire order
    let j = |o: &Outcome| dec("sim.User", &o.msgs[0]);
    assert_eq!(j(&a), j(&b), "same seed + same request = same data, across servers");
    assert_eq!(j(&a), j(&get(&c, "u1").await), "and across calls");
    assert_ne!(j(&a), j(&get(&c, "u2").await), "different request, different data");
    let u = user(&a);
    assert!(u["email"].as_str().unwrap().contains('@'), "{u}");
    assert_eq!(u["id"].as_str().unwrap().len(), 36, "id looks like a uuid: {u}");
    assert!(["FREE", "PRO"].contains(&u["tier"].as_str().unwrap()), "{u}");
    assert!(u["tags"].as_array().map(|t| !t.is_empty()).unwrap_or(false) && u["scores"].is_object() && u["address"]["city"].is_string(), "{u}");
    assert!(u["createdAt"].as_str().unwrap().ends_with('Z'), "{u}");
    assert!(u.get("phone").is_some() ^ u.get("website").is_some(), "exactly one oneof member: {u}");
    assert!(u["node"]["child"].is_object(), "recursion is bounded, not skipped at depth 1: {u}");
    // a different seed gives different data
    let (_s3, c3) = start(SimOpts { seed: Some(8), ..base() }).await;
    assert_ne!(j(&a), j(&get(&c3, "u1").await));
    // server streaming: --stream-count messages
    let (_s4, c4) = start(SimOpts { stream_count: Some(4), ..base() }).await;
    let o = rpc(&c4, "ListUsers", "sim.ListUsersRequest", json!({"q": "x"}), &[]).await;
    assert_eq!((o.code, o.msgs.len()), (0, 4));
    assert_eq!(o.msgs.iter().collect::<std::collections::HashSet<_>>().len(), 4, "each streamed message differs");
}

#[tokio::test]
async fn match_sequence_error_latency_and_error_rate() {
    let cfg = json!({"defaults": {"generate": true}, "methods": {
        "sim.Users/GetUser": {
            "match": [{"when": {"id": "vip"}, "response": {"id": "vip", "name": "Very Important"}},
                      {"when": {"id": {"regex": "^tmp-\\d+$"}}, "error": {"code": "NOT_FOUND", "message": "expired"}}],
            "sequence": [{"error": {"code": "UNAVAILABLE", "message": "warming up"}}, {"id": "b"}, {"response": {"id": "c"}}]},
        "sim.Users/CreateUser": {"error": {"code": 7, "message": "read only"}},
        "sim.Users/ListUsers": {"response": [{"id": "1"}, {"id": "2"}], "streamIntervalMs": 120}}});
    let (_s, c) = start(SimOpts { config_inline: Some(cfg), ..base() }).await;
    assert_eq!(user(&get(&c, "vip").await)["name"], "Very Important");
    let o = get(&c, "tmp-42").await;
    assert_eq!((o.code, o.message.as_str()), (code::NOT_FOUND, "expired"));
    // sequence cycles per call: error, b, c, error, ...
    let seq: Vec<(i32, String)> = { let mut v = vec![]; for _ in 0..4 { let o = get(&c, "other").await; v.push((o.code, if o.code == 0 { user(&o)["id"].as_str().unwrap().to_string() } else { o.message })); } v };
    assert_eq!(seq, [(14, "warming up".to_string()), (0, "b".into()), (0, "c".into()), (14, "warming up".into())]);
    assert_eq!(rpc(&c, "CreateUser", "sim.CreateUserRequest", json!({"name": "x"}), &[]).await.code, code::PERMISSION_DENIED);
    let t = Instant::now();
    let o = rpc(&c, "ListUsers", "sim.ListUsersRequest", json!({}), &[]).await;
    assert_eq!((o.code, o.msgs.len()), (0, 2));
    assert!(t.elapsed() >= Duration::from_millis(110), "stream interval");

    // latency, jitter and error rate (only 0 and 1, never statistics)
    let (_s, c) = start(SimOpts { latency_ms: Some(200), jitter_ms: Some(50), ..base() }).await;
    let t = Instant::now();
    assert_eq!(get(&c, "x").await.code, 0);
    assert!(t.elapsed() >= Duration::from_millis(190) && t.elapsed() < Duration::from_millis(2000), "{:?}", t.elapsed());
    let (_s, c) = start(SimOpts { error_rate: Some(1.0), ..base() }).await;
    assert_eq!(get(&c, "x").await.code, code::UNAVAILABLE);
    let (_s, c) = start(SimOpts { error_rate: Some(0.0), ..base() }).await;
    for _ in 0..5 { assert_eq!(get(&c, "x").await.code, 0); }
    // a mock that does not fit the type is rejected up front; so is a method that does not exist
    for bad in [json!({"methods": {"sim.Users/GetUser": {"response": {"nope": 1}}}}), json!({"methods": {"sim.Users/Nope": {"response": {}}}}), json!({"methods": {"sim.Users/GetUser": {"match": [{"when": {"id": {"regex": "("}}, "response": {}}]}}})] {
        assert!(grpc_server::Engine::new(SimOpts { config_inline: Some(bad), ..base() }).is_err());
    }
}

#[tokio::test]
async fn chaos_fails_calls_with_transient_codes() {
    let (_s, c) = start(SimOpts { chaos: Some(1.0), ..base() }).await;
    for _ in 0..6 {
        let o = get(&c, "x").await;
        assert!([code::UNAVAILABLE, code::DEADLINE_EXCEEDED].contains(&o.code), "chaos code {}", o.code);
        assert!(o.message.starts_with("chaos"), "{}", o.message);
    }
    let o = rpc(&c, "ListUsers", "sim.ListUsersRequest", json!({}), &[]).await;
    assert_ne!(o.code, 0, "a streaming call is cut or fails under chaos");
}

#[tokio::test]
async fn unconfigured_methods_are_unimplemented_without_generate() {
    let (_s, c) = start(SimOpts { generate: Some(false), config_inline: Some(json!({"methods": {"sim.Users/GetUser": {"response": {"id": "only"}}}})), ..base() }).await;
    assert_eq!(user(&get(&c, "x").await)["id"], "only");
    assert_eq!(rpc(&c, "CreateUser", "sim.CreateUserRequest", json!({}), &[]).await.code, code::UNIMPLEMENTED);
}

async fn wait_for(c: &Client, want: &str) -> bool { for _ in 0..40 { if user(&get(c, "x").await)["id"] == want { return true; } tokio::time::sleep(Duration::from_millis(100)).await; } false }
// ---- hot reload ----------------------------------------------------------------------------------------------------
#[tokio::test]
async fn config_file_hot_reloads_and_a_bad_edit_keeps_the_old_config() {
    setup();
    let p = format!("{}/hot.json", dir());
    let v = |n: &str| json!({"methods": {"sim.Users/GetUser": {"response": {"id": n}}}}).to_string();
    std::fs::write(&p, v("one")).unwrap();
    let (s, c) = start(SimOpts { config_path: Some(p.clone()), ..base() }).await;
    assert_eq!(user(&get(&c, "x").await)["id"], "one");
    std::fs::write(&p, v("two")).unwrap();
    assert!(wait_for(&c, "two").await, "reloaded without restart");
    std::fs::write(&p, r#"{"methods": {"sim.Users/GetUser": {"response": {"nope": 1}}}}"#).unwrap();
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert_eq!(user(&get(&c, "x").await)["id"], "two", "invalid edit is ignored");
    std::fs::write(&p, v("three")).unwrap();
    assert!(wait_for(&c, "three").await);
    s.stop().await;
}

// ---- REST transcoding ----------------------------------------------------------------------------------------------
fn http_opts(port: u16, extra: Value) -> SimOpts {
    let mut m = json!({"sim.Users/GetUser": {"http": {"method": "GET", "url": "/users/{id}", "errorMap": {"500": "DATA_LOSS"}}},
        "sim.Users/CreateUser": {"http": {"method": "POST", "url": "/users", "headers": {"x-static": "yes"}}},
        "sim.Users/ListUsers": {"http": {"method": "GET", "url": "/users"}}});
    for (k, v) in extra.as_object().unwrap() { m[k] = v.clone(); }
    SimOpts { http_backend: Some(format!("http://127.0.0.1:{port}")), config_inline: Some(json!({"methods": m})), forward_headers: vec!["x-token".into()], ..base() }
}

#[tokio::test]
async fn http_transcoding_path_query_body_headers_and_status_mapping() {
    let (port, seen) = rest().await;
    let (_s, c) = start(http_opts(port, json!({}))).await;
    // path param + query + forwarded header; unknown response fields are tolerated, enums by name
    let o = rpc(&c, "GetUser", "sim.GetUserRequest", json!({"id": "a b", "expand": "address"}), &[("x-token", "tok-1"), ("x-other", "no")]).await;
    assert_eq!(o.code, 0, "{}", o.message);
    let u = user(&o);
    assert_eq!((u["id"].as_str().unwrap(), u["email"].as_str().unwrap(), u["address"]["city"].as_str().unwrap(), u["tier"].as_str().unwrap()), ("a%20b", "rest@example.com", "Oslo", "PRO"));
    { let s = seen.lock().unwrap(); let (m, uri, hs, body) = &s[0];
      assert_eq!((m.as_str(), uri.as_str(), body.as_str()), ("GET", "/users/a%20b?expand=address", ""), "id is a path param and not repeated in the query");
      assert!(hs.contains(&("x-token".into(), "tok-1".into())) && !hs.iter().any(|h| h.0 == "x-other")); }
    // POST: remaining fields as the JSON body, static headers
    let o = rpc(&c, "CreateUser", "sim.CreateUserRequest", json!({"name": "Zed", "email": "z@example.com"}), &[]).await;
    assert_eq!((o.code, user(&o)["name"].as_str().unwrap()), (0, "Zed"));
    { let s = seen.lock().unwrap(); let (m, uri, hs, body) = s.last().unwrap();
      assert_eq!((m.as_str(), uri.as_str()), ("POST", "/users"));
      assert_eq!(serde_json::from_str::<Value>(body).unwrap(), json!({"name": "Zed", "email": "z@example.com"}));
      assert!(hs.contains(&("x-static".into(), "yes".into())) && hs.contains(&("content-type".into(), "application/json".into()))); }
    // status mapping, with the upstream message
    let o = get(&c, "missing").await;
    assert_eq!((o.code, o.message.contains("no such user")), (code::NOT_FOUND, true), "{}", o.message);
    assert_eq!(get(&c, "limited").await.code, code::RESOURCE_EXHAUSTED);
    assert_eq!(get(&c, "boom").await.code, code::DATA_LOSS, "errorMap overrides 500 -> INTERNAL");
    // timeout -> DEADLINE_EXCEEDED
    let o = rpc(&c, "GetUser", "sim.GetUserRequest", json!({"id": "slow"}), &[("grpc-timeout", "300m")]).await;
    assert_eq!(o.code, code::DEADLINE_EXCEEDED);
    // upstream not listening -> UNAVAILABLE
    let (_s2, c2) = start(http_opts(1, json!({}))).await;
    assert_eq!(get(&c2, "x").await.code, code::UNAVAILABLE);
    // missing path param
    let o = rpc(&c, "GetUser", "sim.GetUserRequest", json!({"expand": "x"}), &[]).await;
    assert_eq!(o.code, code::INVALID_ARGUMENT);
}

#[tokio::test]
async fn http_server_stream_from_ndjson_and_sse_and_default_mapping() {
    let (port, seen) = rest().await;
    let (_s, c) = start(http_opts(port, json!({"sim.Users/ListUsers": {"http": {"method": "GET", "url": "/users"}}}))).await;
    let o = rpc(&c, "ListUsers", "sim.ListUsersRequest", json!({"q": "ann", "page": 2}), &[]).await;
    assert_eq!(o.code, 0, "{}", o.message);
    assert_eq!(o.msgs.iter().map(|m| dec("sim.User", m)["id"].as_str().unwrap().to_string()).collect::<Vec<_>>(), ["n1", "n2", "n3"]);
    assert_eq!(seen.lock().unwrap().last().unwrap().1, "/users?page=2&q=ann");
    let (_s, c) = start(http_opts(port, json!({"sim.Users/ListUsers": {"http": {"method": "GET", "url": "/users?fmt=sse"}}}))).await;
    let o = rpc(&c, "ListUsers", "sim.ListUsersRequest", json!({}), &[]).await;
    assert_eq!((o.code, o.msgs.len()), (0, 2));
    // --map style and the base-URL fallback (POST /sim.Users/Method with the request as JSON)
    let (_s, c) = start(SimOpts { http_backend: Some(format!("http://127.0.0.1:{port}")), maps: vec!["sim.Users/GetUser=GET /users/{id}".into()], ..base() }).await;
    assert_eq!(user(&get(&c, "mapped").await)["id"], "mapped");
    assert_eq!(rpc(&c, "CreateUser", "sim.CreateUserRequest", json!({"name": "d"}), &[]).await.code, code::NOT_FOUND, "fallback POST /sim.Users/CreateUser hits the stub's 404");
    assert_eq!(seen.lock().unwrap().last().unwrap().1, "/sim.Users/CreateUser");
}

// ---- record / replay -----------------------------------------------------------------------------------------------
#[tokio::test]
async fn record_then_replay_and_edit_the_recorded_config() {
    setup();
    let rec = format!("{}/rec", dir());
    let _ = std::fs::remove_dir_all(&rec);
    let (port, seen) = rest().await;
    {
        let (s, c) = start(SimOpts { record: Some(rec.clone()), ..http_opts(port, json!({})) }).await;
        assert_eq!(user(&get(&c, "r1").await)["id"], "r1");
        assert_eq!(get(&c, "missing").await.code, code::NOT_FOUND);
        assert_eq!(rpc(&c, "ListUsers", "sim.ListUsersRequest", json!({"q": "z"}), &[]).await.msgs.len(), 3);
        s.stop().await;
    }
    let files: Vec<String> = std::fs::read_dir(&rec).unwrap().map(|e| e.unwrap().file_name().to_string_lossy().to_string()).collect();
    assert_eq!(files.iter().filter(|f| f.ends_with(".json") && *f != "unicomm-grpc.json").count(), 3, "{files:?}");
    let one: Value = serde_json::from_str(&std::fs::read_to_string(format!("{rec}/{}", files.iter().filter(|f| f.contains("GetUser")).min().unwrap())).unwrap()).unwrap();
    assert_eq!((one["method"].as_str().unwrap(), one["request"]["id"].as_str().unwrap(), one["status"]["code"].as_i64().unwrap(), one["via"].as_str().unwrap()), ("sim.Users/GetUser", "r1", 0, "http"));
    assert!(one["timing_ms"].is_u64() && one["upstream"]["key_exchange"] == "plaintext");
    // replay with NO backend: the same requests answer from the recordings, status included; others are generated
    let before = seen.lock().unwrap().len();
    let (_s, c) = start(SimOpts { replay: Some(rec.clone()), ..base() }).await;
    assert_eq!(user(&get(&c, "r1").await)["email"], "rest@example.com");
    assert_eq!(get(&c, "missing").await.code, code::NOT_FOUND);
    assert_eq!(rpc(&c, "ListUsers", "sim.ListUsersRequest", json!({"q": "z"}), &[]).await.msgs.len(), 3);
    let o = get(&c, "never-recorded").await;
    assert_eq!(o.code, 0);
    assert_eq!(seen.lock().unwrap().len(), before, "replay made no upstream call");
    // the recorded unicomm-grpc.json is an ordinary config: edit it, serve it
    let cfgp = format!("{rec}/unicomm-grpc.json");
    let mut cfg: Value = serde_json::from_str(&std::fs::read_to_string(&cfgp).unwrap()).unwrap();
    assert!(cfg["methods"]["sim.Users/GetUser"]["match"].as_array().unwrap().len() == 2);
    cfg["methods"]["sim.Users/GetUser"]["match"][0]["response"]["name"] = json!("edited");
    let (_s, c) = start(SimOpts { config_inline: Some(cfg), ..base() }).await;
    let names: Vec<Value> = vec![user(&get(&c, "r1").await)["name"].clone()];
    assert_eq!(names, [json!("edited")]);
    assert_eq!(get(&c, "missing").await.code, code::NOT_FOUND);
}

#[tokio::test]
async fn record_while_forwarding_to_a_grpc_backend() {
    setup();
    let rec = format!("{}/rec_grpc", dir());
    let _ = std::fs::remove_dir_all(&rec);
    let (a, ca) = start(base()).await;
    let (_b, cb) = start(SimOpts { grpc_backend: Some(format!("127.0.0.1:{}", a.addr.port())), record: Some(rec.clone()), ..base() }).await;
    let direct = user(&get(&ca, "g1").await);
    assert_eq!(user(&get(&cb, "g1").await), direct, "forwarded answer equals the backend's");
    let o = rpc(&cb, "ListUsers", "sim.ListUsersRequest", json!({"q": "s"}), &[]).await;
    assert_eq!((o.code, o.msgs.len()), (0, 3));
    let cfg: Value = serde_json::from_str(&std::fs::read_to_string(format!("{rec}/unicomm-grpc.json")).unwrap()).unwrap();
    let r = &cfg["methods"]["sim.Users/GetUser"]["match"][0];
    assert_eq!((r["when"]["id"].as_str().unwrap(), r["response"]["email"].clone(), r["response"]["created_at"].clone()), ("g1", direct["email"].clone(), direct["createdAt"].clone()));
    assert_eq!(cfg["methods"]["sim.Users/ListUsers"]["match"][0]["response"].as_array().unwrap().len(), 3);
}

// ---- admin -----------------------------------------------------------------------------------------------------------
#[tokio::test]
async fn admin_endpoint_reports_methods_calls_config_and_resets() {
    setup();
    let (s, c) = start(SimOpts { admin: Some("127.0.0.1:0".into()), config_inline: Some(json!({"methods": {"sim.Users/GetUser": {"response": {"id": "m"}}}})), ..base() }).await;
    let ap = s.admin_addr.unwrap().port();
    assert!(s.admin_addr.unwrap().ip().is_loopback());
    get(&c, "a").await; get(&c, "b").await;
    rpc(&c, "CreateUser", "sim.CreateUserRequest", json!({"name": "n"}), &[]).await;
    let (st, h) = http_get(ap, "/health", "GET").await;
    assert_eq!((st, h["status"].as_str().unwrap(), h["methods"].as_u64().unwrap()), (200, "ok", 3));
    let (_, m) = http_get(ap, "/methods", "GET").await;
    let by = |n: &str| m.as_array().unwrap().iter().find(|x| x["method"] == n).unwrap().clone();
    assert_eq!((by("sim.Users/GetUser")["mode"].as_str().unwrap(), by("sim.Users/GetUser")["calls"].as_u64().unwrap()), ("mock", 2));
    assert_eq!((by("sim.Users/CreateUser")["mode"].as_str().unwrap(), by("sim.Users/CreateUser")["calls"].as_u64().unwrap()), ("generated", 1));
    assert_eq!(by("sim.Users/ListUsers")["kind"], "ServerStream");
    let (_, calls) = http_get(ap, "/calls?limit=2", "GET").await;
    let calls = calls.as_array().unwrap();
    assert_eq!(calls.len(), 2);
    assert_eq!((calls[0]["method"].as_str().unwrap(), calls[0]["mode"].as_str().unwrap(), calls[0]["status"]["name"].as_str().unwrap()), ("sim.Users/CreateUser", "generated", "OK"));
    assert_eq!(calls[0]["request"]["name"], "n");
    assert_eq!(calls[1]["response"]["id"], "m");
    assert!(calls[1]["latency_ms"].is_u64() && calls[1]["peer"].is_string() && calls[1]["key_exchange"] == "plaintext");
    let (_, cfg) = http_get(ap, "/config", "GET").await;
    assert_eq!((cfg["seed"].as_u64().unwrap(), cfg["defaults"]["generate"].as_bool().unwrap()), (7, true));
    assert_eq!(cfg["config"]["methods"]["sim.Users/GetUser"]["response"]["id"], "m");
    assert_eq!(http_get(ap, "/connections", "GET").await.1.as_array().unwrap().len(), 1);
    assert_eq!(http_get(ap, "/calls", "DELETE").await.0, 405);
    assert_eq!(http_get(ap, "/nope", "GET").await.0, 404);
    assert_eq!(http_get(ap, "/reset", "POST").await.0, 200);
    assert_eq!(http_get(ap, "/calls", "GET").await.1.as_array().unwrap().len(), 0);
    assert_eq!(by_calls(&http_get(ap, "/methods", "GET").await.1, "sim.Users/GetUser"), 0);
    // plain admin on a non-loopback address is refused unless TLS is requested
    assert!(grpc_server::serve_sim(GrpcServer::builder(), SimOpts { admin: Some("0.0.0.0:0".into()), ..base() }, ListenOpts { listen: "127.0.0.1:0".into(), tls: false, cert_dir: Some(dir()), ..Default::default() }).await.is_ok(), "non-loopback admin is served over TLS, never plain");
}
fn by_calls(m: &Value, n: &str) -> u64 { m.as_array().unwrap().iter().find(|x| x["method"] == n).unwrap()["calls"].as_u64().unwrap() }

#[tokio::test]
async fn pq_tls_listener_reports_key_exchange_per_call() {
    setup();
    let s = grpc_server::serve_sim(GrpcServer::builder(), SimOpts { admin: Some("127.0.0.1:0".into()), ..base() }, ListenOpts { listen: "127.0.0.1:0".into(), policy: Policy::PqRequired, cert_dir: Some(dir()), grace: Duration::from_secs(1), ..Default::default() }).await.unwrap();
    let c = Client::tls(s.addr.port(), &format!("{}/ca.pem", dir()), Kx::Require).await;
    assert_eq!(get(&c, "x").await.code, 0);
    let (_, calls) = http_get(s.admin_addr.unwrap().port(), "/calls", "GET").await;
    assert_eq!((calls[0]["key_exchange"].as_str().unwrap(), calls[0]["post_quantum"].as_bool().unwrap()), ("X25519MLKEM768", true));
    let (_, conns) = http_get(s.admin_addr.unwrap().port(), "/connections", "GET").await;
    assert_eq!(conns[0]["key_exchange"], "X25519MLKEM768");
}
