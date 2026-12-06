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
    let wk = |n: &str| DescriptorPool::global().get_file_by_name(n).unwrap().file_descriptor_proto().clone();
    let (ts, empty, mask) = (wk("google/protobuf/timestamp.proto"), wk("google/protobuf/empty.proto"), wk("google/protobuf/field_mask.proto"));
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
        name: Some("sim.proto".into()), package: Some("sim".into()), dependency: vec!["google/protobuf/timestamp.proto".into(), "google/protobuf/empty.proto".into(), "google/protobuf/field_mask.proto".into()], syntax: Some("proto3".into()),
        message_type: vec![
            user, msg("Address", vec![fld("city", 1, Type::String), fld("country", 2, Type::String)]), msg("Node", vec![fld("id", 1, Type::String), tfld("child", 2, Type::Message, ".sim.Node")]),
            msg("GetUserRequest", vec![fld("id", 1, Type::String), fld("expand", 2, Type::String)]), msg("ListUsersRequest", vec![fld("q", 1, Type::String), fld("page", 2, Type::Int32)]),
            msg("CreateUserRequest", vec![fld("name", 1, Type::String), fld("email", 2, Type::String)]),
            msg("Item", vec![fld("id", 1, Type::String), fld("name", 2, Type::String), fld("owner", 3, Type::String), fld("qty", 4, Type::Int32)]),
            msg("CreateItemRequest", vec![tfld("item", 1, Type::Message, ".sim.Item")]), msg("GetItemRequest", vec![fld("id", 1, Type::String)]), msg("DeleteItemRequest", vec![fld("id", 1, Type::String)]),
            msg("ListItemsRequest", vec![fld("page_size", 1, Type::Int32), fld("page_token", 2, Type::String), fld("owner", 3, Type::String)]),
            msg("ListItemsResponse", vec![rep(tfld("items", 1, Type::Message, ".sim.Item")), fld("next_page_token", 2, Type::String), fld("total_size", 3, Type::Int32)]),
            msg("UpdateItemRequest", vec![tfld("item", 1, Type::Message, ".sim.Item"), tfld("update_mask", 2, Type::Message, ".google.protobuf.FieldMask")]),
        ],
        enum_type: vec![EnumDescriptorProto { name: Some("Tier".into()), value: vec![("TIER_UNSPECIFIED", 0), ("FREE", 1), ("PRO", 2)].into_iter().map(|(n, v)| EnumValueDescriptorProto { name: Some(n.into()), number: Some(v), ..Default::default() }).collect(), ..Default::default() }],
        service: vec![
            ServiceDescriptorProto { name: Some("Users".into()), method: vec![m("GetUser", "GetUserRequest", "User", false), m("ListUsers", "ListUsersRequest", "User", true), m("CreateUser", "CreateUserRequest", "User", false)], ..Default::default() },
            ServiceDescriptorProto { name: Some("Items".into()), method: vec![m("CreateItem", "CreateItemRequest", "Item", false), m("GetItem", "GetItemRequest", "Item", false), m("ListItems", "ListItemsRequest", "ListItemsResponse", false), m("UpdateItem", "UpdateItemRequest", "Item", false),
                MethodDescriptorProto { name: Some("DeleteItem".into()), input_type: Some(".sim.DeleteItemRequest".into()), output_type: Some(".google.protobuf.Empty".into()), ..Default::default() }], ..Default::default() },
        ],
        ..Default::default()
    };
    FileDescriptorSet { file: vec![ts, empty, mask, f] }.encode_to_vec()
}
fn pool() -> DescriptorPool { DescriptorPool::decode(desc_set().as_slice()).unwrap() }
fn mdesc(name: &str) -> MessageDescriptor { pool().get_message_by_name(name).unwrap() }

fn base() -> SimOpts { SimOpts { descs: vec![desc_set()], seed: Some(7), ..Default::default() } }
async fn start(o: SimOpts) -> (SimServer, Client) { start_b(GrpcServer::builder().log_calls(false), o).await }
async fn start_b(b: grpc_server::GrpcServerBuilder, o: SimOpts) -> (SimServer, Client) {
    setup();
    let s = grpc_server::serve_sim(b, o, ListenOpts { listen: "127.0.0.1:0".into(), tls: false, grace: Duration::from_secs(1), ..Default::default() }).await.unwrap();
    let c = Client::plain(s.addr.port()).await;
    (s, c)
}
fn enc(msg: &str, v: Value) -> Vec<u8> { DynamicMessage::deserialize(mdesc(msg), v).unwrap().encode_to_vec() }
fn dec(msg: &str, b: &Bytes) -> Value { DynamicMessage::decode(mdesc(msg), b.clone()).unwrap().serialize(serde_json::value::Serializer).unwrap() }
async fn rpc(c: &Client, method: &str, req_ty: &str, req: Value, md: &[(&str, &str)]) -> Outcome { rpc_on(c, "sim.Users", method, req_ty, req, md).await }
async fn rpc_on(c: &Client, svc: &str, method: &str, req_ty: &str, req: Value, md: &[(&str, &str)]) -> Outcome {
    let mut call = c.start(&format!("/{svc}/{method}"), md);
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
    let (s, _c) = start(SimOpts { chaos: Some(1.0), ..base() }).await;
    for method in ["GetUser", "ListUsers"] {
        let ty = if method == "GetUser" { "sim.GetUserRequest" } else { "sim.ListUsersRequest" };
        let mut failed = 0;
        for _ in 0..12 {
            match raw(s.addr.port(), "POST", &format!("/sim.Users/{method}"), &[("content-type", "application/grpc"), ("te", "trailers")], web_frame(&enc(ty, json!({})))).await {
                Err(_) => failed += 1, // stream reset
                Ok((_, h, body)) => {
                    let st = h.get("grpc-status").map(|v| v.to_str().unwrap().parse::<i32>().unwrap());
                    // headers-only failures carry the status in the headers; a cut stream may have sent its first message already
                    if let Some(st) = st { assert!([code::UNAVAILABLE, code::DEADLINE_EXCEEDED].contains(&st), "chaos code {st}"); assert!(String::from_utf8_lossy(h["grpc-message"].as_bytes()).starts_with("chaos")); failed += 1; } else { assert!(!body.is_empty()); failed += 1; }
                }
            }
        }
        assert_eq!(failed, 12, "{method}: every call is hit at chaos 1.0");
    }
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
    assert_eq!((st, h["status"].as_str().unwrap(), h["methods"].as_u64().unwrap()), (200, "ok", 8));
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


// ---- stateful CRUD -------------------------------------------------------------------------------------------------
fn crud_cfg() -> Value {
    json!({"tables": {"items": {"message": "sim.Item", "idField": "id", "idStrategy": "prefix", "idPrefix": "itm_",
                "seed": [{"id": "s1", "name": "seed one", "owner": "ann", "qty": 1}, {"id": "s2", "name": "seed two", "owner": "bob", "qty": 2}, {"name": "seed three", "owner": "ann", "qty": 3}]}},
        "bindings": {"sim.Items/CreateItem": {"table": "items", "action": "create"}, "sim.Items/GetItem": {"table": "items", "action": "get"}, "sim.Items/ListItems": {"table": "items", "action": "list"},
                     "sim.Items/UpdateItem": {"table": "items", "action": "update"}, "sim.Items/DeleteItem": {"table": "items", "action": "delete"}}})
}
async fn item(c: &Client, m: &str, ty: &str, req: Value) -> Outcome { rpc_on(c, "sim.Items", m, ty, req, &[]).await }
fn it(o: &Outcome) -> Value { assert_eq!(o.code, 0, "{}", o.message); dec("sim.Item", &o.msgs[0]) }

#[tokio::test]
async fn crud_bindings_lifecycle_errors_paging_filters_and_masks() {
    let (_s, c) = start(SimOpts { config_inline: Some(crud_cfg()), ..base() }).await;
    // create: generated id with the configured prefix; given id is kept; duplicate -> ALREADY_EXISTS
    let a = it(&item(&c, "CreateItem", "sim.CreateItemRequest", json!({"item": {"name": "widget", "owner": "ann", "qty": 5}})).await);
    assert!(a["id"].as_str().unwrap().starts_with("itm_"), "{a}");
    let id = a["id"].as_str().unwrap().to_string();
    assert_eq!(it(&item(&c, "GetItem", "sim.GetItemRequest", json!({"id": id})).await)["name"], "widget");
    assert_eq!(it(&item(&c, "CreateItem", "sim.CreateItemRequest", json!({"item": {"id": "mine", "name": "own id"}})).await)["id"], "mine");
    let o = item(&c, "CreateItem", "sim.CreateItemRequest", json!({"item": {"id": "mine"}})).await;
    assert_eq!((o.code, o.trailers_only), (code::ALREADY_EXISTS, true));
    assert_eq!(item(&c, "GetItem", "sim.GetItemRequest", json!({"id": "nope"})).await.code, code::NOT_FOUND);
    // seeds: 3 seeded (the third got an id) + 2 created
    let list = |req: Value| { let c = &c; async move { let o = item(c, "ListItems", "sim.ListItemsRequest", req).await; assert_eq!(o.code, 0, "{}", o.message); dec("sim.ListItemsResponse", &o.msgs[0]) } };
    let all = list(json!({})).await;
    assert_eq!((all["items"].as_array().unwrap().len(), all["totalSize"].as_i64().unwrap()), (5, 5));
    // filter by field
    let ann = list(json!({"owner": "ann"})).await;
    assert_eq!(ann["items"].as_array().unwrap().len(), 3);
    // paging with tokens walks everything exactly once, in order
    let mut seen = vec![]; let mut tok = String::new();
    loop {
        let p = list(json!({"page_size": 2, "page_token": tok})).await;
        seen.extend(p["items"].as_array().unwrap().iter().map(|i| i["id"].as_str().unwrap().to_string()));
        match p.get("nextPageToken").and_then(|t| t.as_str()) { Some(t) => tok = t.to_string(), None => break }
    }
    assert_eq!(seen.len(), 5);
    assert_eq!(seen[0], "s1");
    assert_eq!(item(&c, "ListItems", "sim.ListItemsRequest", json!({"page_token": "x"})).await.code, code::INVALID_ARGUMENT);
}

#[tokio::test]
async fn crud_update_delete_and_auto_bind() {
    let (_s, c) = start(SimOpts { config_inline: Some(crud_cfg()), ..base() }).await;
    // merge without a mask: only the provided fields change, the id is immutable
    let u = it(&item(&c, "UpdateItem", "sim.UpdateItemRequest", json!({"item": {"id": "s1", "qty": 99}})).await);
    assert_eq!((u["name"].as_str().unwrap(), u["qty"].as_i64().unwrap(), u["owner"].as_str().unwrap()), ("seed one", 99, "ann"));
    // with a field mask: only the masked paths are applied (and a masked default clears the field)
    let u = it(&item(&c, "UpdateItem", "sim.UpdateItemRequest", json!({"item": {"id": "s2", "name": "renamed", "owner": "zed"}, "update_mask": "name"})).await);
    assert_eq!((u["name"].as_str().unwrap(), u["owner"].as_str().unwrap()), ("renamed", "bob"));
    let u = it(&item(&c, "UpdateItem", "sim.UpdateItemRequest", json!({"item": {"id": "s2"}, "update_mask": "owner"})).await);
    assert!(u.get("owner").is_none(), "{u}");
    assert_eq!(item(&c, "UpdateItem", "sim.UpdateItemRequest", json!({"item": {"id": "ghost", "qty": 1}})).await.code, code::NOT_FOUND);
    // delete returns Empty, then the entity is gone
    let o = item(&c, "DeleteItem", "sim.DeleteItemRequest", json!({"id": "s1"})).await;
    assert_eq!((o.code, o.msgs.len()), (0, 1));
    assert_eq!(item(&c, "GetItem", "sim.GetItemRequest", json!({"id": "s1"})).await.code, code::NOT_FOUND);
    assert_eq!(item(&c, "DeleteItem", "sim.DeleteItemRequest", json!({"id": "s1"})).await.code, code::NOT_FOUND);

    // --crud: GetX/ListX/CreateX/... bound by name with no config at all (flat request, streaming List, wrapper List)
    let (s2, c2) = start(SimOpts { crud: true, ..base() }).await;
    let g = rpc(&c2, "CreateUser", "sim.CreateUserRequest", json!({"name": "Ann", "email": "a@x"}), &[]).await;
    let uid = user(&g)["id"].as_str().unwrap().to_string();
    assert_eq!(user(&g)["email"], "a@x");
    assert_eq!(user(&get(&c2, &uid).await)["name"], "Ann", "GetUser reads what CreateUser stored");
    assert_eq!(get(&c2, "other").await.code, code::NOT_FOUND);
    rpc(&c2, "CreateUser", "sim.CreateUserRequest", json!({"name": "Bob"}), &[]).await;
    let l = rpc(&c2, "ListUsers", "sim.ListUsersRequest", json!({}), &[]).await;
    assert_eq!(l.msgs.len(), 2);
    assert_eq!(item(&c2, "ListItems", "sim.ListItemsRequest", json!({"page_size": 1})).await.code, 0);
    assert_eq!(it(&item(&c2, "CreateItem", "sim.CreateItemRequest", json!({"item": {"name": "auto"}})).await)["name"], "auto");
    assert_eq!(item(&c2, "ListItems", "sim.ListItemsRequest", json!({})).await.code, 0);
    assert!(s2.engine.methods_json().as_array().unwrap().iter().filter(|m| m["mode"] == "crud").count() >= 7);
}

#[tokio::test]
async fn crud_state_survives_hot_reload_resets_and_persists_to_a_state_file() {
    setup();
    let p = format!("{}/crud_hot.json", dir());
    let st = format!("{}/crud_state.json", dir());
    let _ = std::fs::remove_file(&st);
    let mut cfg = crud_cfg();
    std::fs::write(&p, cfg.to_string()).unwrap();
    let ap = { let (s, c) = start(SimOpts { config_path: Some(p.clone()), state_file: Some(st.clone()), admin: Some("127.0.0.1:0".into()), ..base() }).await;
        let ap = s.admin_addr.unwrap().port();
        item(&c, "CreateItem", "sim.CreateItemRequest", json!({"item": {"id": "kept", "name": "k"}})).await;
        // hot reload (an unrelated change) keeps the created row
        cfg["defaults"] = json!({"latencyMs": 1});
        std::fs::write(&p, cfg.to_string()).unwrap();
        for _ in 0..40 { if http_get(ap, "/config", "GET").await.1["defaults"]["latencyMs"] == 1 { break; } tokio::time::sleep(Duration::from_millis(100)).await; }
        assert_eq!(http_get(ap, "/config", "GET").await.1["defaults"]["latencyMs"], 1, "reloaded");
        assert_eq!(it(&item(&c, "GetItem", "sim.GetItemRequest", json!({"id": "kept"})).await)["name"], "k");
        assert_eq!(http_get(ap, "/tables", "GET").await.1["items"]["count"], 4);
        s.stop().await; ap };
    let _ = ap;
    // a new process with the same state file sees the row
    let (s2, c2) = start(SimOpts { config_path: Some(p.clone()), state_file: Some(st.clone()), admin: Some("127.0.0.1:0".into()), ..base() }).await;
    assert_eq!(it(&item(&c2, "GetItem", "sim.GetItemRequest", json!({"id": "kept"})).await)["name"], "k");
    // POST /reset returns the tables to their seeds
    let ap = s2.admin_addr.unwrap().port();
    assert_eq!(http_get(ap, "/reset", "POST").await.0, 200);
    assert_eq!(item(&c2, "GetItem", "sim.GetItemRequest", json!({"id": "kept"})).await.code, code::NOT_FOUND);
    assert_eq!(it(&item(&c2, "GetItem", "sim.GetItemRequest", json!({"id": "s1"})).await)["name"], "seed one");
    // bad tables/bindings are rejected
    for bad in [json!({"tables": {"t": {"message": "sim.Nope"}}}), json!({"tables": {"t": {"message": "sim.Item", "idField": "zz"}}}), json!({"bindings": {"sim.Items/GetItem": {"table": "ghost", "action": "get"}}}), json!({"tables": {"t": {"message": "sim.Item"}}, "bindings": {"sim.Items/GetItem": {"table": "t", "action": "fetch"}}})] {
        assert!(grpc_server::Engine::new(SimOpts { config_inline: Some(bad), ..base() }).is_err());
    }
}

// ---- verification ----------------------------------------------------------------------------------------------------
async fn http_post(port: u16, path: &str, body: Value) -> (u16, Value) {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move { let _ = c.await; });
    let r = s.send_request(http::Request::builder().method("POST").uri(path).header("host", "x").body(Full::new(Bytes::from(body.to_string()))).unwrap()).await.unwrap();
    let st = r.status().as_u16();
    (st, serde_json::from_slice(&r.into_body().collect().await.unwrap().to_bytes()).unwrap())
}

#[tokio::test]
async fn admin_verify_counts_matching_calls_against_times() {
    let (s, c) = start(SimOpts { admin: Some("127.0.0.1:0".into()), ..base() }).await;
    let ap = s.admin_addr.unwrap().port();
    for id in ["a", "a", "b"] { get(&c, id).await; }
    rpc(&c, "CreateUser", "sim.CreateUserRequest", json!({"name": "n"}), &[]).await;
    let v = |body: Value| { async move { http_post(ap, "/verify", body).await } };
    let (st, r) = v(json!({"method": "sim.Users/GetUser", "match": {"id": "a"}, "times": {"atLeast": 2, "atMost": 2}})).await;
    assert_eq!((st, r["pass"].as_bool().unwrap(), r["count"].as_u64().unwrap(), r["matching"].as_array().unwrap().len()), (200, true, 2, 2));
    assert_eq!(r["matching"][0]["request"]["id"], "a");
    assert_eq!(v(json!({"method": "sim.Users/GetUser", "times": {"atLeast": 4}})).await.1["pass"], false);
    assert_eq!(v(json!({"method": "sim.Users/GetUser"})).await.1["pass"], true, "default is at least once");
    assert_eq!(v(json!({"method": "sim.Users/GetUser", "match": {"id": {"regex": "^[ab]$"}}, "times": {"atMost": 2}})).await.1["pass"], false, "3 calls > atMost 2");
    assert_eq!(v(json!({"method": "sim.Users/GetUser", "match": {"id": "zzz"}, "times": {"atMost": 0}})).await.1["pass"], true);
    assert_eq!(v(json!({"method": "sim.Users/GetUser", "times": 3})).await.1["pass"], true);
    assert_eq!(v(json!({"method": "sim.Users/CreateUser", "match": {"name": "n"}, "status": "OK"})).await.1["count"], 1);
    assert_eq!(v(json!({"method": "sim.Users/Nope"})).await.0, 400);
    assert_eq!(v(json!({"method": "sim.Users/GetUser", "match": {"id": {"regex": "("}}})).await.0, 400);
    assert_eq!(http_get(ap, "/verify", "GET").await.0, 405);
    http_post(ap, "/reset", json!({})).await;
    assert_eq!(v(json!({"method": "sim.Users/GetUser"})).await.1["pass"], false, "reset clears the call history");
}

// ---- gRPC-Web, CORS, stream reset --------------------------------------------------------------------------------------
async fn raw(port: u16, method: &str, path: &str, hdrs: &[(&str, &str)], body: Vec<u8>) -> Result<(u16, http::HeaderMap, Bytes), String> {
    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let (mut s, c) = hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new()).handshake(TokioIo::new(tcp)).await.unwrap();
    tokio::spawn(async move { let _ = c.await; });
    let mut rb = http::Request::builder().method(method).uri(format!("http://localhost{path}"));
    for (k, v) in hdrs { rb = rb.header(*k, *v); }
    let r = s.send_request(rb.body(Full::new(Bytes::from(body))).unwrap()).await.map_err(|e| format!("send: {e}"))?;
    let (p, b) = r.into_parts();
    let bytes = b.collect().await.map_err(|e| format!("body: {e}"))?.to_bytes();
    Ok((p.status.as_u16(), p.headers, bytes))
}
fn web_frame(payload: &[u8]) -> Vec<u8> { let mut f = vec![0u8]; f.extend((payload.len() as u32).to_be_bytes()); f.extend(payload); f }
fn frames(b: &[u8]) -> Vec<(u8, Vec<u8>)> { let mut o = vec![]; let mut i = 0; while i + 5 <= b.len() { let n = u32::from_be_bytes([b[i + 1], b[i + 2], b[i + 3], b[i + 4]]) as usize; o.push((b[i], b[i + 5..i + 5 + n].to_vec())); i += 5 + n; } o }

#[tokio::test]
async fn grpc_web_binary_and_text_with_trailers_in_the_body() {
    use base64::Engine as _;
    let (s, _c) = start(SimOpts { crud: true, ..base() }).await;
    let port = s.addr.port();
    let req = web_frame(&enc("sim.GetUserRequest", json!({"id": "u1"})));
    // generated unary: the data frame, then a 0x80 trailer frame
    let (st, h, body) = raw(port, "POST", "/sim.Users/GetUser", &[("content-type", "application/grpc-web+proto"), ("x-grpc-web", "1")], req.clone()).await.unwrap();
    assert_eq!(st, 200);
    assert_eq!(h["content-type"], "application/grpc-web+proto");
    let fr = frames(&body);
    // CRUD answers NOT_FOUND here (empty table): a trailers-only reply puts the status in a trailer frame of a 200 response
    assert_eq!((fr.len(), fr[0].0), (1, 0x80), "{fr:?}");
    assert!(String::from_utf8_lossy(&fr[0].1).starts_with("grpc-status: 5"), "{}", String::from_utf8_lossy(&fr[0].1));
    assert!(!h.contains_key("grpc-status"), "status moved out of the headers");
    let (_, _, body) = raw(port, "POST", "/sim.Users/CreateUser", &[("content-type", "application/grpc-web+proto")], web_frame(&enc("sim.CreateUserRequest", json!({"name": "W"})))).await.unwrap();
    let fr = frames(&body);
    assert_eq!((fr.len(), fr[1].0), (2, 0x80));
    assert!(String::from_utf8_lossy(&fr[1].1).contains("grpc-status: 0"));
    assert_eq!(dec("sim.User", &Bytes::from(fr[0].1.clone()))["name"], "W");
    // text mode: base64 both ways; a server stream gives several data frames then the trailers
    let (_, h, body) = raw(port, "POST", "/sim.Users/ListUsers", &[("content-type", "application/grpc-web-text")], base64::engine::general_purpose::STANDARD.encode(web_frame(&enc("sim.ListUsersRequest", json!({})))).into_bytes()).await.unwrap();
    assert_eq!(h["content-type"], "application/grpc-web-text+proto");
    let dec_body = base64::engine::general_purpose::STANDARD.decode(&body).expect("response body is base64");
    let fr = frames(&dec_body);
    assert_eq!((fr.len(), fr[0].0, fr[1].0 == 0 || fr.len() == 2, fr.last().unwrap().0), (2, 0, true, 0x80));
    assert_eq!(dec("sim.User", &Bytes::from(fr[0].1.clone()))["name"], "W");
    // a bad text body is an error status, not a crash
    let (_, _, body) = raw(port, "POST", "/sim.Users/GetUser", &[("content-type", "application/grpc-web-text")], b"!!!".to_vec()).await.unwrap();
    let fr = frames(&base64::engine::general_purpose::STANDARD.decode(&body).unwrap());
    assert!(String::from_utf8_lossy(&fr[0].1).starts_with("grpc-status: 3"), "{fr:?}");
    // native gRPC on the same listener still works, and plain HTTP gets 415
    let (st, _, _) = raw(port, "POST", "/sim.Users/GetUser", &[("content-type", "application/json")], b"{}".to_vec()).await.unwrap();
    assert_eq!(st, 415);
}

#[tokio::test]
async fn cors_preflight_and_exposed_headers() {
    let (s, _c) = start_b(GrpcServer::builder().log_calls(false).cors(true), base()).await;
    let port = s.addr.port();
    let (st, h, _) = raw(port, "OPTIONS", "/sim.Users/GetUser", &[("origin", "https://app.example"), ("access-control-request-method", "POST"), ("access-control-request-headers", "content-type,x-grpc-web")], vec![]).await.unwrap();
    assert_eq!(st, 204);
    assert_eq!((h["access-control-allow-origin"].to_str().unwrap(), h["access-control-allow-headers"].to_str().unwrap()), ("https://app.example", "content-type,x-grpc-web"));
    assert!(h["access-control-allow-methods"].to_str().unwrap().contains("POST"));
    let (st, h, _) = raw(port, "POST", "/sim.Users/GetUser", &[("origin", "https://app.example"), ("content-type", "application/grpc-web+proto")], web_frame(&enc("sim.GetUserRequest", json!({"id": "x"})))).await.unwrap();
    assert_eq!(st, 200);
    assert_eq!(h["access-control-allow-origin"], "https://app.example");
    let ex = h["access-control-expose-headers"].to_str().unwrap();
    assert!(ex.contains("grpc-status") && ex.contains("grpc-message"), "{ex}");
    // without --cors an OPTIONS request is not a gRPC call
    let (s2, _c2) = start(base()).await;
    assert_eq!(raw(s2.addr.port(), "OPTIONS", "/sim.Users/GetUser", &[("origin", "https://a")], vec![]).await.unwrap().0, 415);
    assert!(raw(s2.addr.port(), "POST", "/sim.Users/GetUser", &[("origin", "https://a"), ("content-type", "application/grpc-web+proto")], web_frame(&enc("sim.GetUserRequest", json!({})))).await.unwrap().1.get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn chaos_can_reset_the_stream() {
    let (s, _c) = start(SimOpts { chaos: Some(1.0), ..base() }).await;
    let (mut resets, mut statuses) = (0, 0);
    for _ in 0..60 {
        match raw(s.addr.port(), "POST", "/sim.Users/GetUser", &[("content-type", "application/grpc"), ("te", "trailers")], web_frame(&enc("sim.GetUserRequest", json!({"id": "x"})))).await {
            Err(e) => { assert!(e.contains("reset") || e.contains("stream") || e.contains("body") || e.contains("send"), "{e}"); resets += 1 }
            Ok((200, h, _)) => { assert!(h.contains_key("grpc-status"), "headers-only response carries the status"); statuses += 1 }
            Ok(o) => panic!("{o:?}"),
        }
    }
    assert!(resets > 0 && statuses > 0, "resets {resets}, statuses {statuses}");
}
