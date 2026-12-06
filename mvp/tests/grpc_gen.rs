//! grpc pull / init / info / example / collection / call --all: self-contained, loopback (library GrpcServer over cleartext h2c).
//! Run: cargo test --test grpc_gen
use prost_reflect::DynamicMessage;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;
use unicomm_core::grpc::cli::generate::{config::*, example::*, openapi, source::*, tools::*, *};
use unicomm_core::grpc::{CallOptions, Client};
use unicomm_core::grpc_server::{self, GrpcServer, ListenOpts};
use unicomm_core::Policy;

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(format!("{}/grpc_gen_{}_{}", env!("CARGO_TARGET_TMPDIR"), name, std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}
fn plain() -> CallOptions { CallOptions { plaintext: true, print_kx: false, timeout: Some(Duration::from_secs(5)), ..Default::default() } }

const OPENAPI_JSON: &str = r##"{
  "openapi": "3.0.3",
  "info": {"title": "Pet Store", "description": "pets"},
  "servers": [{"url": "https://api.example.test/v1"}],
  "paths": {
    "/pets": {
      "get": {"operationId": "listPets", "summary": "List pets", "parameters": [{"name": "limit", "in": "query", "schema": {"type": "integer", "format": "int32"}}, {"name": "status", "in": "query", "schema": {"type": "string", "enum": ["available", "sold"]}}],
        "responses": {"200": {"content": {"application/json": {"schema": {"type": "array", "items": {"$ref": "#/components/schemas/Pet"}}}}}, "404": {"description": "none"}}},
      "post": {"operationId": "createPet", "requestBody": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/NewPet"}}}},
        "responses": {"201": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}}}, "409": {"description": "dup"}}}
    },
    "/pets/{petId}": {
      "get": {"operationId": "getPet", "parameters": [{"name": "petId", "in": "path", "required": true, "schema": {"type": "integer", "format": "int64"}}],
        "responses": {"200": {"content": {"application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}}}, "404": {"description": "nf"}}},
      "delete": {"operationId": "deletePet", "parameters": [{"name": "petId", "in": "path", "required": true, "schema": {"type": "integer", "format": "int64"}}], "responses": {"204": {"description": "gone"}}}
    }
  },
  "components": {"schemas": {
    "NewPet": {"type": "object", "properties": {"name": {"type": "string"}, "tag": {"type": "string", "nullable": true}, "born-on": {"type": "string", "format": "date-time"}}},
    "Pet": {"type": "object", "description": "A pet", "properties": {
      "id": {"type": "integer", "format": "int64"}, "name": {"type": "string"}, "kind": {"type": "string", "enum": ["cat", "dog"]},
      "tags": {"type": "array", "items": {"type": "string"}}, "attrs": {"type": "object", "additionalProperties": {"type": "string"}},
      "owner": {"oneOf": [{"$ref": "#/components/schemas/Person"}, {"type": "string"}]}, "bornAt": {"type": "string", "format": "date-time"},
      "photo": {"type": "string", "format": "byte"}, "friend": {"$ref": "#/components/schemas/Pet"}}},
    "Person": {"type": "object", "properties": {"email": {"type": "string"}}}
  }}
}"##;

const OPENAPI_YAML: &str = r##"
swagger: "2.0"
info: {title: Tiny API, version: "1"}
host: tiny.example.test
basePath: /api
schemes: [https]
paths:
  /items/{id}:
    get:
      operationId: getItem
      parameters:
        - {name: id, in: path, required: true, type: string}
        - {name: verbose, in: query, type: boolean}
      responses:
        "200": {schema: {$ref: "#/definitions/Item"}}
        "404": {description: nope}
  /items:
    post:
      operationId: addItem
      parameters:
        - {name: body, in: body, schema: {$ref: "#/definitions/Item"}}
      responses:
        "200": {schema: {$ref: "#/definitions/Item"}}
definitions:
  Item:
    type: object
    properties:
      id: {type: string}
      price: {type: number, format: float}
      status: {type: string, enum: [new, used]}
"##;

fn check_openapi(p: &Pulled, svc: &str) {
    let pool = pool_of(&p.set).unwrap();
    let s = pool.get_service_by_name(svc).unwrap_or_else(|| panic!("service {svc} in {:?}", pool.services().map(|s| s.full_name().to_string()).collect::<Vec<_>>()));
    for m in s.methods() {
        let ex = example(&m.input(), true);
        validate(&m.input(), &ex).unwrap();
        let msg = DynamicMessage::deserialize(m.input(), ex.clone()).unwrap();
        let back = DynamicMessage::decode(m.input(), prost::Message::encode_to_vec(&msg).as_slice()).unwrap();
        assert_eq!(msg, back, "round trip of {}", m.name());
        assert!(http_rule(&m).is_some(), "google.api.http on {}", m.name());
        assert!(p.http.contains_key(&method_key(&m)), "http mapping for {}", m.name());
    }
}

#[test]
fn openapi_json_to_proto_desc_and_http_mappings() {
    let doc: Value = serde_json::from_str(OPENAPI_JSON).unwrap();
    let p = openapi::convert(&doc, &openapi::Opts::default()).unwrap();
    check_openapi(&p, "pet_store.PetStoreService");
    let pool = pool_of(&p.set).unwrap();
    let get = pool.get_service_by_name("pet_store.PetStoreService").unwrap().methods().find(|m| m.name() == "GetPet").unwrap();
    let h = http_rule(&get).unwrap();
    assert_eq!(h.verb_path(), Some(("GET", "/pets/{petId}")));
    let hm = &p.http["pet_store.PetStoreService/GetPet"];
    assert_eq!((hm["method"].as_str(), hm["url"].as_str()), (Some("GET"), Some("https://api.example.test/v1/pets/{petId}")));
    assert_eq!(hm["errorMap"]["404"], "NOT_FOUND");
    assert_eq!(p.backend, Some(json!({"http": "https://api.example.test/v1"})));
    // flat request: path param + query params / body properties side by side; renamed property keeps its json name
    let create = pool.get_message_by_name("pet_store.CreatePetRequest").unwrap();
    assert!(create.get_field_by_json_name("born-on").is_some() && create.get_field_by_name("born_on").is_some());
    assert!(create.fields().any(|f| f.name() == "tag" && f.supports_presence()), "nullable -> optional");
    // list of Pet is wrapped, and the mapping says so
    assert_eq!(p.http["pet_store.PetStoreService/ListPets"]["responseWrap"], "items");
    assert_eq!(p.http["pet_store.PetStoreService/ListPets"]["query"], json!(["limit", "status"]));
    // oneof, map, enum, timestamp, bytes, recursion
    let pet = pool.get_message_by_name("pet_store.Pet").unwrap();
    assert_eq!(pet.oneofs().filter(|o| !o.is_synthetic()).count(), 0, "the oneOf lives in its own message");
    assert!(pool.get_message_by_name("pet_store.PetOwner").map(|m| m.oneofs().any(|o| o.name() == "value")).unwrap_or(false));
    assert!(pet.get_field_by_name("attrs").unwrap().is_map());
    assert_eq!(pet.get_field_by_name("bornAt").unwrap().kind().as_message().unwrap().full_name(), "google.protobuf.Timestamp");
    // proto text is readable and carries the annotation + description comment
    let d = dir("openapi_json");
    let w = write_out(&p, &d, false, false, "127.0.0.1:50051").unwrap();
    let text = std::fs::read_to_string(d.join("pet_store.proto")).unwrap();
    assert!(text.contains("option (google.api.http)") && text.contains("get: \"/pets/{petId}\"") && text.contains("// A pet") && text.contains("[json_name = \"born-on\"]"), "{text}");
    // the written .desc still carries the annotation (not just the in-memory set)
    let l = load_local(d.join("unicomm-grpc.json").to_str().unwrap()).unwrap();
    let m = l.pool.get_service_by_name("pet_store.PetStoreService").unwrap().methods().find(|m| m.name() == "DeletePet").unwrap();
    assert_eq!(http_rule(&m).unwrap().verb_path(), Some(("DELETE", "/pets/{petId}")));
    assert_eq!(w.config["methods"]["pet_store.PetStoreService/GetPet"]["http"]["method"], "GET");
    assert!(w.files.contains(&"pet_store.desc".to_string()));
}

#[tokio::test]
async fn openapi_yaml_swagger2_from_a_file_and_roundtrip() {
    let d = dir("openapi_yaml");
    let f = d.join("tiny.yaml");
    std::fs::write(&f, OPENAPI_YAML).unwrap();
    let p = gather(&PullArgs { source: Some(f.to_str().unwrap().into()), out: d.clone(), ..Default::default() }, &plain()).await.unwrap();
    check_openapi(&p, "tiny_api.TinyAPI");
    assert_eq!(p.http["tiny_api.TinyAPI/GetItem"]["url"], "https://tiny.example.test/api/items/{id}");
    assert_eq!(p.http["tiny_api.TinyAPI/AddItem"]["body"], "json");
    let out = d.join("out");
    let msg = pull(&PullArgs { source: Some(f.to_str().unwrap().into()), out: out.clone(), ..Default::default() }, &plain()).await.unwrap();
    assert!(msg.contains("tiny_api.TinyAPI/GetItem (unary)"), "{msg}");
    assert!(out.join("tiny_api.proto").is_file() && out.join("tiny_api.desc").is_file() && out.join("unicomm-grpc.json").is_file());
}

#[test]
fn json_samples_are_merged() {
    let p = infer::from_samples(&infer::JsonOpts { message: "demo.User".into(), service: "demo.Users".into(), method: "Get".into(), request: vec![], stem: None,
        samples: vec![json!({"id": 1, "name": "a", "tags": ["x"], "created": "2025-01-01T00:00:00Z"}), json!({"id": 2, "score": 1.5, "address": {"city": "Paris"}, "nick": null}), json!({"id": 3, "score": 2, "nick": "n"})] }).unwrap();
    let pool = pool_of(&p.set).unwrap();
    let u = pool.get_message_by_name("demo.User").unwrap();
    let names: Vec<_> = u.fields().map(|f| f.name().to_string()).collect();
    for n in ["id", "name", "tags", "created", "score", "address", "nick"] { assert!(names.contains(&n.to_string()), "{n} in {names:?}"); }
    assert!(matches!(u.get_field_by_name("score").unwrap().kind(), prost_reflect::Kind::Double));
    assert!(u.get_field_by_name("tags").unwrap().is_list());
    assert_eq!(u.get_field_by_name("created").unwrap().kind().as_message().unwrap().full_name(), "google.protobuf.Timestamp");
    assert!(pool.get_message_by_name("demo.UserAddress").is_some());
    let m = pool.get_service_by_name("demo.Users").unwrap().methods().next().unwrap();
    assert_eq!((m.name(), m.output().full_name()), ("Get", "demo.User"));
    // a sample is a valid message of the inferred type
    DynamicMessage::deserialize(u.clone(), json!({"id": "7", "name": "z", "score": 3.5, "address": {"city": "Rome"}})).unwrap();
}

#[tokio::test]
async fn reflection_pull_from_a_library_server() {
    let server = GrpcServer::builder().with_builtin().build().unwrap();
    let r = grpc_server::start(server, ListenOpts { listen: "127.0.0.1:0".into(), policy: Policy::Hybrid, tls: false, grace: Duration::from_secs(1), ..Default::default() }).await.unwrap();
    let addr = r.addr.to_string();
    let d = dir("reflect");
    let p = gather(&PullArgs { source: Some(addr.clone()), out: d.clone(), ..Default::default() }, &plain()).await.unwrap();
    let pool = pool_of(&p.set).unwrap();
    assert!(pool.get_service_by_name("unicomm.demo.Echo").is_some());
    assert_eq!(p.backend, Some(json!({"grpc": addr})));
    let w = write_out(&p, &d, false, false, "127.0.0.1:50051").unwrap();
    assert!(w.methods.iter().all(|(m, _)| !m.starts_with("grpc.")), "infrastructure services stay out of the config: {:?}", w.methods);
    assert!(w.methods.iter().any(|(m, k)| m.ends_with("/Chat") && *k == "bidi"));
    assert!(d.join("echo.proto").is_file());
    r.stop().await;
}

fn serve_config(cfg: &Value, base: &std::path::Path) -> GrpcServer_ {
    let desc = std::fs::read(base.join(cfg["desc"].as_str().unwrap())).unwrap();
    let mocks: serde_json::Map<String, Value> = cfg["methods"].as_object().unwrap().iter().filter_map(|(k, v)| v.get("response").map(|r| (k.clone(), r.clone()))).collect();
    GrpcServer::builder().mock_services(desc, &mocks).unwrap().build().unwrap()
}
type GrpcServer_ = std::sync::Arc<GrpcServer>;
async fn listen(s: GrpcServer_) -> grpc_server::Running {
    grpc_server::start(s, ListenOpts { listen: "127.0.0.1:0".into(), policy: Policy::Hybrid, tls: false, grace: Duration::from_secs(1), ..Default::default() }).await.unwrap()
}

#[tokio::test]
async fn init_scaffold_info_example_collection_and_call_all() {
    let d = dir("init");
    let out = d.join("hello");
    let summary = init("hello", None, &out, &plain(), &PullArgs::default()).await.unwrap();
    assert!(summary.contains("README.md"));
    for f in ["hello.proto", "hello.desc", "unicomm-grpc.json", "README.md"] { assert!(out.join(f).is_file(), "{f}"); }
    let cfg: Value = serde_json::from_str(&std::fs::read_to_string(out.join("unicomm-grpc.json")).unwrap()).unwrap();
    assert_eq!(cfg["desc"], "hello.desc");
    assert!(cfg["methods"]["hello.Greeter/SayHello"]["response"]["message"].is_string(), "{cfg}");
    assert!(cfg["methods"]["hello.Greeter/Watch"]["response"].is_array(), "server streaming responses are sequences");
    let readme = std::fs::read_to_string(out.join("README.md")).unwrap();
    assert!(readme.contains("unicomm grpc serve --config unicomm-grpc.json") && readme.contains("hello.Greeter/SayHello"), "{readme}");
    assert!(std::fs::read_to_string(out.join("hello.proto")).unwrap().contains("rpc Watch(HelloRequest) returns (stream HelloReply)"));
    assert!(init("hello", None, &out, &plain(), &PullArgs::default()).await.is_err(), "refuses to overwrite");

    // info: local dir
    let l = load_local(out.to_str().unwrap()).unwrap();
    let info = info_value(&l.pool, "hello", None, l.config.as_ref());
    let text = info_text(&info);
    assert_eq!(info["services"][0]["methods"][1]["kind"], "server-streaming");
    for want in ["service hello.Greeter", "rpc SayHello [unary]", "rpc Watch [server-streaming]", "message hello.HelloReply", "sent_at : google.protobuf.Timestamp", "enum hello.HelloReply.Language", "// greeting language", "// server streaming"] { assert!(text.contains(want), "missing {want:?} in\n{text}"); }
    assert_eq!(info["messages"]["hello.HelloReply"]["fields"][4]["map"], true);

    // example generation: skeleton vs fill, always valid
    let sk = example_for(&l.pool, "hello.Greeter/SayHello", false).unwrap();
    let fi = example_for(&l.pool, "hello.Greeter.SayHello", true).unwrap();
    assert_eq!(sk, json!({"name": "string", "count": 0}));
    assert_eq!(fi["name"], "example");
    for m in user_methods(&l.pool) { for fill in [false, true] { validate(&m.input(), &example(&m.input(), fill)).unwrap(); validate(&m.output(), &example(&m.output(), fill)).unwrap(); } }
    let err = example_for(&l.pool, "hello.Greeter/SayHelo", false).unwrap_err().to_string();
    assert!(err.contains("did you mean hello.Greeter/SayHello"), "{err}");
    assert!(example_for(&l.pool, "hello.Greeter2/SayHello", false).unwrap_err().to_string().contains("did you mean hello.Greeter"));

    // serve the config on loopback, then --all and collections
    let r = listen(serve_config(&cfg, &out)).await;
    let addr = r.addr.to_string();
    let c = Client::connect(&addr, &plain()).await.unwrap();
    let rep = call_all(&c, &l.pool, &plain()).await.unwrap();
    assert!(rep.ok(), "{}", rep.table());
    let table = rep.table();
    assert!(table.contains("hello.Greeter/SayHello") && table.contains("PASS") && table.contains("1/1 passed"), "{table}");
    assert!(!table.contains("Watch"), "only unary methods are smoke-called");

    let calls = d.join("unicomm-grpc-calls.json");
    collection_add(&calls, "greet", json!({"target": addr, "method": "hello.Greeter/SayHello", "data": [{"name": "Ada"}], "config": out.join("unicomm-grpc.json").to_str().unwrap(), "plaintext": true, "metadata": {"x-test": "1"}})).unwrap();
    collection_add(&calls, "bad", json!({"target": addr, "method": "hello.Greeter/SayHelo", "data": [], "config": out.join("unicomm-grpc.json").to_str().unwrap(), "plaintext": true})).unwrap();
    assert!(collection_list(&calls).unwrap().contains("greet  "));
    let res = collection_run(&calls, "greet", &plain()).await.unwrap();
    assert!(res.ok() && res.responses.len() == 1 && res.responses[0]["message"].is_string(), "{:?}", res.responses);
    let e = collection_run(&calls, "bad", &plain()).await.unwrap_err().to_string();
    assert!(e.contains("did you mean hello.Greeter/SayHello"), "{e}");
    assert!(collection_run(&calls, "gret", &plain()).await.unwrap_err().to_string().contains("did you mean greet"));

    // an unimplemented method (mock without a response) shows up as FAIL in the table
    let mut cfg2 = cfg.clone(); cfg2["methods"]["hello.Greeter/SayHello"].as_object_mut().unwrap().remove("response");
    let r2 = listen(serve_config(&cfg2, &out)).await;
    let c2 = Client::connect(&r2.addr.to_string(), &plain()).await.unwrap();
    let rep2 = call_all(&c2, &l.pool, &plain()).await.unwrap();
    assert!(!rep2.ok() && rep2.table().contains("FAIL") && rep2.table().contains("UNIMPLEMENTED"), "{}", rep2.table());
    r.stop().await; r2.stop().await;
}

#[tokio::test]
async fn call_through_config_and_template_via_cli() {
    let d = dir("cli");
    let out = d.join("svc");
    init("svc", None, &out, &plain(), &PullArgs::default()).await.unwrap();
    let cfg: Value = serde_json::from_str(&std::fs::read_to_string(out.join("unicomm-grpc.json")).unwrap()).unwrap();
    let r = listen(serve_config(&cfg, &out)).await;
    let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let conf = out.join("unicomm-grpc.json").to_str().unwrap().to_string();
    let addr = r.addr.to_string();
    assert_eq!(unicomm_core::grpc::cli::main_with(a(&["call", &addr, "svc.Greeter/SayHello", "--config", &conf, "--insecure-plaintext", "-d", "{\"name\":\"x\"}"])).await, 0);
    assert_eq!(unicomm_core::grpc::cli::main_with(a(&["call", &addr, "--all", "--config", &conf, "--insecure-plaintext"])).await, 0);
    assert_eq!(unicomm_core::grpc::cli::main_with(a(&["call", "svc.Greeter/SayHello", "--template", "--fill", "--config", &conf])).await, 0);
    assert_eq!(unicomm_core::grpc::cli::main_with(a(&["call", &addr, "svc.Greeter/SayHelo", "--config", &conf, "--insecure-plaintext"])).await, 1, "did-you-mean error");
    assert_eq!(unicomm_core::grpc::cli::main_with(a(&["info", out.to_str().unwrap(), "--json"])).await, 0);
    assert_eq!(unicomm_core::grpc::cli::main_with(a(&["info", &addr, "--insecure-plaintext"])).await, 0);
    assert_eq!(unicomm_core::grpc::cli::main_with(a(&["example", &addr, "svc.Greeter/SayHello", "--insecure-plaintext", "--fill"])).await, 0);
    assert_eq!(unicomm_core::grpc::cli::main_with(a(&["pull", &addr, "--out", d.join("pulled").to_str().unwrap(), "--insecure-plaintext"])).await, 0);
    assert!(d.join("pulled/unicomm-grpc.json").is_file());
    r.stop().await;
}

#[test]
fn crud_tables_are_inferred_from_method_names() {
    let doc: Value = serde_json::from_str(OPENAPI_JSON).unwrap();
    let p = openapi::convert(&doc, &openapi::Opts::default()).unwrap();
    let pool = pool_of(&p.set).unwrap();
    let cfg = build_config(&p, &pool, &CfgOpts { examples: false, crud: true, listen: "127.0.0.1:1".into(), desc_file: "x.desc".into() }).unwrap();
    assert_eq!(cfg["tables"]["pets"]["message"], "pet_store.Pet");
    assert_eq!(cfg["tables"]["pets"]["idField"], "id");
    assert_eq!(cfg["tables"]["pets"]["idStrategy"], "uuid");
    assert_eq!(cfg["bindings"]["pet_store.PetStoreService/GetPet"], json!({"table": "pets", "action": "get"}));
    assert_eq!(cfg["bindings"]["pet_store.PetStoreService/ListPets"]["action"], "list");
    assert_eq!(cfg["bindings"]["pet_store.PetStoreService/CreatePet"]["action"], "create");
    assert_eq!(cfg["bindings"]["pet_store.PetStoreService/DeletePet"]["action"], "delete");
    assert!(cfg["methods"]["pet_store.PetStoreService/GetPet"].get("table").is_none(), "bindings are top-level, not per method");
}

/// A stub of the serve agent's admin endpoint: records the request, answers like POST /verify.
async fn stub_admin(pass: bool) -> (String, tokio::sync::oneshot::Receiver<String>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/admin", l.local_addr().unwrap());
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut buf = vec![0u8; 8192]; let mut n = 0;
        loop {
            let k = s.read(&mut buf[n..]).await.unwrap(); n += k;
            let t = String::from_utf8_lossy(&buf[..n]).to_string();
            if let Some((h, b)) = t.split_once("\r\n\r\n") {
                let cl: usize = h.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse().unwrap())).unwrap_or(0);
                if b.len() >= cl { let _ = tx.send(format!("{}\n{}", h.lines().next().unwrap(), b)); break; }
            }
        }
        let body = json!({"pass": pass, "count": 2, "matching": [{"name": "Ada"}]}).to_string();
        s.write_all(format!("HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}", body.len()).as_bytes()).await.unwrap();
    });
    (url, rx)
}

#[tokio::test]
async fn verify_posts_to_the_admin_endpoint() {
    let (url, rx) = stub_admin(true).await;
    let v = verify(&url, "hello.Greeter.SayHello", Some(json!({"name": "Ada"})), Some(2), Some(3)).await.unwrap();
    assert_eq!((v["pass"].clone(), v["count"].clone()), (json!(true), json!(2)));
    let got = rx.await.unwrap();
    let (line, body) = got.split_once('\n').unwrap();
    assert_eq!(line, "POST /admin/verify HTTP/1.1");
    assert_eq!(serde_json::from_str::<Value>(body).unwrap(), json!({"method": "hello.Greeter/SayHello", "match": {"name": "Ada"}, "times": {"atLeast": 2, "atMost": 3}}));
    let a = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let (url, _rx) = stub_admin(true).await;
    assert_eq!(unicomm_core::grpc::cli::main_with(a(&["verify", "127.0.0.1:1", "hello.Greeter/SayHello", "--admin", &url, "--times", "2", "--match", "{\"name\":\"Ada\"}"])).await, 0);
    let (url, _rx) = stub_admin(false).await;
    assert_eq!(unicomm_core::grpc::cli::main_with(a(&["verify", "hello.Greeter/SayHello", "--admin", &url])).await, 1);
}

#[tokio::test]
async fn proto_file_and_directory_pull_when_protoc_is_present() {
    if unicomm_core::grpc::schema::find_protoc().is_none() { eprintln!("protoc absent: skipped"); return; }
    let d = dir("proto");
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("schema/echo.proto");
    let p = gather(&PullArgs { source: Some(src.to_str().unwrap().into()), out: d.clone(), ..Default::default() }, &plain()).await.unwrap();
    assert!(pool_of(&p.set).unwrap().get_service_by_name("unicomm.demo.Echo").is_some());
    let p2 = gather(&PullArgs { source: Some(src.parent().unwrap().to_str().unwrap().into()), out: d.clone(), ..Default::default() }, &plain()).await;
    // the schema dir mixes echo/health/reflection protos; it must compile as one set or fail with a protoc message
    if let Ok(p2) = p2 { assert!(pool_of(&p2.set).is_ok()); }
    let w = write_out(&p, &d, true, false, "127.0.0.1:50051").unwrap();
    assert!(std::fs::read_to_string(d.join("echo.proto")).unwrap().contains("service Echo"));
    assert!(w.config["methods"]["unicomm.demo.Echo/Say"]["response"].is_object());
    // a nonexistent source gives a clear error
    let e = gather(&PullArgs { source: Some("no-such-thing".into()), out: d, ..Default::default() }, &plain()).await.err().unwrap().to_string();
    assert!(e.contains("no such file"), "{e}");
}
