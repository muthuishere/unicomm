//! unicomm mcp: the MCP gateway on toolnexus. Loopback only: a library gRPC echo server, a local hyper HTTP upstream (OpenAPI, echo,
//! OAuth2 token endpoint) and raw JSON-RPC over HTTP / the stdio bridge as the MCP client. Run: cargo test --test mcp
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{service::service_fn, Request, Response};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::{convert::Infallible, net::SocketAddr, sync::{atomic::{AtomicU64, AtomicUsize, Ordering}, Arc, Mutex}};
use tokio::{io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader}, net::TcpListener};
use unicomm_core::grpc_server::{self, GrpcServer, ListenOpts};
use unicomm_core::mcp::{self, serve, Gateway};

fn setenv(k: &str, v: &str) { unsafe { std::env::set_var(k, v) } }

// ---- fixtures ----------------------------------------------------------------------------------------------------

async fn echo_server() -> (grpc_server::Running, String) {
    let s = GrpcServer::builder().with_builtin().build().unwrap();
    let r = grpc_server::start(s, ListenOpts { listen: "127.0.0.1:0".into(), tls: false, ..Default::default() }).await.unwrap();
    let t = r.addr.to_string();
    (r, t)
}

#[allow(dead_code)]
struct Gw { gw: Gateway, run: serve::Running }
impl Gw {
    fn url(&self) -> String { self.run.url() }
    fn addr(&self) -> SocketAddr { self.run.addr }
}
async fn start(args: &[&str]) -> Gw {
    let mut a: Vec<&str> = vec!["--listen", "127.0.0.1:0"];
    a.extend_from_slice(args);
    let sa = mcp::parse_serve(&a).unwrap();
    let so = sa.serve_opts().unwrap();
    let gw = mcp::build(&sa.opts).await.unwrap();
    let ac = Arc::new(serve::AccessControl::load(&so).unwrap());
    let audit = serve::Audit::new(so.audit_log.as_deref(), so.log_args).unwrap();
    let h = Arc::new(serve::make_handler(&gw.toolkit, &gw.entries, ac.clone(), audit.clone(), &so));
    let run = serve::listen(h, ac, audit, &so).await.unwrap();
    Gw { gw, run }
}
async fn build(args: &[&str]) -> Gateway { let sa = mcp::parse_serve(args).unwrap(); mcp::build(&sa.opts).await.unwrap() }
async fn build_err(args: &[&str]) -> String { let sa = mcp::parse_serve(args).unwrap(); format!("{:#}", mcp::build(&sa.opts).await.err().expect("expected an error")) }

async fn call(gw: &Gateway, name: &str, args: Value) -> toolnexus::ToolResult {
    let e = gw.find(name).unwrap_or_else(|| panic!("no tool {name}"));
    assert!(e.enabled, "{name} not enabled: {}", e.reason);
    (e.tool.execute)(args, toolnexus::ToolContext::default()).await
}

// raw HTTP/1.1 client, optionally over TLS
async fn http_raw<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(io: S, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, Vec<(String, String)>, String) {
    let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await.unwrap();
    tokio::spawn(async move { let _ = c.await; });
    let mut rb = Request::post(path).header("content-type", "application/json").header("accept", "application/json, text/event-stream");
    if !headers.iter().any(|(k, _)| *k == "host") { rb = rb.header("host", "localhost"); }
    for (k, v) in headers { rb = rb.header(*k, *v); }
    let resp = s.send_request(rb.body(Full::new(Bytes::from(body.to_string()))).unwrap()).await.unwrap();
    let st = resp.status().as_u16();
    let hs = resp.headers().iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string())).collect();
    let b = resp.into_body().collect().await.unwrap().to_bytes();
    (st, hs, String::from_utf8_lossy(&b).to_string())
}
async fn post(addr: SocketAddr, headers: &[(&str, &str)], body: &str) -> (u16, Vec<(String, String)>, String) {
    http_raw(tokio::net::TcpStream::connect(addr).await.unwrap(), "/mcp", headers, body).await
}
fn json_of(body: &str) -> Value {
    if let Some(l) = body.lines().find(|l| l.starts_with("data:")) { return serde_json::from_str(l[5..].trim()).unwrap(); }
    serde_json::from_str(body).unwrap_or(Value::Null)
}
fn hdr<'a>(h: &'a [(String, String)], n: &str) -> Option<&'a str> { h.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str()) }

/// A legacy-wire MCP session over HTTP.
struct Sess { addr: SocketAddr, extra: Vec<(String, String)>, id: u64 }
impl Sess {
    async fn open(addr: SocketAddr, token: Option<&str>) -> Sess {
        let mut extra = vec![];
        if let Some(t) = token { extra.push(("authorization".to_string(), format!("Bearer {t}"))); }
        let mut s = Sess { addr, extra, id: 0 };
        let (st, h, b) = s.raw("initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})).await;
        assert_eq!(st, 200, "initialize: {b}");
        let sid = hdr(&h, "mcp-session-id").expect("session id").to_string();
        s.extra.push(("mcp-session-id".into(), sid));
        s.extra.push(("mcp-protocol-version".into(), "2025-06-18".into()));
        let hs: Vec<(&str, &str)> = s.extra.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        let (st, _, _) = post(addr, &hs, &json!({"jsonrpc": "2.0", "method": "notifications/initialized"}).to_string()).await;
        assert!(st == 202 || st == 200);
        s
    }
    async fn raw(&mut self, method: &str, params: Value) -> (u16, Vec<(String, String)>, String) {
        self.id += 1;
        let hs: Vec<(&str, &str)> = self.extra.iter().map(|(a, b)| (a.as_str(), b.as_str())).collect();
        post(self.addr, &hs, &json!({"jsonrpc": "2.0", "id": self.id, "method": method, "params": params}).to_string()).await
    }
    async fn rpc(&mut self, method: &str, params: Value) -> Value { let (_, _, b) = self.raw(method, params).await; json_of(&b) }
    async fn tools(&mut self) -> Vec<Value> { self.rpc("tools/list", json!({})).await["result"]["tools"].as_array().cloned().unwrap_or_default() }
    async fn call(&mut self, name: &str, args: Value) -> Value { self.rpc("tools/call", json!({"name": name, "arguments": args})).await }
}
fn names(t: &[Value]) -> Vec<String> { t.iter().map(|t| t["name"].as_str().unwrap().to_string()).collect() }
fn text_of(r: &Value) -> String { r["result"]["content"][0]["text"].as_str().unwrap_or("").to_string() }

// local HTTP upstream: OpenAPI document, an echo of what it received, an OAuth2 token endpoint
#[derive(Clone, Debug)]
#[allow(dead_code)]
struct Rec { method: String, uri: String, headers: Vec<(String, String)>, body: String }
struct Up { addr: SocketAddr, seen: Arc<Mutex<Vec<Rec>>>, token_fetches: Arc<AtomicUsize>, token_ttl: Arc<AtomicU64> }
async fn upstream() -> Up {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let up = Up { addr, seen: Default::default(), token_fetches: Default::default(), token_ttl: Arc::new(AtomicU64::new(3600)) };
    let (seen, fetches, ttl) = (up.seen.clone(), up.token_fetches.clone(), up.token_ttl.clone());
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let (seen, fetches, ttl) = (seen.clone(), fetches.clone(), ttl.clone());
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let (seen, fetches, ttl) = (seen.clone(), fetches.clone(), ttl.clone());
                    async move {
                        let (p, b) = req.into_parts();
                        let body = String::from_utf8_lossy(&b.collect().await.unwrap().to_bytes()).to_string();
                        let headers: Vec<(String, String)> = p.headers.iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string())).collect();
                        seen.lock().unwrap().push(Rec { method: p.method.to_string(), uri: p.uri.to_string(), headers: headers.clone(), body: body.clone() });
                        let path = p.uri.path().to_string();
                        let out = if path == "/openapi.json" { spec(addr).to_string() }
                        else if path == "/openapi-other.json" { let mut s = spec(addr); s["servers"][0]["url"] = json!(format!("http://localhost:{}", addr.port())); s.to_string() }
                        else if path == "/token" {
                            let n = fetches.fetch_add(1, Ordering::SeqCst) + 1;
                            let basic = headers.iter().any(|(k, v)| k == "authorization" && v.starts_with("Basic "));
                            if !basic || !body.contains("grant_type=client_credentials") { return Ok::<_, Infallible>(Response::builder().status(400).body(Full::new(Bytes::from("{\"error\":\"invalid_request\"}"))).unwrap()); }
                            json!({"access_token": format!("oauth-access-token-{n}"), "token_type": "Bearer", "expires_in": ttl.load(Ordering::SeqCst)}).to_string()
                        } else { json!({"path": path, "query": p.uri.query(), "method": p.method.to_string(), "headers": headers.iter().cloned().collect::<std::collections::BTreeMap<_, _>>(), "body": body}).to_string() };
                        Ok(Response::builder().header("content-type", "application/json").body(Full::new(Bytes::from(out))).unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(s), svc).await;
            });
        }
    });
    up
}
fn spec(addr: SocketAddr) -> Value {
    json!({"openapi": "3.0.3", "info": {"title": "pets", "version": "1"}, "servers": [{"url": format!("http://{addr}")}],
        "components": {"schemas": {"Pet": {"type": "object", "properties": {"name": {"type": "string"}, "tag": {"type": "string"}}, "required": ["name"]}},
            "securitySchemes": {"key": {"type": "apiKey", "in": "header", "name": "X-Api-Key"}}},
        "paths": {
            "/pets/{id}": {
                "get": {"operationId": "getPet", "summary": "one pet", "parameters": [
                    {"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}},
                    {"name": "verbose", "in": "query", "schema": {"type": "boolean"}},
                    {"name": "X-Api-Key", "in": "header", "schema": {"type": "string"}}]},
                "delete": {"operationId": "deletePet", "parameters": [{"name": "id", "in": "path", "required": true, "schema": {"type": "integer"}}]}},
            "/pets": {"post": {"operationId": "createPet", "requestBody": {"required": true, "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Pet"}}}}}}}})
}
fn last_header(up: &Up, name: &str) -> Option<String> { up.seen.lock().unwrap().iter().rev().find_map(|r| r.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone())) }

async fn tls_upstream(kx: unicomm_core::Kx, cert: &std::path::Path, key: &std::path::Path) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let acc = tokio_rustls::TlsAcceptor::from(Arc::new(unicomm_core::server::server_config_with(kx, &[b"http/1.1"], Some((&cert.to_string_lossy(), &key.to_string_lossy()))).unwrap()));
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let acc = acc.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(s).await else { return };
                let svc = service_fn(|_req: Request<hyper::body::Incoming>| async { Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("{\"ok\":true}")))) });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tls), svc).await;
            });
        }
    });
    addr
}

// ---- tests -------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread")]
async fn grpc_tools_over_http_legacy_wire() {
    let (_srv, target) = echo_server().await;
    let g = start(&["--plaintext", "--allow-write", &target]).await;
    let mut s = Sess::open(g.addr(), None).await;
    let tools = s.tools().await;
    let n = names(&tools);
    for want in ["unicomm_demo_Echo_Say", "unicomm_demo_Echo_Repeat", "list_services", "describe", "example_request"] { assert!(n.contains(&want.to_string()), "{want} in {n:?}"); }
    assert!(!n.iter().any(|x| x.contains("Chat") || x.contains("Collect")), "client/bidi streaming are not exposed");
    let say = tools.iter().find(|t| t["name"] == "unicomm_demo_Echo_Say").unwrap();
    let sch = &say["inputSchema"];
    assert_eq!(sch["type"], "object");
    assert_eq!(sch["properties"]["text"]["type"], "string");
    assert!(sch["$schema"].as_str().unwrap().contains("json-schema.org"));
    assert_eq!(say["annotations"]["readOnlyHint"], false);
    // unary
    let r = s.call("unicomm_demo_Echo_Say", json!({"text": "hello"})).await;
    assert!(r["result"]["isError"] != true, "{r}");
    let v: Value = serde_json::from_str(&text_of(&r)).unwrap();
    assert_eq!(v["text"], "hello");
    // the upstream key exchange rides in _meta (h2c here: none, not post-quantum)
    assert_eq!(r["result"]["_meta"]["keyExchange"], "none", "{r}");
    assert_eq!(r["result"]["_meta"]["upstream"]["postQuantum"], false);
    // server stream, collected
    let r = s.call("unicomm_demo_Echo_Repeat", json!({"text": "x", "count": 5})).await;
    let v: Value = serde_json::from_str(&text_of(&r)).unwrap();
    assert_eq!(v["messages"].as_array().unwrap().len(), 5);
    assert_eq!(v["truncated"], false);
    // bad arguments are a tool error, not a crash
    let r = s.call("unicomm_demo_Echo_Say", json!({"text": 5, "nope": 1})).await;
    assert_eq!(r["result"]["isError"], true, "{r}");
    // introspection
    let r = s.call("list_services", json!({})).await;
    assert!(text_of(&r).contains("unicomm.demo.Echo"));
    let r = s.call("example_request", json!({"name": "unicomm_demo_Echo_Repeat"})).await;
    assert!(text_of(&r).contains("count"));
    let r = s.call("describe", json!({"name": "unicomm.demo.Echo"})).await;
    assert!(text_of(&r).contains("Say"), "{}", text_of(&r));
    g.run.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn server_stream_is_capped_by_max_messages() {
    let (_srv, target) = echo_server().await;
    let gw = build(&["--plaintext", "--allow-write", "--max-messages", "2", &target]).await;
    let r = call(&gw, "unicomm_demo_Echo_Repeat", json!({"text": "x", "count": 5})).await;
    let v: Value = serde_json::from_str(&r.output).unwrap();
    assert_eq!(v["messages"].as_array().unwrap().len(), 2);
    assert_eq!(v["truncated"], true);
    // result size cap
    let gw = build(&["--plaintext", "--allow-write", "--max-result-bytes", "40", &target]).await;
    let r = call(&gw, "unicomm_demo_Echo_Repeat", json!({"text": "x", "count": 5})).await;
    assert!(r.output.contains("truncated"), "{}", r.output);
    assert!(r.output.len() < 200);
}

#[tokio::test(flavor = "multi_thread")]
async fn both_wires_2026_and_legacy() {
    let (_srv, target) = echo_server().await;
    let g = start(&["--plaintext", "--allow-write", &target]).await;
    // 2026-07-28: stateless, headers + _meta on every request
    let meta = json!({"io.modelcontextprotocol/protocolVersion": "2026-07-28"});
    let hs = [("mcp-protocol-version", "2026-07-28"), ("mcp-method", "tools/list")];
    let (st, _, b) = post(g.addr(), &hs, &json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"_meta": meta}}).to_string()).await;
    assert_eq!(st, 200, "{b}");
    assert!(names(json_of(&b)["result"]["tools"].as_array().unwrap()).contains(&"unicomm_demo_Echo_Say".to_string()), "{b}");
    let hs = [("mcp-protocol-version", "2026-07-28"), ("mcp-method", "tools/call"), ("mcp-name", "unicomm_demo_Echo_Say")];
    let (st, _, b) = post(g.addr(), &hs, &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "unicomm_demo_Echo_Say", "arguments": {"text": "wire26"}, "_meta": meta}}).to_string()).await;
    assert_eq!(st, 200, "{b}");
    assert!(text_of(&json_of(&b)).contains("wire26"), "{b}");
    g.run.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stdio_bridge_serves_the_same_handler() {
    let (_srv, target) = echo_server().await;
    let sa = mcp::parse_serve(&["--plaintext", "--allow-write", &target]).unwrap();
    let so = sa.serve_opts().unwrap();
    let gw = mcp::build(&sa.opts).await.unwrap();
    let ac = Arc::new(serve::AccessControl::open());
    let audit = serve::Audit::new(Some(&std::env::temp_dir().join("unicomm-mcp-stdio-audit.log").to_string_lossy()), false).unwrap();
    let h = Arc::new(serve::make_handler(&gw.toolkit, &gw.entries, ac, audit, &so));
    let (mut req_w, req_r) = tokio::io::duplex(1 << 16);
    let (resp_w, resp_r) = tokio::io::duplex(1 << 16);
    tokio::spawn(async move { serve::stdio(h, BufReader::new(req_r), resp_w).await.unwrap() });
    let mut lines = BufReader::new(resp_r).lines();
    async fn ask(w: &mut (impl AsyncWrite + Unpin), r: &mut tokio::io::Lines<BufReader<impl AsyncRead + Unpin>>, id: u64, method: &str, params: Value) -> Value {
        w.write_all(format!("{}\n", json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})).as_bytes()).await.unwrap();
        loop { let l = r.next_line().await.unwrap().expect("eof"); let v: Value = serde_json::from_str(&l).unwrap(); if v["id"] == id { return v; } }
    }
    let init = ask(&mut req_w, &mut lines, 1, "initialize", json!({"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})).await;
    assert!(init["result"]["serverInfo"]["name"].is_string(), "{init}");
    req_w.write_all(b"{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}\n").await.unwrap();
    let l = ask(&mut req_w, &mut lines, 2, "tools/list", json!({})).await;
    assert!(names(l["result"]["tools"].as_array().unwrap()).contains(&"unicomm_demo_Echo_Say".to_string()), "{l}");
    let c = ask(&mut req_w, &mut lines, 3, "tools/call", json!({"name": "unicomm_demo_Echo_Say", "arguments": {"text": "via stdio"}})).await;
    assert!(text_of(&c).contains("via stdio"), "{c}");
    // the 2026-07-28 wire through the bridge: no headers on stdio, only _meta; the bridge synthesises them
    let c = ask(&mut req_w, &mut lines, 4, "tools/call", json!({"name": "unicomm_demo_Echo_Say", "arguments": {"text": "stdio26"}, "_meta": {"io.modelcontextprotocol/protocolVersion": "2026-07-28"}})).await;
    assert!(text_of(&c).contains("stdio26"), "{c}");
}

#[tokio::test(flavor = "multi_thread")]
async fn read_only_by_default_and_allow_deny() {
    let (_srv, target) = echo_server().await;
    // default: Say/Repeat are writes (not Get/List/Search/Describe/Check): hidden, and a call is refused
    let g = start(&["--plaintext", &target]).await;
    let mut s = Sess::open(g.addr(), None).await;
    let n = names(&s.tools().await);
    assert!(!n.contains(&"unicomm_demo_Echo_Say".to_string()), "{n:?}");
    assert!(!n.contains(&"grpc_health_v1_Health_Check".to_string()), "only Get/List/Search/Describe are read-only by name: {n:?}");
    let r = s.call("unicomm_demo_Echo_Say", json!({"text": "x"})).await;
    assert!(r["error"].is_object() || r["result"]["isError"] == true, "write tool must not run: {r}");
    g.run.stop().await;
    // the list shows why
    let gw = build(&["--plaintext", &target]).await;
    let e = gw.find("unicomm_demo_Echo_Say").unwrap();
    assert!(!e.enabled && e.reason.contains("--allow-write"), "{}", e.reason);
    // --allow glob enables only the match; --deny wins over --allow-write
    let gw = build(&["--plaintext", "--allow", "*_Say", &target]).await;
    assert!(gw.find("unicomm_demo_Echo_Say").unwrap().enabled && !gw.find("unicomm_demo_Echo_Repeat").unwrap().enabled);
    let gw = build(&["--plaintext", "--allow-write", "--deny", "*_Repeat", &target]).await;
    assert!(gw.find("unicomm_demo_Echo_Say").unwrap().enabled && !gw.find("unicomm_demo_Echo_Repeat").unwrap().enabled);
    assert!(mcp::tools::name_read_only("GetUser") && mcp::tools::name_read_only("ListAll") && !mcp::tools::name_read_only("Getaway") && !mcp::tools::name_read_only("SetUser"));
}

#[tokio::test(flavor = "multi_thread")]
async fn openapi_source_credentials_and_redaction() {
    let up = upstream().await;
    let secret = "s3cr3t-api-token-0042";
    setenv("TEST_MCP_API_TOKEN", secret);
    let spec_url = format!("openapi:http://{}/openapi.json", up.addr);
    let audit = std::env::temp_dir().join("unicomm-mcp-oa-audit.log");
    let _ = std::fs::remove_file(&audit);
    let g = start(&[&format!("api={spec_url}"), "--auth", "api=bearer:TEST_MCP_API_TOKEN", "--allow", "createPet", "--audit-log", &audit.to_string_lossy(), "--log-args"]).await;
    let mut s = Sess::open(g.addr(), None).await;
    let tools = s.tools().await;
    let n = names(&tools);
    assert!(n.contains(&"getPet".to_string()) && n.contains(&"createPet".to_string()), "{n:?}");
    assert!(!n.contains(&"deletePet".to_string()), "DELETE is a write and not allowed: {n:?}");
    let get = tools.iter().find(|t| t["name"] == "getPet").unwrap();
    assert_eq!(get["annotations"]["readOnlyHint"], true);
    assert!(get["inputSchema"]["properties"]["id"].is_object() && get["inputSchema"]["properties"]["verbose"].is_object());
    assert!(get["inputSchema"]["properties"].get("X-Api-Key").is_none(), "credential-carrying params are hidden from the model");
    let create = tools.iter().find(|t| t["name"] == "createPet").unwrap();
    assert!(create["inputSchema"]["$defs"]["Pet"].is_object(), "{create}");
    // the model never sees the secret in the tool list
    assert!(!serde_json::to_string(&tools).unwrap().contains(secret));
    // a call: the upstream sees Authorization, the MCP client does not see the secret (the upstream echoes its headers back)
    let r = s.call("getPet", json!({"id": 7, "verbose": true})).await;
    assert!(r["result"]["isError"] != true, "{r}");
    let out = text_of(&r);
    assert!(out.contains("/pets/7") && out.contains("verbose=true"), "{out}");
    assert_eq!(last_header(&up, "authorization").as_deref(), Some(format!("Bearer {secret}").as_str()), "upstream must receive the credential");
    assert!(!r.to_string().contains(secret), "secret leaked to the MCP client: {r}");
    assert!(out.contains("[REDACTED]"), "echoed credential must be redacted: {out}");
    // POST body goes through
    let r = s.call("createPet", json!({"body": {"name": "rex"}})).await;
    assert!(text_of(&r).contains("rex"), "{r}");
    // the audit log never holds the secret, even with --log-args
    let log = std::fs::read_to_string(&audit).unwrap();
    assert!(!log.contains(secret));
    assert!(log.contains("\"tool\":\"getPet\"") && log.contains("\"status\":\"ok\""), "{log}");
    g.run.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn credential_kinds_inject_into_the_right_place() {
    let up = upstream().await;
    for (k, v) in [("TEST_MCP_K1", "key-value-111111"), ("TEST_MCP_U", "alice-user-22"), ("TEST_MCP_P", "p4ss-word-3333")] { setenv(k, v); }
    let url = format!("http:GET:http://{}/echo/{{id}}", up.addr);
    let gw = build(&[&format!("h={url}"), "--auth", "h=header:X-Api-Key:TEST_MCP_K1"]).await;
    let r = call(&gw, "h", json!({"id": 5, "q": "z"})).await;
    assert_eq!(last_header(&up, "x-api-key").as_deref(), Some("key-value-111111"));
    assert!(!r.output.contains("key-value-111111") && r.output.contains("/echo/5") && r.output.contains("q=z"), "{}", r.output);
    let gw = build(&[&format!("h={url}"), "--auth", "h=query:api_key:TEST_MCP_K1"]).await;
    let r = call(&gw, "h", json!({"id": 5})).await;
    assert!(up.seen.lock().unwrap().last().unwrap().uri.contains("api_key=key-value-111111"));
    assert!(!r.output.contains("key-value-111111"), "query credential must be redacted from output: {}", r.output);
    let gw = build(&[&format!("h={url}"), "--auth", "h=basic:TEST_MCP_U:TEST_MCP_P"]).await;
    let r = call(&gw, "h", json!({"id": 5})).await;
    use base64::Engine;
    let want = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("alice-user-22:p4ss-word-3333"));
    assert_eq!(last_header(&up, "authorization"), Some(want.clone()));
    assert!(!r.output.contains(&want["Basic ".len()..]) && !r.output.contains("p4ss-word-3333"), "base64 form must be redacted: {}", r.output);
}

#[tokio::test(flavor = "multi_thread")]
async fn credential_is_bound_to_its_host() {
    let up = upstream().await;
    setenv("TEST_MCP_BOUND", "bound-secret-9999");
    // the document is fetched from 127.0.0.1 but its servers[0] says localhost: refuse unless --base-url confirms it
    let mut s = spec(up.addr); s["servers"][0]["url"] = json!(format!("http://localhost:{}", up.addr.port()));
    let path = std::env::temp_dir().join("unicomm-mcp-host-spec.json");
    std::fs::write(&path, s.to_string()).unwrap();
    let e = build_err(&[&format!("api=openapi:{}", path.display()), "--auth", "api=bearer:TEST_MCP_BOUND"]).await;
    assert!(e.contains("--base-url"), "{e}");
    // same, with the document served by URL: servers[0] is another host than the one the credential is bound to
    let e = build_err(&[&format!("api=openapi:http://{}/openapi-other.json", up.addr), "--auth", "api=bearer:TEST_MCP_BOUND"]).await;
    assert!(e.contains("credential is bound to") && e.contains("--base-url"), "{e}");
    let e = build_err(&[&format!("api=http:GET:http://{}/x", up.addr), "--auth", "nope=bearer:TEST_MCP_BOUND"]).await;
    assert!(e.contains("no source is named"), "{e}");
    // and Credential::inject refuses a different host outright
    let spec = mcp::auth::parse_spec("bearer:TEST_MCP_BOUND").unwrap();
    let http = mcp::http::HttpClient { policy: unicomm_core::Policy::Hybrid, cacert: None, mtls: None, timeout: std::time::Duration::from_secs(5) };
    let c = mcp::auth::Credential::resolve(&spec, "api.example.com", &http).unwrap();
    assert!(c.inject("api.example.com").await.is_ok());
    let e = c.inject("evil.example.net").await.unwrap_err().to_string();
    assert!(e.contains("bound to host") && !e.contains("bound-secret-9999"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn literal_secrets_are_refused() {
    use mcp::auth::{check_no_literal_secrets, parse_auth_flag, parse_ref};
    for bad in ["bearer:sk-live-abcdef0123456789", "bearer:ghp_AbCdEf0123456789", "header:X-Key:abc123def456", "basic:alice:hunter2", "oauth2-cc:https://i.example/token:cid:csecret"] {
        let e = format!("api={bad}");
        let err = parse_auth_flag(&e).err().unwrap_or_else(|| panic!("{bad} must be refused")).to_string();
        let lit = bad.rsplit(':').next().unwrap();
        assert!(!err.contains(lit), "the error must not echo the operand: {err}");
    }
    assert!(parse_auth_flag("api=bearer:GITHUB_TOKEN").is_ok());
    assert!(parse_auth_flag("api=bearer:$GITHUB_TOKEN").is_ok());
    assert!(parse_auth_flag("api=bearer:env:github_token").is_ok());
    assert!(parse_auth_flag("api=sec:github/token").is_ok());
    assert!(parse_auth_flag("api=basic:sec:my-user:sec:my-pass").is_ok());
    assert!(parse_auth_flag("api=oauth2-cc:https://idp.example:8443/oauth/token:CID:CSEC:read").is_ok());
    assert!(parse_ref("my-literal-token").is_err());
    // an uppercase literal that is not an env var fails closed without echoing it
    let e = mcp::auth::resolve_ref(&parse_ref("ABCDEFGHJKLMNPQRSTUV1234567890").unwrap()).unwrap_err().to_string();
    assert!(!e.contains("ABCDEFGHJKLMNPQRSTUV"), "{e}");
    // config files
    let ok = json!({"mcpServers": {"gh": {"url": "https://x/mcp", "headers": {"Authorization": "Bearer ${GITHUB_TOKEN}"}, "env": {"GITHUB_TOKEN": "env:GITHUB_TOKEN"}}}});
    check_no_literal_secrets(&ok, "mcp.json").unwrap();
    let bad = json!({"mcpServers": {"gh": {"url": "https://x/mcp", "headers": {"Authorization": "Bearer ghp_literal0123456789"}}}});
    let e = check_no_literal_secrets(&bad, "mcp.json").unwrap_err().to_string();
    assert!(e.contains("literal secret") && e.contains("Authorization") && !e.contains("ghp_literal"), "{e}");
    let bad2 = json!({"methods": {"a/B": {"http": {"headers": {"x-api-key": "0123456789abcdef"}}}}});
    assert!(check_no_literal_secrets(&bad2, "unicomm-grpc.json").is_err());
    // end to end through --mcp-config
    let p = std::env::temp_dir().join("unicomm-mcp-literal.json");
    std::fs::write(&p, serde_json::to_string(&bad).unwrap()).unwrap();
    let e = build_err(&["--mcp-config", &p.to_string_lossy()]).await;
    assert!(e.contains("literal secret") && !e.contains("ghp_literal"), "{e}");
    // an unset variable is named
    let e = build_err(&["http:GET:http://127.0.0.1:1/x", "--auth", "http_get_127_0_0_1_x=bearer:TEST_MCP_NOT_SET_ANYWHERE"]).await;
    assert!(e.contains("TEST_MCP_NOT_SET_ANYWHERE") && e.contains("not set"), "{e}");
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn sec_references_resolve_through_the_sec_cli() {
    let up = upstream().await;
    let dir = std::env::temp_dir().join(format!("unicomm-mcp-fakesec-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let bin = dir.join("sec");
    // a fake sec: `sec get NAME --out FILE` writes a value to FILE
    std::fs::write(&bin, "#!/bin/sh\nif [ \"$1\" = get ] && [ \"$2\" = MY_SEC_NAME ]; then printf 'from-sec-vault-7777' > \"$4\"; exit 0; fi\nexit 3\n").unwrap();
    { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).unwrap(); }
    setenv("UNICOMM_SEC_BIN", &bin.to_string_lossy());
    let gw = build(&[&format!("h=http:GET:http://{}/e", up.addr), "--auth", "h=sec:MY_SEC_NAME"]).await;
    let r = call(&gw, "h", json!({})).await;
    assert_eq!(last_header(&up, "authorization").as_deref(), Some("Bearer from-sec-vault-7777"));
    assert!(!r.output.contains("from-sec-vault-7777"), "{}", r.output);
    let e = build_err(&[&format!("h=http:GET:http://{}/e", up.addr), "--auth", "h=sec:UNKNOWN_NAME"]).await;
    assert!(e.contains("sec could not provide"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn oauth2_client_credentials_cached_and_refreshed() {
    let up = upstream().await;
    setenv("TEST_MCP_CID", "client-id-abc"); setenv("TEST_MCP_CSEC", "client-secret-xyz");
    let owned = vec![format!("api=http:GET:http://{}/res", up.addr), "--auth".to_string(), format!("api=oauth2-cc:http://{}/token:TEST_MCP_CID:TEST_MCP_CSEC:read", up.addr)];
    let refs: Vec<&str> = owned.iter().map(|s| s.as_str()).collect();
    let gw = build(&refs).await;
    let r1 = call(&gw, "api", json!({})).await;
    assert!(!r1.is_error, "{}", r1.output);
    assert_eq!(last_header(&up, "authorization").as_deref(), Some("Bearer oauth-access-token-1"));
    let _ = call(&gw, "api", json!({})).await;
    assert_eq!(up.token_fetches.load(Ordering::SeqCst), 1, "second call must use the cached token");
    // the token request carried the scope and Basic client credentials; neither the token nor the client secret reach the model
    let tok_req = up.seen.lock().unwrap().iter().find(|r| r.uri == "/token").cloned().unwrap();
    assert!(tok_req.body.contains("scope=read"), "{}", tok_req.body);
    assert!(!r1.output.contains("oauth-access-token-1") && !r1.output.contains("client-secret-xyz"), "{}", r1.output);
    // short-lived token: refreshed before it expires
    up.token_ttl.store(2, Ordering::SeqCst);
    up.token_fetches.store(0, Ordering::SeqCst);
    let gw = build(&refs).await;
    let _ = call(&gw, "api", json!({})).await;
    let _ = call(&gw, "api", json!({})).await;
    assert_eq!(up.token_fetches.load(Ordering::SeqCst), 1);
    tokio::time::sleep(std::time::Duration::from_millis(1300)).await; // ttl 2s, dropped 1s early
    let _ = call(&gw, "api", json!({})).await;
    assert_eq!(up.token_fetches.load(Ordering::SeqCst), 2, "token must be refreshed before expiry");
    assert_eq!(last_header(&up, "authorization").as_deref(), Some("Bearer oauth-access-token-2"));
}

#[tokio::test(flavor = "multi_thread")]
async fn grpc_credentials_travel_as_metadata() {
    // an in-process gRPC server that records the authorization metadata it saw
    let seen: Arc<Mutex<Vec<String>>> = Default::default();
    let s2 = seen.clone();
    let server = GrpcServer::builder().descriptor_set(grpc_server::ECHO_DESC).with_reflection().unary("unicomm.demo.Echo/Say", move |ctx, _b| { let s2 = s2.clone(); async move { s2.lock().unwrap().push(ctx.metadata_str("authorization").unwrap_or("").to_string()); Ok(Bytes::new()) } }).build().unwrap();
    let r = grpc_server::start(server, ListenOpts { listen: "127.0.0.1:0".into(), tls: false, ..Default::default() }).await.unwrap();
    setenv("TEST_MCP_GRPC_TOK", "grpc-token-5555");
    let t = r.addr.to_string();
    let gw = build(&["--plaintext", "--allow-write", &format!("g={t}"), "--auth", "g=bearer:TEST_MCP_GRPC_TOK"]).await;
    let res = call(&gw, "unicomm_demo_Echo_Say", json!({"text": "a"})).await;
    assert!(!res.is_error, "{}", res.output);
    assert_eq!(seen.lock().unwrap().last().map(|s| s.as_str()), Some("Bearer grpc-token-5555"));
    assert_eq!(gw.find("unicomm_demo_Echo_Say").unwrap().auth.as_deref(), Some("bearer"));
}

#[tokio::test(flavor = "multi_thread")]
async fn endpoint_access_control() {
    let (_srv, target) = echo_server().await;
    setenv("TEST_MCP_ENDPOINT_TOK", "endpoint-token-aaaa1111");
    let g = start(&["--plaintext", "--allow-write", "--require-token", "TEST_MCP_ENDPOINT_TOK", "--max-request-bytes", "4096", &target]).await;
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}).to_string();
    let (st, h, _) = post(g.addr(), &[], &init).await;
    assert_eq!(st, 401);
    assert!(hdr(&h, "www-authenticate").is_some());
    let (st, _, _) = post(g.addr(), &[("authorization", "Bearer wrong-token")], &init).await;
    assert_eq!(st, 401);
    let (st, _, _) = post(g.addr(), &[("authorization", "Bearer endpoint-token-aaaa1111")], &init).await;
    assert_eq!(st, 200);
    // DNS rebinding: a loopback listener only answers loopback Host names; a foreign Origin is refused
    let (st, _, _) = http_raw(tokio::net::TcpStream::connect(g.addr()).await.unwrap(), "/mcp", &[("host", "evil.example"), ("authorization", "Bearer endpoint-token-aaaa1111")], &init).await;
    assert_eq!(st, 403);
    let (st, _, _) = post(g.addr(), &[("origin", "http://evil.example"), ("authorization", "Bearer endpoint-token-aaaa1111")], &init).await;
    assert_eq!(st, 403);
    // oversized body
    let big = "x".repeat(10_000);
    let (st, _, _) = post(g.addr(), &[("authorization", "Bearer endpoint-token-aaaa1111")], &big).await;
    assert_eq!(st, 413);
    // only /mcp
    let (st, _, _) = http_raw(tokio::net::TcpStream::connect(g.addr()).await.unwrap(), "/other", &[], "{}").await;
    assert_eq!(st, 404);
    g.run.stop().await;
    // a non-loopback bind without a token is refused
    let sa = mcp::parse_serve(&["--listen", "0.0.0.0:0", "--plaintext", &target]).unwrap();
    let so = sa.serve_opts().unwrap();
    let gw = mcp::build(&sa.opts).await.unwrap();
    let ac = Arc::new(serve::AccessControl::load(&so).unwrap());
    let audit = serve::Audit::new(None, false).unwrap();
    let h = Arc::new(serve::make_handler(&gw.toolkit, &gw.entries, ac.clone(), audit.clone(), &so));
    let e = serve::listen(h, ac, audit, &so).await.err().unwrap().to_string();
    assert!(e.contains("--require-token"), "{e}");
    // a literal token is refused
    let e = format!("{:#}", serve::AccessControl::load(&mcp::parse_serve(&["--require-token", "my-literal-token", &target]).unwrap().serve_opts().unwrap()).err().unwrap());
    assert!(!e.contains("my-literal-token"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn rate_limit_per_token() {
    let (_srv, target) = echo_server().await;
    let g = start(&["--plaintext", "--rate-limit", "3", &target]).await;
    let init = json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}).to_string();
    let mut codes = vec![];
    for _ in 0..5 { codes.push(post(g.addr(), &[], &init).await.0); }
    assert_eq!(codes, vec![200, 200, 200, 429, 429]);
    g.run.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn per_token_allowlists() {
    let (_srv, target) = echo_server().await;
    setenv("TEST_MCP_ALICE", "alice-token-1111aaaa"); setenv("TEST_MCP_BOB", "bob-token-2222bbbb");
    let pf = std::env::temp_dir().join("unicomm-mcp-policy.json");
    std::fs::write(&pf, json!({"tokens": {"alice": {"token": "env:TEST_MCP_ALICE", "allow": ["list_services", "describe"]}, "bob": {"token": "env:TEST_MCP_BOB", "allow": ["unicomm_demo_*"], "deny": ["*_Repeat"]}}}).to_string()).unwrap();
    let audit = std::env::temp_dir().join("unicomm-mcp-policy-audit.log");
    let _ = std::fs::remove_file(&audit);
    let g = start(&["--plaintext", "--allow-write", "--policy-file", &pf.to_string_lossy(), "--audit-log", &audit.to_string_lossy(), &target]).await;
    let (st, _, _) = post(g.addr(), &[], "{}").await;
    assert_eq!(st, 401, "with a policy file every caller needs a token");
    let mut a = Sess::open(g.addr(), Some("alice-token-1111aaaa")).await;
    assert_eq!(names(&a.tools().await), vec!["list_services", "describe"]);
    let r = a.call("unicomm_demo_Echo_Say", json!({"text": "x"})).await;
    assert!(r["error"].is_object() || r["result"]["isError"] == true, "{r}");
    let mut b = Sess::open(g.addr(), Some("bob-token-2222bbbb")).await;
    let n = names(&b.tools().await);
    assert!(n.contains(&"unicomm_demo_Echo_Say".to_string()) && !n.contains(&"unicomm_demo_Echo_Repeat".to_string()) && !n.contains(&"list_services".to_string()), "{n:?}");
    let r = b.call("unicomm_demo_Echo_Say", json!({"text": "bob"})).await;
    assert!(text_of(&r).contains("bob"));
    // audit: tool, caller id, status; no arguments by default; no token value
    let log = std::fs::read_to_string(&audit).unwrap();
    assert!(log.contains("\"caller\":\"bob\"") && log.contains("\"tool\":\"unicomm_demo_Echo_Say\"") && log.contains("\"status\":\"ok\""), "{log}");
    assert!(!log.contains("\"args\"") && !log.contains("bob-token-2222bbbb"), "{log}");
    g.run.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn log_args_is_opt_in_and_redacted() {
    let up = upstream().await;
    setenv("TEST_MCP_LOGARG", "logarg-secret-8888");
    let audit = std::env::temp_dir().join("unicomm-mcp-logargs.log");
    let _ = std::fs::remove_file(&audit);
    let g = start(&[&format!("h=http:GET:http://{}/e", up.addr), "--auth", "h=bearer:TEST_MCP_LOGARG", "--audit-log", &audit.to_string_lossy(), "--log-args"]).await;
    let mut s = Sess::open(g.addr(), None).await;
    let _ = s.call("h", json!({"note": "contains logarg-secret-8888 inline"})).await;
    let log = std::fs::read_to_string(&audit).unwrap();
    assert!(log.contains("\"event\":\"tool_args\"") && log.contains("[REDACTED]") && !log.contains("logarg-secret-8888"), "{log}");
    g.run.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn pq_tls_listener_negotiates_x25519mlkem768() {
    let (_srv, target) = echo_server().await;
    let dir = std::env::temp_dir().join(format!("unicomm-mcp-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
    std::fs::write(&cert, ck.cert.pem()).unwrap(); std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    let g = start(&["--plaintext", "--allow-write", "--tls", "--cert", &cert.to_string_lossy(), "--key", &key.to_string_lossy(), &target]).await;
    assert!(g.url().starts_with("https://"));
    let cfg = unicomm_core::client_tls_auth(unicomm_core::Kx::Prefer, Some(&cert.to_string_lossy()), false, &[b"http/1.1"], None).unwrap();
    let tcp = tokio::net::TcpStream::connect(g.addr()).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(cfg).connect("localhost".try_into().unwrap(), tcp).await.unwrap();
    let group = format!("{:?}", tls.get_ref().1.negotiated_key_exchange_group().unwrap().name());
    assert!(group.contains("MLKEM768"), "MCP endpoint must negotiate the hybrid group, got {group}");
    // toolnexus (reqwest, rmcp) is linked in the same process: the handler still answers over this PQ connection
    let (st, _, b) = http_raw(tls, "/mcp", &[], &json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}).to_string()).await;
    assert_eq!(st, 200, "{b}");
    g.run.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_policy_is_enforced_and_reported() {
    let dir = std::env::temp_dir().join(format!("unicomm-mcp-up-tls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
    std::fs::write(&cert, ck.cert.pem()).unwrap(); std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    let pq = tls_upstream(unicomm_core::Kx::Prefer, &cert, &key).await;
    let classical = tls_upstream(unicomm_core::Kx::Classical, &cert, &key).await;
    let c = cert.to_string_lossy().to_string();
    // pq-required against a hybrid upstream: works, and the group is reported in _meta.keyExchange
    let gw = build(&[&format!("u=http:GET:https://localhost:{}/x", pq.port()), "--policy", "pq-required", "--cacert", &c]).await;
    let r = call(&gw, "u", json!({})).await;
    assert!(!r.is_error, "{}", r.output);
    let kx = r.meta.as_ref().unwrap()["keyExchange"].as_str().unwrap().to_string();
    assert!(kx.contains("MLKEM768"), "{kx}");
    assert_eq!(r.meta.as_ref().unwrap()["upstream"]["postQuantum"], true);
    // pq-required against a classical-only upstream: fails closed (a tool error, nothing downgraded)
    let gw = build(&[&format!("u=http:GET:https://localhost:{}/x", classical.port()), "--policy", "pq-required", "--cacert", &c]).await;
    let r = call(&gw, "u", json!({})).await;
    assert!(r.is_error, "{}", r.output);
    // hybrid falls back and says so
    let gw = build(&[&format!("u=http:GET:https://localhost:{}/x", classical.port()), "--policy", "hybrid", "--cacert", &c]).await;
    let r = call(&gw, "u", json!({})).await;
    assert!(!r.is_error, "{}", r.output);
    assert_eq!(r.meta.as_ref().unwrap()["upstream"]["postQuantum"], false);
    // plaintext http:// is refused under pq-required
    let up = upstream().await;
    let gw = build(&[&format!("u=http:GET:http://{}/x", up.addr), "--policy", "pq-required"]).await;
    let r = call(&gw, "u", json!({})).await;
    assert!(r.is_error && r.output.contains("refused by policy"), "{}", r.output);
}

#[tokio::test(flavor = "multi_thread")]
async fn pulled_schema_config_with_grpc_and_http_backends() {
    let (_srv, target) = echo_server().await;
    let dir = std::env::temp_dir().join(format!("unicomm-mcp-cfg-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("echo.desc"), grpc_server::ECHO_DESC).unwrap();
    std::fs::write(dir.join("unicomm-grpc.json"), json!({"desc": "echo.desc", "backend": {"grpc": target}}).to_string()).unwrap();
    let gw = build(&["--plaintext", "--allow-write", &dir.to_string_lossy()]).await;
    let r = call(&gw, "unicomm_demo_Echo_Say", json!({"text": "cfg"})).await;
    assert!(r.output.contains("cfg"), "{}", r.output);
    // an http backend: the method is mapped to an HTTP call
    let up = upstream().await;
    let d2 = dir.join("http");
    std::fs::create_dir_all(&d2).unwrap();
    std::fs::write(d2.join("echo.desc"), grpc_server::ECHO_DESC).unwrap();
    std::fs::write(d2.join("unicomm-grpc.json"), json!({"desc": "echo.desc", "backend": {"http": format!("http://{}", up.addr)},
        "methods": {"unicomm.demo.Echo/Say": {"http": {"method": "POST", "url": "/say/{text}"}}}}).to_string()).unwrap();
    setenv("TEST_MCP_CFG_TOK", "cfg-http-token-1234");
    let gw = build(&["--allow-write", &format!("pulled={}", d2.display()), "--auth", "pulled=bearer:TEST_MCP_CFG_TOK"]).await;
    assert!(gw.find("unicomm_demo_Echo_Say").is_some() && gw.find("unicomm_demo_Echo_Repeat").is_none(), "only mapped methods are exposed");
    let r = call(&gw, "unicomm_demo_Echo_Say", json!({"text": "hi"})).await;
    assert!(r.output.contains("/say/hi"), "{}", r.output);
    assert_eq!(last_header(&up, "authorization").as_deref(), Some("Bearer cfg-http-token-1234"));
    // a config with a literal secret is rejected with a clear error
    std::fs::write(d2.join("unicomm-grpc.json"), json!({"desc": "echo.desc", "backend": {"http": "http://x"}, "methods": {"unicomm.demo.Echo/Say": {"http": {"url": "/s", "headers": {"Authorization": "Bearer abcdef123456"}}}}}).to_string()).unwrap();
    let e = build_err(&[&d2.to_string_lossy()]).await;
    assert!(e.contains("literal secret") && !e.contains("abcdef123456"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn mcp_config_reexports_other_mcp_servers_through_toolnexus() {
    // gateway A (gRPC) is the "other MCP server"; gateway B aggregates it through toolnexus's MCP client from an mcp.json
    let (_srv, target) = echo_server().await;
    let a = start(&["--plaintext", "--allow-write", &target]).await;
    let p = std::env::temp_dir().join("unicomm-mcp-agg.json");
    std::fs::write(&p, json!({"mcpServers": {"inner": {"url": a.url()}}}).to_string()).unwrap();
    let b = build(&["--mcp-config", &p.to_string_lossy(), "--allow-write"]).await;
    let n: Vec<String> = b.entries.iter().map(|e| e.tool.name.clone()).collect();
    let say = b.entries.iter().find(|e| e.tool.name.ends_with("unicomm_demo_Echo_Say")).unwrap_or_else(|| panic!("aggregated tool missing: {n:?}"));
    assert_eq!(say.kind, "mcp");
    let r = (say.tool.execute)(json!({"text": "agg"}), toolnexus::ToolContext::default()).await;
    assert!(r.output.contains("agg"), "{}", r.output);
    // without --allow-write the aggregated write tool is hidden (its annotations say it is not read-only)
    let b2 = build(&["--mcp-config", &p.to_string_lossy()]).await;
    assert!(!b2.entries.iter().find(|e| e.tool.name.ends_with("unicomm_demo_Echo_Say")).unwrap().enabled);
    a.run.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn config_snippets_and_cli() {
    let bin = env!("CARGO_BIN_EXE_unicomm");
    let o = std::process::Command::new(bin).args(["mcp", "config", "claude", "127.0.0.1:50051", "--auth", "127.0.0.1:50051=bearer:MY_TOKEN"]).output().unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&o.stderr)));
    assert_eq!(v["mcpServers"]["unicomm"]["command"], "unicomm");
    assert_eq!(v["mcpServers"]["unicomm"]["args"].as_array().unwrap()[..3], [json!("mcp"), json!("serve"), json!("--stdio")]);
    assert!(v["mcpServers"]["unicomm"]["env"]["MY_TOKEN"].as_str().unwrap().starts_with("<set"));
    let o = std::process::Command::new(bin).args(["mcp", "config", "vscode", "--listen", "127.0.0.1:8765", "--require-token", "MCP_TOKEN", "127.0.0.1:50051"]).output().unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["servers"]["unicomm"]["url"], "http://127.0.0.1:8765/mcp");
    assert!(v["servers"]["unicomm"]["headers"]["Authorization"].as_str().unwrap().contains("MCP_TOKEN"));
    let o = std::process::Command::new(bin).args(["mcp", "serve", "--auth", "x=bearer:sk-live-literal-0123"]).output().unwrap();
    assert!(!o.status.success());
    assert!(!String::from_utf8_lossy(&o.stderr).contains("sk-live-literal"));
    // list + call against a live echo server through the real binary
    let (_srv, target) = echo_server().await;
    let o = std::process::Command::new(bin).args(["mcp", "list", "--plaintext", "--json", &target]).output().unwrap();
    let v: Value = serde_json::from_slice(&o.stdout).unwrap_or_else(|_| panic!("{}", String::from_utf8_lossy(&o.stderr)));
    assert!(v.as_array().unwrap().iter().any(|t| t["name"] == "unicomm_demo_Echo_Say" && t["enabled"] == false && t["access"] == "write"));
    let o = std::process::Command::new(bin).args(["mcp", "call", "--plaintext", "--allow-write", &target, "unicomm_demo_Echo_Say", "{\"text\":\"cli\"}"]).output().unwrap();
    assert!(String::from_utf8_lossy(&o.stdout).contains("\"text\": \"cli\""), "{}", String::from_utf8_lossy(&o.stderr));
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_listener_also_serves_http2() {
    let (_srv, target) = echo_server().await;
    let dir = std::env::temp_dir().join(format!("unicomm-mcp-tls-h2-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let (cert, key) = (dir.join("c.pem"), dir.join("k.pem"));
    std::fs::write(&cert, ck.cert.pem()).unwrap(); std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
    let g = start(&["--plaintext", "--tls", "--cert", &cert.to_string_lossy(), "--key", &key.to_string_lossy(), &target]).await;
    let cfg = unicomm_core::client_tls_auth(unicomm_core::Kx::Prefer, Some(&cert.to_string_lossy()), false, &[b"h2"], None).unwrap();
    let tcp = tokio::net::TcpStream::connect(g.addr()).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(cfg).connect("localhost".try_into().unwrap(), tcp).await.unwrap();
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (mut s, c) = hyper::client::conn::http2::handshake(hyper_util::rt::TokioExecutor::new(), TokioIo::new(tls)).await.unwrap();
    tokio::spawn(async move { let _ = c.await; });
    let req = Request::post(format!("https://localhost:{}/mcp", g.addr().port())).header("content-type", "application/json").header("accept", "application/json, text/event-stream")
        .body(Full::new(Bytes::from(json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}).to_string()))).unwrap();
    let resp = s.send_request(req).await.unwrap();
    assert_eq!(resp.status().as_u16(), 200, "an h2 request has no Host header; :authority must be used");
    g.run.stop().await;
}

async fn tls_upstream_mtls(cert: &std::path::Path, key: &std::path::Path, client_ca: &std::path::Path) -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let acc = tokio_rustls::TlsAcceptor::from(Arc::new(unicomm_core::server::server_config_mtls(unicomm_core::Kx::Prefer, &[b"http/1.1"], Some((&cert.to_string_lossy(), &key.to_string_lossy())), Some(&client_ca.to_string_lossy())).unwrap()));
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let acc = acc.clone();
            tokio::spawn(async move {
                let Ok(tls) = acc.accept(s).await else { return };
                let svc = service_fn(|_req: Request<hyper::body::Incoming>| async { Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("{\"mtls\":\"ok\"}")))) });
                let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(tls), svc).await;
            });
        }
    });
    addr
}

#[tokio::test(flavor = "multi_thread")]
async fn mtls_is_per_source() {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
    let dir = std::env::temp_dir().join(format!("unicomm-mcp-mtls-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let srv = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
    let ca_kp = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(vec![]).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.distinguished_name.push(DnType::CommonName, "test client ca");
    let ca = ca_params.self_signed(&ca_kp).unwrap();
    let cl_kp = KeyPair::generate().unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_kp);
    let cl = CertificateParams::new(vec!["client.local".to_string()]).unwrap().signed_by(&cl_kp, &issuer).unwrap();
    let p = |n: &str| dir.join(n);
    std::fs::write(p("srv.pem"), srv.cert.pem()).unwrap(); std::fs::write(p("srv.key"), srv.signing_key.serialize_pem()).unwrap();
    std::fs::write(p("ca.pem"), ca.pem()).unwrap(); std::fs::write(p("client.pem"), cl.pem()).unwrap(); std::fs::write(p("client.key"), cl_kp.serialize_pem()).unwrap();
    let addr = tls_upstream_mtls(&p("srv.pem"), &p("srv.key"), &p("ca.pem")).await;
    let s = |n: &str| p(n).to_string_lossy().to_string();
    let (with, without) = (format!("m=http:GET:https://localhost:{}/x", addr.port()), format!("n=http:GET:https://localhost:{}/y", addr.port()));
    let gw = build(&[&with, &without, "--cacert", &s("srv.pem"), "--auth", &format!("m=mtls:{}:{}", s("client.pem"), s("client.key"))]).await;
    let r = call(&gw, "m", json!({})).await;
    assert!(!r.is_error && r.output.contains("mtls"), "{}", r.output);
    // the client certificate belongs to source m only: source n, in the same gateway, presents none and is refused
    let r = call(&gw, "n", json!({})).await;
    assert!(r.is_error, "a client certificate must not leak to another source: {}", r.output);
    // a missing file is a start-up error
    let e = build_err(&[&with, "--cacert", &s("srv.pem"), "--auth", &format!("m=mtls:{}:{}", s("nope.pem"), s("client.key"))]).await;
    assert!(e.contains("not found"), "{e}");
}

#[tokio::test(flavor = "multi_thread")]
async fn config_file_references_are_resolved_not_just_checked() {
    let (_srv, target) = echo_server().await;
    // an mcp.json header "Bearer $VAR": toolnexus only expands its own syntax, so the gateway resolves it. Gateway A demands the token.
    setenv("TEST_MCP_AGG_TOK", "agg-token-777777");
    let a = start(&["--plaintext", "--allow-write", "--require-token", "TEST_MCP_AGG_TOK", &target]).await;
    let p = std::env::temp_dir().join("unicomm-mcp-agg-auth.json");
    std::fs::write(&p, json!({"mcpServers": {"inner": {"url": a.url(), "headers": {"Authorization": "Bearer $TEST_MCP_AGG_TOK"}}}}).to_string()).unwrap();
    let b = build(&["--mcp-config", &p.to_string_lossy(), "--allow-write"]).await;
    assert!(b.entries.iter().any(|e| e.tool.name.ends_with("unicomm_demo_Echo_Say")), "the reference must have been resolved to the token: {:?}", b.entries.iter().map(|e| e.tool.name.clone()).collect::<Vec<_>>());
    std::fs::write(&p, json!({"mcpServers": {"inner": {"url": a.url(), "headers": {"Authorization": "Bearer $TEST_MCP_UNSET_VAR_XYZ"}}}}).to_string()).unwrap();
    let e = build_err(&["--mcp-config", &p.to_string_lossy()]).await;
    assert!(e.contains("TEST_MCP_UNSET_VAR_XYZ"), "{e}");
    a.run.stop().await;
    // unicomm-grpc.json: a header value "$VAR" is resolved before it is sent
    let up = upstream().await;
    setenv("TEST_MCP_CFG_KEY", "cfg-key-424242");
    let dir = std::env::temp_dir().join(format!("unicomm-mcp-cfgref-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("echo.desc"), grpc_server::ECHO_DESC).unwrap();
    std::fs::write(dir.join("unicomm-grpc.json"), json!({"desc": "echo.desc", "backend": {"http": format!("http://{}", up.addr)},
        "methods": {"unicomm.demo.Echo/Say": {"http": {"method": "POST", "url": "/say", "headers": {"x-api-key": "$TEST_MCP_CFG_KEY"}}}}}).to_string()).unwrap();
    let gw = build(&["--allow-write", &dir.to_string_lossy()]).await;
    let r = call(&gw, "unicomm_demo_Echo_Say", json!({"text": "k"})).await;
    assert_eq!(last_header(&up, "x-api-key").as_deref(), Some("cfg-key-424242"));
    assert!(!r.output.contains("cfg-key-424242"), "{}", r.output);
}

#[tokio::test(flavor = "multi_thread")]
async fn upstream_key_exchange_is_in_the_audit_log() {
    let (_srv, target) = echo_server().await;
    let audit = std::env::temp_dir().join("unicomm-mcp-kx-audit.log");
    let _ = std::fs::remove_file(&audit);
    let g = start(&["--plaintext", "--allow-write", "--policy", "hybrid", "--audit-log", &audit.to_string_lossy(), &target]).await;
    let mut s = Sess::open(g.addr(), None).await;
    let _ = s.call("unicomm_demo_Echo_Say", json!({"text": "k"})).await;
    let log = std::fs::read_to_string(&audit).unwrap();
    assert!(log.contains("\"event\":\"upstream\"") && log.contains("\"tool\":\"unicomm_demo_Echo_Say\"") && log.contains("\"postQuantum\":false") && log.contains("\"policy\":\"hybrid\""), "{log}");
    g.run.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn stdio_refuses_endpoint_token_flags() {
    let o = std::process::Command::new(env!("CARGO_BIN_EXE_unicomm")).args(["mcp", "serve", "--stdio", "--require-token", "SOME_TOKEN", "http:GET:http://127.0.0.1:1/x"]).output().unwrap();
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("--listen"), "{}", String::from_utf8_lossy(&o.stderr));
}
