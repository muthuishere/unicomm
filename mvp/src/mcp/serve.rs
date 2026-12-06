//! Serving the gateway: toolnexus's MCP handler (streamable HTTP, 2026-07-28 and legacy wires) behind UniComm's own listener
//! (loopback by default, optional PQ TLS) with access control, plus a stdio bridge into the same handler.
use super::auth;
use super::redact::{redact, redact_json};
use super::tools::{glob_match, Entry};
use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use http_body_util::{combinators::BoxBody, BodyExt, Full};
use hyper::{body::Incoming, Request, Response, StatusCode};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{json, Value};
use std::{collections::HashMap, convert::Infallible, io::Write, net::SocketAddr, sync::{Arc, Mutex}, time::{Duration, Instant}};
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt};
use toolnexus::mcp_handler::{McpAuthFailure, McpDecision, McpHandler, McpHandlerConfig, McpIdentity, McpRequestContext, MCP_HANDLER_IMPLEMENTED_VERSIONS};
use toolnexus::Tool;

type Body = BoxBody<Bytes, Infallible>;

#[derive(Clone, Debug, Default)]
pub struct ServeOpts {
    pub listen: Option<String>,
    pub require_token: Option<String>,
    pub policy_file: Option<String>,
    pub tls: bool, pub cert: Option<String>, pub key: Option<String>,
    pub allow_origin: Vec<String>,
    /// requests per minute per caller (0 = unlimited)
    pub rate_limit: u32,
    pub max_request_bytes: usize,
    pub audit_log: Option<String>,
    pub log_args: bool,
    pub policy: Option<crate::Policy>,
}

// ---- callers and access control ----------------------------------------------------------------------------------

/// Who is calling: what `authenticate` yields and what `list_tools` / audit read back.
#[derive(Debug, Clone)]
pub struct Caller { pub id: String, pub allow: Option<Vec<String>>, pub deny: Vec<String> }

pub struct AccessControl { tokens: Vec<(String, Caller)>, pub required: bool }

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    let mut d = (a.len() ^ b.len()) as u8;
    for i in 0..a.len().max(b.len()) { d |= a.get(i).copied().unwrap_or(0) ^ b.get(i).copied().unwrap_or(0); }
    d == 0
}

impl AccessControl {
    pub fn open() -> Self { AccessControl { tokens: vec![], required: false } }
    pub fn load(so: &ServeOpts) -> Result<Self> {
        let mut tokens = vec![];
        if let Some(r) = &so.require_token {
            let v = auth::resolve_ref(&auth::parse_ref(r).map_err(|e| anyhow!("--require-token: {e}"))?)?;
            tokens.push((v, Caller { id: "default".into(), allow: None, deny: vec![] }));
        }
        if let Some(f) = &so.policy_file {
            let txt = std::fs::read_to_string(f).with_context(|| format!("read {f}"))?;
            let j: Value = serde_json::from_str(&txt).with_context(|| format!("parse {f}"))?;
            auth::check_no_literal_secrets(&j, f)?;
            let ts = j.get("tokens").and_then(|t| t.as_object()).ok_or_else(|| anyhow!("{f}: expected {{\"tokens\": {{ID: {{\"token\": \"env:NAME\", \"allow\": [..], \"deny\": [..]}}}}}}"))?;
            for (id, e) in ts {
                let r = e.get("token").or_else(|| e.get("env")).and_then(|t| t.as_str()).ok_or_else(|| anyhow!("{f}: token {id:?} needs \"token\": \"env:NAME\""))?;
                let v = auth::resolve_ref(&auth::parse_ref(r).map_err(|e| anyhow!("{f}: token {id:?}: {e}"))?)?;
                let list = |k: &str| e.get(k).and_then(|a| a.as_array()).map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>());
                tokens.push((v, Caller { id: id.clone(), allow: list("allow"), deny: list("deny").unwrap_or_default() }));
            }
        }
        let required = !tokens.is_empty();
        Ok(AccessControl { tokens, required })
    }
    pub fn identify(&self, authorization: &str) -> Option<Caller> {
        let t = authorization.strip_prefix("Bearer ").or_else(|| authorization.strip_prefix("bearer "))?.trim();
        let mut found = None;
        for (secret, c) in &self.tokens { if ct_eq(secret.as_bytes(), t.as_bytes()) && found.is_none() { found = Some(c.clone()); } }
        found
    }
}

impl Caller {
    pub fn sees(&self, name: &str) -> bool {
        if self.deny.iter().any(|p| glob_match(p, name)) { return false; }
        self.allow.as_ref().is_none_or(|a| a.iter().any(|p| glob_match(p, name)))
    }
}

// ---- audit -------------------------------------------------------------------------------------------------------

pub struct Audit { out: Mutex<Box<dyn Write + Send>>, pub log_args: bool }
impl Audit {
    pub fn new(path: Option<&str>, log_args: bool) -> Result<Arc<Audit>> {
        let out: Box<dyn Write + Send> = match path { Some(p) => Box::new(std::fs::OpenOptions::new().create(true).append(true).open(p).with_context(|| format!("open audit log {p}"))?), None => Box::new(std::io::stderr()) };
        Ok(Arc::new(Audit { out: Mutex::new(out), log_args }))
    }
    pub fn log(&self, mut v: Value) {
        v["ts"] = json!(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0));
        let line = redact(&redact_json(&v).to_string());
        if let Ok(mut o) = self.out.lock() { let _ = writeln!(o, "{line}"); let _ = o.flush(); }
    }
}

// ---- handler -----------------------------------------------------------------------------------------------------

pub fn make_handler(tk: &toolnexus::Toolkit, entries: &[Entry], ac: Arc<AccessControl>, audit: Arc<Audit>, so: &ServeOpts) -> McpHandler {
    let tools: Arc<Vec<Tool>> = Arc::new(entries.iter().filter(|e| e.enabled).map(|e| e.tool.clone()).collect());
    let (ac2, ac3) = (ac.clone(), ac.clone());
    let (a_call, a_before) = (audit.clone(), audit.clone());
    let log_args = so.log_args;
    if let Some(e) = entries.first() { let a = audit.clone(); e.kx.set(Some(Arc::new(move |tool, kx| a.log(json!({"event": "upstream", "tool": tool, "protocol": kx["protocol"], "keyExchange": kx["keyExchange"], "postQuantum": kx["postQuantum"], "policy": kx["policy"]}))))); }
    tk.mcp_handler(McpHandlerConfig {
        name: "unicomm-mcp".into(), title: "UniComm MCP gateway".into(), version: env!("CARGO_PKG_VERSION").into(),
        instructions: "Tools exposed by the UniComm MCP gateway. Credentials are held by the gateway and are never part of tool arguments.".into(),
        protocol_versions: MCP_HANDLER_IMPLEMENTED_VERSIONS.iter().map(|s| s.to_string()).collect(),
        max_body_bytes: if so.max_request_bytes == 0 { 1 << 20 } else { so.max_request_bytes },
        authenticate: Some(Arc::new(move |rc: Arc<McpRequestContext>| {
            let ac = ac2.clone();
            Box::pin(async move {
                if !ac.required { return Ok(Arc::new(Caller { id: "anonymous".into(), allow: None, deny: vec![] }) as McpIdentity); }
                ac.identify(rc.header("authorization")).map(|c| Arc::new(c) as McpIdentity).ok_or_else(|| -> McpAuthFailure { "invalid or missing bearer token".into() })
            })
        })),
        www_authenticate: Some(Arc::new(|_, _| "Bearer".into())),
        list_tools: Some(Arc::new(move |rc: Arc<McpRequestContext>| {
            let tools = tools.clone(); let _ = &ac3;
            Box::pin(async move {
                let caller = rc.identity_as::<Caller>().cloned();
                Ok(tools.iter().filter(|t| caller.as_ref().is_none_or(|c| c.sees(&t.name))).cloned().collect())
            })
        })),
        before_call: Some(Arc::new(move |rc: Arc<McpRequestContext>, tool: Tool, args: Value| {
            let audit = a_before.clone();
            Box::pin(async move {
                if log_args && audit.log_args {
                    let who = rc.identity_as::<Caller>().map(|c| c.id.clone()).unwrap_or_default();
                    audit.log(json!({"event": "tool_args", "tool": tool.name, "caller": who, "args": args}));
                }
                Ok(McpDecision::allow())
            })
        })),
        on_call: Some(Arc::new(move |ev| {
            let who = ev.identity_as::<Caller>().map(|c| c.id.clone()).unwrap_or_default();
            let denied = ev.decision.as_str() != "allow";
            a_call.log(json!({"event": "tool_call", "tool": ev.name, "caller": who, "status": if denied { "denied" } else if ev.is_error { "error" } else { "ok" }, "ms": ev.ms, "bytes": ev.result_bytes}));
        })),
        ..Default::default()
    })
}

// ---- stdio bridge ------------------------------------------------------------------------------------------------

/// Newline-delimited JSON-RPC on stdin/stdout, bridged into the same handler (toolnexus has no stdio server of its own).
/// Each message becomes an in-process POST; JSON and SSE replies are unwrapped to lines; 202 produces no output.
pub async fn stdio<R, W>(handler: Arc<McpHandler>, reader: R, writer: W) -> Result<()>
where R: tokio::io::AsyncBufRead + Unpin, W: AsyncWrite + Unpin + Send + 'static {
    let out = Arc::new(tokio::sync::Mutex::new(writer));
    let sess: Arc<Mutex<(Option<String>, Option<String>)>> = Arc::new(Mutex::new((None, None))); // (session id, protocol version)
    let mut lines = reader.lines();
    let mut tasks = tokio::task::JoinSet::new();
    while let Some(line) = lines.next_line().await? {
        let line = line.trim().to_string();
        if line.is_empty() { continue; }
        let is_call = serde_json::from_str::<Value>(&line).ok().and_then(|v| v.get("method").and_then(|m| m.as_str()).map(|m| m == "tools/call")).unwrap_or(false);
        let (h, out, sess) = (handler.clone(), out.clone(), sess.clone());
        let work = async move {
            let msgs = bridge_one(&h, &line, &sess).await;
            let mut w = out.lock().await;
            for m in msgs { let _ = w.write_all(redact(&m).as_bytes()).await; let _ = w.write_all(b"\n").await; }
            let _ = w.flush().await;
        };
        // lifecycle messages (initialize, notifications, list) are handled in order; only tool calls run concurrently
        if is_call { tasks.spawn(work); } else { work.await; }
    }
    while tasks.join_next().await.is_some() {}
    Ok(())
}

async fn bridge_one(h: &McpHandler, line: &str, sess: &Mutex<(Option<String>, Option<String>)>) -> Vec<String> {
    let parsed: Value = match serde_json::from_str(line) { Ok(v) => v, Err(_) => return vec![json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": "parse error"}}).to_string()] };
    let method = parsed.get("method").and_then(|m| m.as_str()).unwrap_or("").to_string();
    let id = parsed.get("id").cloned();
    let mut rb = Request::post("/mcp").header("content-type", "application/json").header("accept", "application/json, text/event-stream").header("host", "localhost");
    let meta_ver = parsed.pointer("/params/_meta/io.modelcontextprotocol~1protocolVersion").and_then(|v| v.as_str()).map(String::from);
    if let Some(v) = &meta_ver { rb = rb.header("mcp-protocol-version", v.as_str()); rb = rb.header("mcp-method", method.as_str()); if let Some(n) = parsed.pointer("/params/name").and_then(|n| n.as_str()) { rb = rb.header("mcp-name", n); } }
    else { let g = sess.lock().unwrap(); if let Some(s) = &g.0 { rb = rb.header("mcp-session-id", s.as_str()); } if let Some(v) = &g.1 { rb = rb.header("mcp-protocol-version", v.as_str()); } }
    let req = rb.body(Full::new(Bytes::from(line.to_string()))).unwrap();
    let resp = h.handle(req).await;
    let (parts, body) = resp.into_parts();
    let bytes = body.collect().await.map(|b| b.to_bytes()).unwrap_or_default();
    if let Some(s) = parts.headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) { sess.lock().unwrap().0 = Some(s.to_string()); }
    let text = String::from_utf8_lossy(&bytes).to_string();
    let ct = parts.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
    let mut out: Vec<String> = vec![];
    if ct.starts_with("text/event-stream") {
        for l in text.lines() { if let Some(d) = l.strip_prefix("data:") { let d = d.trim(); if !d.is_empty() { out.push(d.to_string()); } } }
    } else if !text.trim().is_empty() {
        match serde_json::from_str::<Value>(&text) { Ok(Value::Array(a)) => out.extend(a.iter().map(|v| v.to_string())), Ok(v) => out.push(v.to_string()), Err(_) => {} }
    }
    if method == "initialize" { if let Some(v) = out.first().and_then(|s| serde_json::from_str::<Value>(s).ok()).and_then(|v| v.pointer("/result/protocolVersion").and_then(|p| p.as_str()).map(String::from)) { sess.lock().unwrap().1 = Some(v); } }
    if out.is_empty() && parts.status.as_u16() >= 400 { if let Some(id) = id { out.push(json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32603, "message": format!("gateway: HTTP {}", parts.status.as_u16())}}).to_string()); } }
    out
}

// ---- listener ----------------------------------------------------------------------------------------------------

pub struct Running { pub addr: SocketAddr, pub tls: bool, cancel: tokio_util::sync::CancellationToken, join: tokio::task::JoinHandle<()> }
impl Running {
    pub fn url(&self) -> String { format!("{}://{}/mcp", if self.tls { "https" } else { "http" }, self.addr) }
    pub async fn stop(self) { self.cancel.cancel(); let _ = self.join.await; }
    pub async fn wait(self) { let _ = self.join.await; }
}

struct Shared { handler: Arc<McpHandler>, ac: Arc<AccessControl>, audit: Arc<Audit>, rate: u32, max_body: usize, allow_origin: Vec<String>, loopback_only: bool, bound: SocketAddr, limiter: Mutex<HashMap<String, (Instant, u32)>> }

fn reply(status: u16, msg: &str) -> Response<Body> {
    Response::builder().status(StatusCode::from_u16(status).unwrap()).header("content-type", "application/json")
        .body(Full::new(Bytes::from(json!({"error": msg}).to_string())).map_err(|n| match n {}).boxed()).unwrap()
}

fn host_only(h: &str) -> String { let h = h.trim(); if let Some(r) = h.strip_prefix('[') { return format!("[{}", r.split(']').next().unwrap_or("")) + "]"; } h.rsplit_once(':').filter(|(_, p)| p.chars().all(|c| c.is_ascii_digit())).map(|(a, _)| a).unwrap_or(h).to_ascii_lowercase() }
fn is_loopback_name(h: &str) -> bool { matches!(h, "localhost" | "127.0.0.1" | "[::1]") }

async fn route(st: Arc<Shared>, peer: SocketAddr, req: Request<Incoming>) -> Response<Body> {
    let path = req.uri().path().to_string();
    if path != "/mcp" && path != "/mcp/" { return reply(404, "not found: the MCP endpoint is /mcp"); }
    let hdr = |n: &str| req.headers().get(n).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
    // HTTP/2 carries the authority in :authority, not a Host header
    let host = { let h = hdr("host"); if h.is_empty() { req.uri().authority().map(|a| a.as_str().to_string()).unwrap_or_default() } else { h } };
    // DNS-rebinding protection: on a loopback listener the Host must be a loopback name (or explicitly allowed)
    if st.loopback_only {
        let hn = host_only(&host);
        let allowed_host = st.allow_origin.iter().any(|o| o.split("://").last().map(host_only).as_deref() == Some(hn.as_str()));
        if !is_loopback_name(&hn) && !allowed_host { return reply(403, "invalid Host header"); }
    }
    let origin = hdr("origin");
    if !origin.is_empty() {
        let same = origin.split("://").nth(1).map(|o| o.eq_ignore_ascii_case(&host)).unwrap_or(false);
        if !same && !st.allow_origin.iter().any(|o| o == &origin) { return reply(403, "Origin not allowed"); }
    }
    if let Some(cl) = req.headers().get("content-length").and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<usize>().ok()) { if cl > st.max_body { return reply(413, "request body too large"); } }
    if st.rate > 0 {
        let key = st.ac.identify(&hdr("authorization")).map(|c| format!("tok:{}", c.id)).unwrap_or_else(|| format!("ip:{}", peer.ip()));
        let mut g = st.limiter.lock().unwrap();
        let e = g.entry(key).or_insert((Instant::now(), 0));
        if e.0.elapsed() >= Duration::from_secs(60) { *e = (Instant::now(), 0); }
        e.1 += 1;
        if e.1 > st.rate { let wait = 60 - e.0.elapsed().as_secs().min(59); drop(g); let mut r = reply(429, "rate limit exceeded"); r.headers_mut().insert("retry-after", wait.to_string().parse().unwrap()); st.audit.log(json!({"event": "rate_limited", "peer": peer.ip().to_string()})); return r; }
    }
    st.handler.handle(req).await
}

pub async fn listen(handler: Arc<McpHandler>, ac: Arc<AccessControl>, audit: Arc<Audit>, so: &ServeOpts) -> Result<Running> {
    let addr_s = so.listen.as_deref().ok_or_else(|| anyhow!("no --listen address"))?;
    let l = tokio::net::TcpListener::bind(addr_s).await.with_context(|| format!("bind {addr_s}"))?;
    let bound = l.local_addr()?;
    if !bound.ip().is_loopback() && !ac.required { bail!("refusing to listen on non-loopback {bound} without --require-token (or a --policy-file with tokens)"); }
    let policy = so.policy.unwrap_or(crate::Policy::Hybrid);
    let tls_cfg = if so.tls {
        let ck = match (&so.cert, &so.key) { (Some(c), Some(k)) => Some((c.as_str(), k.as_str())), (None, None) => None, _ => bail!("--cert and --key go together") };
        Some(tokio_rustls::TlsAcceptor::from(Arc::new(crate::server::server_config_with(policy.kx(), &[b"h2", b"http/1.1"], ck)?)))
    } else { None };
    let st = Arc::new(Shared { handler, ac, audit, rate: so.rate_limit, max_body: if so.max_request_bytes == 0 { 1 << 20 } else { so.max_request_bytes }, allow_origin: so.allow_origin.clone(), loopback_only: bound.ip().is_loopback(), bound, limiter: Default::default() });
    let cancel = tokio_util::sync::CancellationToken::new();
    let c2 = cancel.clone();
    let tls = tls_cfg.is_some();
    let _ = st.bound;
    let join = tokio::spawn(async move {
        loop {
            let (tcp, peer) = tokio::select! { _ = c2.cancelled() => break, r = l.accept() => match r { Ok(x) => x, Err(_) => continue } };
            let (st, tls_cfg, c3) = (st.clone(), tls_cfg.clone(), c2.clone());
            tokio::spawn(async move {
                let svc = hyper::service::service_fn(move |req| { let st = st.clone(); async move { Ok::<_, Infallible>(route(st, peer, req).await) } });
                let b = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
                match tls_cfg {
                    Some(acc) => { if let Ok(s) = acc.accept(tcp).await { tokio::select! { _ = c3.cancelled() => {}, _ = b.serve_connection(TokioIo::new(s), svc) => {} } } }
                    None => { tokio::select! { _ = c3.cancelled() => {}, _ = b.serve_connection(TokioIo::new(tcp), svc) => {} } }
                }
            });
        }
    });
    Ok(Running { addr: bound, tls, cancel, join })
}
