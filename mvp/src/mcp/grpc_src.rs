//! gRPC upstreams as MCP tools: reflection, a .desc file, or a pulled schema directory / unicomm-grpc.json. Unary and
//! server-streaming methods become tools; client/bidi streaming methods are listed as not exposed.
use super::auth::Credential;
use super::http::HttpClient;
use super::schema;
use super::tools::{name_destructive, name_read_only, sanitize_name, Exec, Output, RawTool};
use crate::grpc::{schema as gschema, CallOptions, Client, Code};
use anyhow::{anyhow, bail, Context, Result};
use prost::Message;
use prost_reflect::{DescriptorPool, DynamicMessage, MethodDescriptor};
use serde_json::{json, Value};
use std::{collections::HashMap, sync::Arc, time::Duration};

/// Settings shared by every source.
#[derive(Clone)]
pub struct Common {
    pub policy: crate::Policy, pub cacert: Option<String>, pub plaintext: bool,
    pub call_timeout: Duration, pub max_messages: usize, pub max_result: usize, pub http: HttpClient,
}

/// How a gRPC method is served when a config maps it to an HTTP backend.
#[derive(Clone, Debug)]
pub struct HttpMap { pub method: String, pub url: String, pub headers: Vec<(String, String)>, pub body: Option<String> }

pub enum Backend { Grpc(String), Http { base: String, maps: HashMap<String, HttpMap> } }

struct Upstream { target: String, base: CallOptions, client: tokio::sync::Mutex<Option<Client>>, cred: Option<Arc<Credential>> }

impl Upstream {
    async fn opts(&self) -> Result<CallOptions> {
        let mut o = self.base.clone();
        if let Some(c) = &self.cred {
            let host = super::http::split_host_port(&self.target)?.0;
            let inj = c.inject(&host).await?;
            for (k, v) in inj.metadata.into_iter().chain(inj.headers) { o.metadata.push((k.to_ascii_lowercase(), v)); }
        }
        Ok(o)
    }
    async fn client(&self, o: &CallOptions) -> Result<Client> {
        let mut g = self.client.lock().await;
        if let Some(c) = g.as_ref() { return Ok(c.clone()); }
        let c = Client::connect(&self.target, o).await?;
        *g = Some(c.clone());
        Ok(c)
    }
    async fn reset(&self) { *self.client.lock().await = None; }
}

pub fn call_options(c: &Common) -> CallOptions {
    CallOptions { policy: c.policy, cacert: c.cacert.clone(), plaintext: c.plaintext, timeout: Some(c.call_timeout), ..Default::default() }
}

/// Descriptor pool through reflection on `target` (every non-reflection service).
pub async fn pool_from_reflection(target: &str, c: &Common, cred: Option<&Arc<Credential>>) -> Result<DescriptorPool> {
    let up = Upstream { target: target.into(), base: call_options(c), client: Default::default(), cred: cred.cloned() };
    let o = up.opts().await?;
    let client = up.client(&o).await.with_context(|| format!("connect {target}"))?;
    let mut r = gschema::Reflection::open(&client, &o).await.with_context(|| format!("reflection on {target} (does the server enable it? try --desc FILE)"))?;
    let svcs = r.list_services().await?;
    drop(r);
    let svcs: Vec<String> = svcs.into_iter().filter(|s| !s.starts_with("grpc.reflection.")).collect();
    let syms: Vec<&str> = svcs.iter().map(|s| s.as_str()).collect();
    gschema::pool_from_reflection(&client, &o, &syms).await
}

fn status_text(s: &crate::grpc::Status) -> String { format!("gRPC {}: {}", s.code.name(), s.message) }

/// Builds the tools for every unary / server-streaming method in `pool`.
pub fn tools(label: &str, pool: &DescriptorPool, backend: Backend, c: &Common, cred: Option<Arc<Credential>>) -> Result<Vec<RawTool>> {
    let (target, maps) = match &backend { Backend::Grpc(t) => (t.clone(), None), Backend::Http { base, maps } => (base.clone(), Some(maps.clone())) };
    let up = Arc::new(Upstream { target: target.clone(), base: call_options(c), client: Default::default(), cred: cred.clone() });
    let http = c.http.clone();
    let mut out = vec![];
    for svc in pool.services() {
        if svc.full_name().starts_with("grpc.reflection.") { continue; }
        for m in svc.methods() {
            if m.is_client_streaming() { continue; }
            let stream = m.is_server_streaming();
            let name = sanitize_name(&format!("{}_{}", svc.full_name().replace('.', "_"), m.name()));
            let path = format!("/{}/{}", svc.full_name(), m.name());
            let mut desc = schema::method_comment(&m).unwrap_or_else(|| format!("gRPC {}{}", path.trim_start_matches('/'), if stream { " (server-streaming; messages are collected)" } else { "" }));
            if stream && !desc.contains("server-streaming") { desc.push_str(" (server-streaming; messages are collected)"); }
            let detail = format!("{}\n\n{}\n{}", gschema::describe_service(&svc), gschema::describe_message(&m.input()), gschema::describe_message(&m.output()));
            let key = format!("{}/{}", svc.full_name(), m.name());
            let exec: Exec = match &maps {
                None => grpc_exec(up.clone(), m.clone(), path, stream, c.max_messages),
                Some(maps) => match maps.get(&key) { Some(map) => http_exec(map.clone(), base_of(&target), m.clone(), http.clone(), cred.clone(), c.max_result), None => continue },
            };
            out.push(RawTool { name, description: desc, schema: schema::message_schema(&m.input()), kind: if stream { "grpc-server-stream" } else { "grpc-unary" },
                read_only: name_read_only(m.name()), destructive: name_destructive(m.name()), idempotent: name_read_only(m.name()),
                source: label.into(), auth: cred.as_ref().map(|c| c.kind.to_string()), detail, example: Some(schema::example(&m.input())), exec });
        }
    }
    Ok(out)
}
fn base_of(s: &str) -> String { s.trim_end_matches('/').to_string() }

/// Methods that are in the pool but not exposed (client / bidi streaming), for `list`.
pub fn skipped(pool: &DescriptorPool) -> Vec<String> {
    pool.services().filter(|s| !s.full_name().starts_with("grpc.reflection.")).flat_map(|s| s.methods().filter(|m| m.is_client_streaming()).map(|m| format!("{}/{}", s.full_name(), m.name())).collect::<Vec<_>>()).collect()
}

fn grpc_exec(up: Arc<Upstream>, m: MethodDescriptor, path: String, stream: bool, max_messages: usize) -> Exec {
    Arc::new(move |args: Value| {
        let (up, m, path) = (up.clone(), m.clone(), path.clone());
        Box::pin(async move {
            let req = match DynamicMessage::deserialize(m.input(), args) { Ok(d) => d, Err(e) => return Output::err(format!("invalid arguments for {}: {e}", m.input().full_name()), None) };
            let bytes = req.encode_to_vec();
            let mut last: Option<anyhow::Error> = None;
            for attempt in 0..2 {
                let o = match up.opts().await { Ok(o) => o, Err(e) => return Output::err(format!("{e:#}"), None) };
                let client = match up.client(&o).await { Ok(c) => c, Err(e) => return Output::err(format!("{e:#}"), None) };
                let kx = { let i = client.conn_info(); Some(json!({"protocol": i.protocol, "keyExchange": i.key_exchange, "postQuantum": i.post_quantum, "policy": i.policy.name()})) };
                let r = if stream { collect(&client, &path, &bytes, &o, &m, max_messages).await } else { unary(&client, &path, &bytes, &o, &m).await };
                match r {
                    Ok(text) => return Output::ok(text, kx),
                    Err(Fail::Status(s)) if s.code == Code::Unavailable && attempt == 0 => { up.reset().await; last = Some(anyhow!(status_text(&s))); }
                    Err(Fail::Status(s)) => return Output::err(status_text(&s), kx),
                    Err(Fail::Other(e)) => return Output::err(format!("{e:#}"), kx),
                }
            }
            Output::err(format!("{:#}", last.unwrap_or_else(|| anyhow!("call failed"))), None)
        })
    })
}

enum Fail { Status(crate::grpc::Status), Other(anyhow::Error) }
impl From<crate::grpc::Status> for Fail { fn from(s: crate::grpc::Status) -> Self { Fail::Status(s) } }
impl From<anyhow::Error> for Fail { fn from(e: anyhow::Error) -> Self { Fail::Other(e) } }

fn to_json(m: &MethodDescriptor, b: &[u8]) -> Result<Value> {
    let d = DynamicMessage::decode(m.output(), b).context("decode response")?;
    Ok(serde_json::to_value(&d)?)
}
async fn unary(client: &Client, path: &str, req: &[u8], o: &CallOptions, m: &MethodDescriptor) -> Result<String, Fail> {
    let b = client.unary(path, req, o).await?;
    Ok(serde_json::to_string_pretty(&to_json(m, &b)?).map_err(anyhow::Error::from)?)
}
async fn collect(client: &Client, path: &str, req: &[u8], o: &CallOptions, m: &MethodDescriptor, max: usize) -> Result<String, Fail> {
    let mut call = client.call(path, o).await?;
    call.send(req).await?;
    call.close_send();
    let mut msgs = vec![]; let mut truncated = false;
    loop {
        match call.recv().await {
            Ok(Some(b)) => { if msgs.len() >= max { truncated = true; break; } msgs.push(to_json(m, &b)?); }
            Ok(None) => break,
            Err(s) if s.code == Code::Ok => break,
            Err(s) => { if msgs.is_empty() { return Err(s.into()); } let mut v = json!({"messages": msgs, "truncated": false, "error": status_text(&s)}); v["partial"] = true.into(); return Ok(serde_json::to_string_pretty(&v).map_err(anyhow::Error::from)?); }
        }
    }
    drop(call);
    Ok(serde_json::to_string_pretty(&json!({"messages": msgs, "truncated": truncated})).map_err(anyhow::Error::from)?)
}

// ---- config (unicomm-grpc.json) ---------------------------------------------------------------------------------

pub struct GrpcConfig { pub pool: DescriptorPool, pub backend: Backend, pub origin: String }

/// Loads a pulled schema: a directory holding unicomm-grpc.json, or the file itself. Format:
/// { "desc": "x.desc", "methods": { "pkg.Svc/Method": { "http": {method,url,headers,body,errorMap} } }, "backend": {"grpc":"host:port"} | {"http":"https://base"} }
pub fn load_config(path: &str) -> Result<GrpcConfig> {
    let p = std::path::Path::new(path);
    let file = if p.is_dir() { p.join("unicomm-grpc.json") } else { p.to_path_buf() };
    let txt = std::fs::read_to_string(&file).with_context(|| format!("read {}", file.display()))?;
    let v: Value = serde_json::from_str(&txt).with_context(|| format!("parse {}", file.display()))?;
    super::auth::check_no_literal_secrets(&v, &file.display().to_string())?;
    let dir = file.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    let desc = v.get("desc").and_then(|d| d.as_str()).ok_or_else(|| anyhow!("{}: no \"desc\" entry", file.display()))?;
    let desc_path = if std::path::Path::new(desc).is_absolute() { desc.into() } else { dir.join(desc) };
    let pool = gschema::pool_from_desc(&desc_path.to_string_lossy())?;
    let backend = match v.get("backend") {
        Some(b) if b.get("grpc").is_some() => Backend::Grpc(b["grpc"].as_str().ok_or_else(|| anyhow!("backend.grpc must be host:port"))?.to_string()),
        Some(b) if b.get("http").is_some() => {
            let mut maps = HashMap::new();
            if let Some(ms) = v.get("methods").and_then(|m| m.as_object()) {
                for (k, mv) in ms {
                    let Some(h) = mv.get("http") else { continue };
                    let mut hdrs: Vec<(String, String)> = vec![];
                    if let Some(o) = h.get("headers").and_then(|x| x.as_object()) { for (k, v) in o { hdrs.push((k.clone(), super::auth::expand_ref_value(v.as_str().unwrap_or("")).with_context(|| format!("header {k} of the config"))?)); } }
                    maps.insert(k.clone(), HttpMap { method: h.get("method").and_then(|x| x.as_str()).unwrap_or("POST").to_string(), url: h.get("url").and_then(|x| x.as_str()).unwrap_or("").to_string(), headers: hdrs, body: h.get("body").and_then(|x| x.as_str()).map(String::from) });
                }
            }
            Backend::Http { base: b["http"].as_str().ok_or_else(|| anyhow!("backend.http must be a base URL"))?.to_string(), maps }
        }
        _ => bail!("{}: needs \"backend\": {{\"grpc\":\"host:port\"}} or {{\"http\":\"https://base\"}}", file.display()),
    };
    Ok(GrpcConfig { pool, backend, origin: file.display().to_string() })
}

/// HTTP-mapped method: substitute {field} placeholders from the request JSON in the URL (and body template), send, return the body.
fn http_exec(map: HttpMap, base: String, m: MethodDescriptor, http: HttpClient, cred: Option<Arc<Credential>>, max: usize) -> Exec {
    Arc::new(move |args: Value| {
        let (map, base, http, cred, m) = (map.clone(), base.clone(), http.clone(), cred.clone(), m.clone());
        Box::pin(async move {
            let subst = |t: &str| -> String {
                let mut o = t.to_string();
                if let Value::Object(a) = &args { for (k, v) in a { let s = match v { Value::String(s) => s.clone(), x => x.to_string() }; o = o.replace(&format!("{{{k}}}"), &super::redact::pct_encode(&s)); } }
                o
            };
            let path = subst(&map.url);
            let url = if path.starts_with("http://") || path.starts_with("https://") { path } else { format!("{}/{}", base, path.trim_start_matches('/')) };
            let mut headers: Vec<(String, String)> = map.headers.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            let body = if matches!(map.method.as_str(), "GET" | "HEAD" | "DELETE") { None } else { headers.push(("content-type".into(), "application/json".into())); Some(map.body.as_deref().map(|b| b.replace("{body}", &args.to_string())).unwrap_or_else(|| args.to_string()).into_bytes()) };
            let mut url = url;
            if let Some(c) = &cred {
                let host = match super::http::split_url(&url) { Ok(u) => u.1, Err(e) => return Output::err(format!("{e:#}"), None) };
                match c.inject(&host).await { Ok(i) => { headers.extend(i.headers); for (k, v) in i.query { url.push(if url.contains('?') { '&' } else { '?' }); url.push_str(&format!("{}={}", super::redact::pct_encode(&k), super::redact::pct_encode(&v))); } } Err(e) => return Output::err(format!("{e:#}"), None) }
            }
            match http.request(&map.method, &url, &headers, body, max).await {
                Ok(r) => { let kx = Some(r.kx.meta()); let t = r.text(); if r.status / 100 == 2 { Output::ok(t, kx) } else { Output::err(format!("HTTP {} for {}: {t}", r.status, m.full_name()), kx) } }
                Err(e) => Output::err(format!("{e:#}"), None),
            }
        })
    })
}
