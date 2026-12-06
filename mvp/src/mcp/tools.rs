//! The gateway's tool model: sources produce [`RawTool`]s; [`SafetyCfg::finalize`] decides which are exposed (read-only by
//! default), adds MCP annotations, and wraps execution with a timeout, a result-size cap and secret redaction, yielding a
//! toolnexus [`Tool`].
use super::redact;
use serde_json::{json, Map, Value};
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use toolnexus::{Tool, ToolAnnotations, ToolResult, ToolSource};

pub type BoxFut<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// What a source's executor returns.
pub struct Output { pub text: String, pub is_error: bool, pub kx: Option<Value> }
impl Output {
    pub fn ok(text: String, kx: Option<Value>) -> Self { Output { text, is_error: false, kx } }
    pub fn err(text: String, kx: Option<Value>) -> Self { Output { text, is_error: true, kx } }
}
pub type Exec = Arc<dyn Fn(Value) -> BoxFut<Output> + Send + Sync>;

/// Where the upstream key exchange of every call is reported (the audit log when serving). Without a sink it goes to stderr.
pub type KxSink = Arc<dyn Fn(&str, &Value) + Send + Sync>;
/// One per gateway, shared by all its tools: the serving side installs the audit log here.
#[derive(Clone, Default)]
pub struct KxHandle(Arc<std::sync::RwLock<Option<KxSink>>>);
impl std::fmt::Debug for KxHandle { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("KxHandle") } }
impl KxHandle {
    pub fn set(&self, s: Option<KxSink>) { *self.0.write().unwrap() = s; }
    fn report(&self, tool: &str, kx: &Value) { match self.0.read().unwrap().as_ref() { Some(s) => s(tool, kx), None => report_kx_stderr(tool, kx) } }
}
fn report_kx_stderr(tool: &str, kx: &Value) {
    eprintln!("* {tool} upstream {} key_exchange={} post_quantum={} policy={}", kx["protocol"].as_str().unwrap_or("?"), kx["keyExchange"].as_str().unwrap_or("?"), kx["postQuantum"], kx["policy"].as_str().unwrap_or("?"));
}

pub struct RawTool {
    pub name: String,
    pub description: String,
    pub schema: Value,
    /// "grpc-unary", "grpc-server-stream", "openapi", "http", "mcp", "builtin"
    pub kind: &'static str,
    pub read_only: bool,
    pub destructive: bool,
    pub idempotent: bool,
    /// the source label this tool came from
    pub source: String,
    /// the credential kind applied ("bearer", ...), if any
    pub auth: Option<String>,
    /// text for `describe` (proto text, operation summary)
    pub detail: String,
    pub example: Option<Value>,
    pub exec: Exec,
}

pub struct Entry { pub kx: KxHandle, pub tool: Tool, pub kind: &'static str, pub read_only: bool, pub destructive: bool, pub source: String, pub auth: Option<String>, pub enabled: bool, pub reason: String, pub schema_bytes: usize, pub detail: String, pub example: Option<Value> }

#[derive(Clone, Debug)]
pub struct SafetyCfg { pub allow_write: bool, pub allow: Vec<String>, pub deny: Vec<String>, pub timeout: Duration, pub max_result: usize, pub kx: KxHandle }
impl Default for SafetyCfg { fn default() -> Self { SafetyCfg { allow_write: false, allow: vec![], deny: vec![], timeout: Duration::from_secs(30), max_result: 1 << 20, kx: KxHandle::default() } } }

/// * and ? globs, case-sensitive.
pub fn glob_match(pat: &str, s: &str) -> bool {
    fn go(p: &[u8], s: &[u8]) -> bool {
        match p.first() {
            None => s.is_empty(),
            Some(b'*') => (0..=s.len()).any(|i| go(&p[1..], &s[i..])),
            Some(b'?') => !s.is_empty() && go(&p[1..], &s[1..]),
            Some(c) => s.first() == Some(c) && go(&p[1..], &s[1..]),
        }
    }
    go(pat.as_bytes(), s.as_bytes())
}

fn word_prefix(name: &str, words: &[&str]) -> bool {
    words.iter().any(|w| name.strip_prefix(w).is_some_and(|r| r.is_empty() || r.starts_with(|c: char| c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit())))
}
/// A method named Get*/List*/Search*/Describe* (camel-case word boundary) is read-only.
pub fn name_read_only(method: &str) -> bool { word_prefix(method, &["Get", "List", "Search", "Describe", "get", "list", "search", "describe"]) || method.starts_with("get_") || method.starts_with("list_") || method.starts_with("search_") || method.starts_with("describe_") }
pub fn name_destructive(method: &str) -> bool { word_prefix(method, &["Delete", "Remove", "Drop", "Destroy", "Purge", "Truncate", "Revoke", "Terminate", "Kill", "Wipe", "delete", "remove", "drop", "destroy", "purge"]) }

/// Clamp a name to the MCP tool-name alphabet and 64 chars.
pub fn sanitize_name(s: &str) -> String {
    let mut o: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' || c == '-' { c } else { '_' }).collect();
    if o.len() > 64 { let h = o.bytes().fold(5381u32, |a, b| a.wrapping_mul(33) ^ b as u32); o = format!("{}_{:08x}", &o[o.len() - 55..], h); }
    o
}

pub fn truncate_utf8(s: &str, max: usize) -> (String, usize) {
    if s.len() <= max { return (s.to_string(), 0); }
    let mut i = max; while !s.is_char_boundary(i) { i -= 1; }
    (s[..i].to_string(), s.len() - i)
}

impl SafetyCfg {
    pub fn decide(&self, name: &str, read_only: bool) -> (bool, String) {
        if let Some(p) = self.deny.iter().find(|p| glob_match(p, name)) { return (false, format!("denied by --deny {p}")); }
        if read_only { return (true, "read-only".into()); }
        if self.allow_write { return (true, "write, enabled by --allow-write".into()); }
        if let Some(p) = self.allow.iter().find(|p| glob_match(p, name)) { return (true, format!("write, enabled by --allow {p}")); }
        (false, "write tool: needs --allow-write or --allow GLOB".into())
    }

    pub fn finalize(&self, r: RawTool) -> Entry {
        let (enabled, reason) = self.decide(&r.name, r.read_only);
        let schema_bytes = r.schema.to_string().len();
        let (timeout, cap) = (self.timeout, self.max_result);
        let exec = r.exec.clone();
        let tname = r.name.clone();
        let kxh = self.kx.clone();
        let tool = Tool {
            name: r.name, description: r.description, input_schema: r.schema,
            source: ToolSource::Custom,
            hints: Some(toolnexus::ToolHints { read_only: r.read_only, destructive: r.destructive, open_world: true }),
            concurrency_safe: None, output_schema: None,
            annotations: Some(ToolAnnotations { title: String::new(), read_only_hint: Some(r.read_only), destructive_hint: Some(r.destructive && !r.read_only), idempotent_hint: Some(r.idempotent), open_world_hint: Some(true), ..Default::default() }),
            execute: Arc::new(move |args, _ctx| {
                let exec = exec.clone(); let tname = tname.clone(); let kxh = kxh.clone();
                Box::pin(async move {
                    let out = match tokio::time::timeout(timeout, exec(args)).await {
                        Ok(o) => o,
                        Err(_) => Output::err(format!("tool {tname} timed out after {timeout:?}"), None),
                    };
                    if let Some(kx) = &out.kx { kxh.report(&tname, kx); }
                    Self::to_result(out, cap)
                })
            }),
        };
        Entry { kx: self.kx.clone(), tool, kind: r.kind, read_only: r.read_only, destructive: r.destructive, source: r.source, auth: r.auth, enabled, reason, schema_bytes, detail: r.detail, example: r.example }
    }

    pub fn to_result(out: Output, cap: usize) -> ToolResult {
        let text = redact::redact(&out.text);
        let (mut text, cut) = truncate_utf8(&text, cap);
        if cut > 0 { text.push_str(&format!("\n[truncated: {cut} bytes omitted by --max-result-bytes]")); }
        let r = if out.is_error { ToolResult::error(text) } else { ToolResult::ok(text) };
        match out.kx { Some(kx) => { let mut m = Map::new(); m.insert("keyExchange".into(), kx.get("keyExchange").cloned().unwrap_or(json!(null))); m.insert("upstream".into(), kx); r.with_meta(m) } None => r }
    }

    /// Wraps an existing toolnexus tool (an aggregated MCP tool) with the same safety and redaction. Read-only comes from
    /// its own annotations/hints, else its name.
    pub fn wrap_tool(&self, t: Tool, source: &str) -> Entry {
        let ann = t.annotations.clone().unwrap_or_default();
        let read_only = ann.read_only_hint.or(t.hints.map(|h| h.read_only)).unwrap_or_else(|| name_read_only(t.name.rsplit(['_', '-', '.']).next().unwrap_or(&t.name)) || name_read_only(&t.name));
        let destructive = ann.destructive_hint.unwrap_or_else(|| name_destructive(&t.name));
        let inner = t.execute.clone();
        let exec: Exec = Arc::new(move |args| {
            let inner = inner.clone();
            Box::pin(async move {
                let r = inner(args, toolnexus::ToolContext::default()).await;
                Output { text: r.output, is_error: r.is_error, kx: None }
            })
        });
        self.finalize(RawTool { name: t.name.clone(), description: t.description.clone(), schema: t.input_schema.clone(), kind: "mcp", read_only, destructive, idempotent: ann.idempotent_hint.unwrap_or(false), source: source.into(), auth: None, detail: t.description.clone(), example: None, exec })
    }
}
