//! `unicomm mcp`: expose gRPC, HTTP/OpenAPI and other MCP servers as MCP tools, with custom credentials, built on toolnexus
//! (its `Tool` interface, MCP handler and MCP client aggregation). See docs/guides/mcp.md and ADR-0024.
use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use serde_json::{json, Value};
use std::{sync::Arc, time::Duration};
use toolnexus::{BuiltinsConfig, McpConfigInput, Toolkit, ToolkitOptions};

pub mod auth;
pub mod grpc_src;
pub mod http;
pub mod http_src;
pub mod redact;
pub mod schema;
pub mod serve;
pub mod tools;

use grpc_src::{Backend, Common};
use tools::{Entry, Exec, Output, RawTool, SafetyCfg};

#[derive(Parser)]
#[command(name = "unicomm mcp", about = "Expose gRPC, HTTP/OpenAPI and other MCP servers as MCP tools (built on toolnexus)", disable_help_subcommand = true)]
struct Cli { #[command(subcommand)] cmd: Cmd }

#[derive(Subcommand)]
enum Cmd {
    /// Serve the sources as an MCP server on stdio (default) or --listen
    Serve(ServeArgs),
    /// Print the tools that would be exposed (name, kind, read/write, auth, schema size)
    List { #[command(flatten)] opts: Opts, /// machine-readable output
        #[arg(long)] json: bool },
    /// Run one tool locally: SOURCES... TOOL '{json}'
    Call(Opts),
}

#[derive(Args, Clone, Debug, Default)]
pub struct Opts {
    /// Sources: grpc://host:port | host:port | openapi:URL_OR_FILE | http:METHOD:URL | a pulled dir / unicomm-grpc.json; prefix NAME= names a source
    pub sources: Vec<String>,
    /// descriptor set (.desc) to use instead of reflection (with --target)
    #[arg(long)] pub desc: Option<String>,
    /// gRPC target for --desc
    #[arg(long)] pub target: Option<String>,
    /// a pulled schema dir or unicomm-grpc.json (repeatable)
    #[arg(long)] pub config: Vec<String>,
    /// toolnexus mcp.json: re-export other MCP servers through toolnexus
    #[arg(long)] pub mcp_config: Option<String>,
    /// API base URL for OpenAPI sources (default: servers[0]); also the host credentials are bound to
    #[arg(long)] pub base_url: Option<String>,
    /// JSON Schema file for an http: endpoint tool
    #[arg(long)] pub schema: Option<String>,
    /// credential for a source: NAME=bearer:ENV | header:Name:ENV | basic:USER_ENV:PASS_ENV | query:param:ENV | grpc-metadata:key:ENV | oauth2-cc:TOKEN_URL:ID_ENV:SECRET_ENV[:scope] | mtls:CERT:KEY | sec:NAME (NAME is a source name or *)
    #[arg(long)] pub auth: Vec<String>,
    /// JSON file {"NAME": "bearer:ENV", ...}; same rules as --auth
    #[arg(long)] pub auth_file: Option<String>,
    /// TLS policy towards upstreams: hybrid (default), pq-required, cnsa2, classical
    #[arg(long, default_value = "hybrid")] pub policy: String,
    /// extra CA (PEM) for upstream TLS
    #[arg(long)] pub cacert: Option<String>,
    /// gRPC upstreams over cleartext h2c (refused by pq-required)
    #[arg(long)] pub plaintext: bool,
    /// most messages collected from a server-streaming method
    #[arg(long, default_value_t = 100)] pub max_messages: usize,
    /// enable every write tool (default: only Get*/List*/Search*/Describe* methods and HTTP GET/HEAD)
    #[arg(long)] pub allow_write: bool,
    /// enable these tools even if they write (glob, repeatable)
    #[arg(long)] pub allow: Vec<String>,
    /// never expose these tools (glob, repeatable)
    #[arg(long)] pub deny: Vec<String>,
    /// per-call timeout (30s, 500ms, 2m)
    #[arg(long, default_value = "30s")] pub timeout: String,
    /// cap on a tool result, in bytes
    #[arg(long, default_value_t = 1_048_576)] pub max_result_bytes: usize,
}

#[derive(Args, Clone, Debug)]
pub struct ServeArgs {
    #[command(flatten)] pub opts: Opts,
    /// serve on stdin/stdout (the default when --listen is not given)
    #[arg(long)] pub stdio: bool,
    /// serve streamable HTTP on ADDR (loopback by default), endpoint /mcp
    #[arg(long)] pub listen: Option<String>,
    /// require this bearer token from MCP clients: an env var NAME or sec:NAME, never the value
    #[arg(long)] pub require_token: Option<String>,
    /// JSON file with per-token tool allowlists: {"tokens": {"alice": {"token": "env:ALICE_TOKEN", "allow": ["pkg_Svc_Get*"]}}}
    #[arg(long)] pub policy_file: Option<String>,
    /// serve TLS (policy-aware, hybrid X25519MLKEM768 by default); self-signed unless --cert/--key
    #[arg(long)] pub tls: bool,
    #[arg(long)] pub cert: Option<String>,
    #[arg(long)] pub key: Option<String>,
    /// browser Origin allowed to call the endpoint (repeatable); other Origins get 403
    #[arg(long)] pub allow_origin: Vec<String>,
    /// requests per minute per caller (0 = unlimited)
    #[arg(long, default_value_t = 600)] pub rate_limit: u32,
    /// largest accepted request body
    #[arg(long, default_value_t = 1_048_576)] pub max_request_bytes: usize,
    /// append the tool-call audit log (JSON lines) to FILE (default: stderr)
    #[arg(long)] pub audit_log: Option<String>,
    /// also audit-log call arguments (redacted)
    #[arg(long)] pub log_args: bool,
}

impl ServeArgs {
    pub fn serve_opts(&self) -> Result<serve::ServeOpts> {
        Ok(serve::ServeOpts { listen: self.listen.clone(), require_token: self.require_token.clone(), policy_file: self.policy_file.clone(), tls: self.tls, cert: self.cert.clone(), key: self.key.clone(),
            allow_origin: self.allow_origin.clone(), rate_limit: self.rate_limit, max_request_bytes: self.max_request_bytes, audit_log: self.audit_log.clone(), log_args: self.log_args, policy: Some(parse_policy(&self.opts.policy)?) })
    }
}

fn parse_policy(s: &str) -> Result<crate::Policy> { crate::Policy::parse(s).ok_or_else(|| anyhow!("unknown --policy {s:?} (hybrid, pq-required, cnsa2, classical)")) }
pub fn parse_duration(s: &str) -> Result<Duration> { http::parse_duration(s) }

/// Library entry for tests and embedding: parse `serve` arguments (without the leading "serve").
pub fn parse_serve(args: &[&str]) -> Result<ServeArgs> {
    let cli = Cli::try_parse_from(std::iter::once("unicomm mcp").chain(["serve"]).chain(args.iter().copied())).map_err(|e| anyhow!("{e}"))?;
    match cli.cmd { Cmd::Serve(s) => Ok(s), _ => unreachable!() }
}

// ---- sources -----------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Src { Grpc(String), Config(String), OpenApi(String), Http(String, String), Desc(String, String) }

fn label_ok(s: &str) -> bool { !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) }

fn classify(s: &str) -> Result<(Option<String>, Src)> {
    // optional "name=" prefix (but not "http:..." / "openapi:..." which contain no '=' before ':' normally)
    let (name, rest) = match s.split_once('=') { Some((n, r)) if label_ok(n) && !r.is_empty() && !n.contains(':') => (Some(n.to_string()), r), _ => (None, s) };
    let src = if let Some(u) = rest.strip_prefix("openapi:") { Src::OpenApi(u.to_string()) }
    else if let Some(r) = rest.strip_prefix("http:") {
        if r.starts_with("//") { bail!("{rest:?} looks like a URL; use openapi:URL for an OpenAPI document or http:METHOD:URL for one endpoint"); }
        let (m, u) = r.split_once(':').ok_or_else(|| anyhow!("http source wants http:METHOD:URL"))?;
        Src::Http(m.to_string(), u.to_string())
    } else if let Some(t) = rest.strip_prefix("grpc://").or_else(|| rest.strip_prefix("grpcs://")) { Src::Grpc(t.trim_end_matches('/').to_string()) }
    else if std::path::Path::new(rest).is_dir() || rest.ends_with(".json") && std::path::Path::new(rest).is_file() { Src::Config(rest.to_string()) }
    else if rest.contains(':') && !rest.contains('/') { Src::Grpc(rest.to_string()) }
    else { bail!("cannot tell what source {rest:?} is: use grpc://host:port, host:port, openapi:URL, http:METHOD:URL, a schema dir or unicomm-grpc.json") };
    Ok((name, src))
}

fn auth_label(src: &Src, name: &Option<String>) -> String {
    if let Some(n) = name { return n.clone(); }
    match src {
        Src::Grpc(t) | Src::Desc(_, t) => t.clone(),
        Src::Config(p) => std::path::Path::new(p).file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or_else(|| p.clone()),
        Src::OpenApi(u) => http::split_url(u).map(|x| x.1).unwrap_or_else(|_| std::path::Path::new(u).file_stem().map(|f| f.to_string_lossy().to_string()).unwrap_or_else(|| u.clone())),
        Src::Http(m, u) => { let (_, h, _, p) = http::split_url(u).unwrap_or_default(); tools::sanitize_name(&format!("http_{}_{h}{}", m.to_lowercase(), p.split('?').next().unwrap_or(""))) }
    }
}

// ---- gateway -----------------------------------------------------------------------------------------------------

pub struct Gateway {
    pub entries: Vec<Entry>,
    pub toolkit: Toolkit,
    pub common: Common,
    pub skipped: Vec<String>,
    pub safety: SafetyCfg,
}

impl Gateway {
    pub fn enabled(&self) -> impl Iterator<Item = &Entry> { self.entries.iter().filter(|e| e.enabled) }
    pub fn find(&self, name: &str) -> Option<&Entry> { self.entries.iter().find(|e| e.tool.name == name) }
    pub async fn close(&self) { self.toolkit.close().await }
}

fn load_auth_specs(o: &Opts) -> Result<Vec<(String, auth::AuthSpec)>> {
    let mut v = vec![];
    for a in &o.auth { v.push(auth::parse_auth_flag(a)?); }
    if let Some(f) = &o.auth_file {
        let j: Value = serde_json::from_str(&std::fs::read_to_string(f).with_context(|| format!("read {f}"))?).with_context(|| format!("parse {f}"))?;
        let m = j.as_object().ok_or_else(|| anyhow!("{f}: expected an object {{NAME: \"kind:...\"}}"))?;
        for (k, s) in m { let s = s.as_str().ok_or_else(|| anyhow!("{f}: value for {k:?} must be a string like bearer:ENVVAR"))?; v.push((k.clone(), auth::parse_spec(s).map_err(|e| anyhow!("{f}: {k:?}: {e}"))?)); }
    }
    Ok(v)
}

fn pick_auth<'a>(specs: &'a [(String, auth::AuthSpec)], label: &str) -> Option<&'a auth::AuthSpec> {
    specs.iter().find(|(n, _)| n == label).or_else(|| specs.iter().find(|(n, _)| n == "*")).map(|(_, s)| s)
}

fn read_schema_file(p: &str) -> Result<Value> { serde_json::from_str(&std::fs::read_to_string(p).with_context(|| format!("read {p}"))?).with_context(|| format!("parse {p}")) }

pub async fn build(o: &Opts) -> Result<Gateway> {
    let policy = parse_policy(&o.policy)?;
    let timeout = parse_duration(&o.timeout)?;
    let safety = SafetyCfg { allow_write: o.allow_write, allow: o.allow.clone(), deny: o.deny.clone(), timeout, max_result: o.max_result_bytes, kx: Default::default() };
    let specs = load_auth_specs(o)?;
    let http = http::HttpClient { policy, cacert: o.cacert.clone(), mtls: None, timeout };
    let common = Common { policy, cacert: o.cacert.clone(), plaintext: o.plaintext, call_timeout: timeout, max_messages: o.max_messages, max_result: o.max_result_bytes, http: http.clone() };

    let mut srcs: Vec<(Option<String>, Src)> = vec![];
    for s in &o.sources { srcs.push(classify(s)?); }
    for c in &o.config { srcs.push((None, Src::Config(c.clone()))); }
    match (&o.desc, &o.target) {
        (Some(d), Some(t)) => srcs.push((None, Src::Desc(d.clone(), t.clone()))),
        (None, None) => {}
        _ => bail!("--desc and --target go together"),
    }
    if srcs.is_empty() && o.mcp_config.is_none() { bail!("no sources: give grpc://host:port, openapi:URL, http:METHOD:URL, a schema dir, --desc/--target or --mcp-config"); }

    let mut raws: Vec<RawTool> = vec![];
    let mut pools: Vec<(String, prost_reflect::DescriptorPool)> = vec![];
    let mut skipped = vec![];
    let mut labels = std::collections::HashSet::new();
    let mut used_specs = std::collections::HashSet::new();
    for (name, src) in &srcs {
        let label = auth_label(src, name);
        if !labels.insert(label.clone()) { bail!("two sources are both called {label:?}; name one with NAME=SOURCE"); }
        let spec = pick_auth(&specs, &label);
        // the host a credential is bound to
        // a client certificate belongs to its own source only
        let mut sc = common.clone();
        if let Some(auth::AuthSpec::Mtls { cert, key }) = spec { sc.http.mtls = Some((cert.clone(), key.clone())); }
        let host_of = |t: &str| -> Result<String> { Ok(grpc_host(t)) };
        let mut mk_cred = |host: &str| -> Result<Option<Arc<auth::Credential>>> {
            match spec {
                None => Ok(None),
                Some(sp) => {
                   
                    used_specs.insert(label.clone());
                    Ok(Some(Arc::new(auth::Credential::resolve(sp, host, &sc.http)?)))
                }
            }
        };
        match src {
            Src::Grpc(t) | Src::Desc(_, t) => {
                if matches!(spec, Some(auth::AuthSpec::Mtls { .. })) { bail!("source {label}: mtls is not supported for gRPC upstreams yet (use bearer/header/grpc-metadata/oauth2-cc)"); }
                let cred = mk_cred(&host_of(t)?)?;
                let pool = match src { Src::Desc(d, _) => gschema_pool(d)?, _ => grpc_src::pool_from_reflection(t, &sc, cred.as_ref()).await?  };
                skipped.extend(grpc_src::skipped(&pool));
                raws.extend(grpc_src::tools(&label, &pool, Backend::Grpc(t.clone()), &sc, cred)?);
                pools.push((label, pool));
            }
            Src::Config(p) => {
                let cfg = grpc_src::load_config(p)?;
                let host = match &cfg.backend { Backend::Grpc(t) => grpc_host(t), Backend::Http { base, .. } => http::split_url(base)?.1 };
                let cred = mk_cred(&host)?;
                skipped.extend(grpc_src::skipped(&cfg.pool));
                raws.extend(grpc_src::tools(&label, &cfg.pool, cfg.backend, &sc, cred)?);
                pools.push((label, cfg.pool));
            }
            Src::OpenApi(r) => {
                let flag_host = o.base_url.as_deref().map(|b| http::split_url(b).map(|x| x.1)).transpose()?;
                let spec_host = if r.starts_with("http://") || r.starts_with("https://") { Some(http::split_url(r)?.1) } else { None };
                let bind = match flag_host.clone().or(spec_host.clone()) { Some(b) => b, None => { if spec.is_some() { bail!("source {label}: a credential for a file-based OpenAPI document needs --base-url (the host it is bound to)"); } String::new() } };
                let cred = if spec.is_some() { mk_cred(&bind)? } else { None };
                let l = http_src::load(r, &sc, o.base_url.as_deref(), cred.as_ref()).await?;
                if cred.is_some() { let bh = http::split_url(&l.base_url)?.1; if !bh.eq_ignore_ascii_case(&bind) { bail!("source {label}: the document's server is {bh} but the credential is bound to {bind}; pass --base-url https://{bind}/... to confirm"); } }
                raws.extend(http_src::tools(&label, &l, &sc, cred)?);
            }
            Src::Http(m, u) => {
                let host = http::split_url(u)?.1;
                let cred = mk_cred(&host)?;
                let schema = o.schema.as_deref().map(read_schema_file).transpose()?;
                raws.push(http_src::endpoint_tool(&label, m, u, schema, &sc, cred)?);
            }
        }
    }
    for (n, _) in &specs { if n != "*" && !labels.contains(n) { bail!("--auth {n}=...: no source is named {n:?} (sources: {})", labels.iter().cloned().collect::<Vec<_>>().join(", ")); } }

    let mut entries: Vec<Entry> = raws.into_iter().map(|r| safety.finalize(r)).collect();

    // toolnexus: the toolkit hosts the MCP handler; --mcp-config makes it connect to other MCP servers, whose tools we re-export
    let mut mcp_input = None;
    if let Some(p) = &o.mcp_config {
        let v: Value = serde_json::from_str(&std::fs::read_to_string(p).with_context(|| format!("read {p}"))?).with_context(|| format!("parse {p}"))?;
        auth::check_no_literal_secrets(&v, p)?;
        // toolnexus expands only its own ${VAR} syntax: resolve $VAR / env:NAME / sec:NAME ourselves (and register them for redaction)
        let mut v = v;
        auth::resolve_config_refs(&mut v)?;
        mcp_input = Some(McpConfigInput::Json(v));
    }
    let toolkit = toolnexus::create_toolkit(ToolkitOptions { mcp_config: mcp_input, builtins: Some(BuiltinsConfig::off()), ..Default::default() }).await.map_err(|e| anyhow!("toolnexus: {e}"))?;
    for t in toolkit.tools() { let src = format!("mcp:{}", t.name.split(['_', '.']).next().unwrap_or("")); entries.push(safety.wrap_tool(t, &src)); }

    // duplicate names would shadow each other: refuse
    let mut seen = std::collections::HashSet::new();
    for e in &entries { if !seen.insert(e.tool.name.clone()) { bail!("two tools are named {:?}; give the sources distinct NAME= prefixes or --deny one", e.tool.name); } }

    // built-in introspection tools over what is actually exposed
    let cat = Arc::new(Catalog::from(&entries, pools));
    for r in introspection(cat) { let mut e = safety.finalize(r); if e.enabled == false && safety.deny.iter().all(|p| !tools::glob_match(p, &e.tool.name)) { e.enabled = true; } entries.push(e); }
    Ok(Gateway { entries, toolkit, common, skipped, safety })
}

fn grpc_host(t: &str) -> String { http::split_host_port(t).map(|x| x.0).unwrap_or_else(|_| t.to_string()) }
use crate::grpc;
fn gschema_pool(d: &str) -> Result<prost_reflect::DescriptorPool> { grpc::schema::pool_from_desc(d) }

// ---- introspection tools ------------------------------------------------------------------------------------------

struct Catalog { tools: Vec<(String, String, &'static str, bool, String, Option<Value>)>, pools: Vec<(String, prost_reflect::DescriptorPool)> }
impl Catalog {
    fn from(entries: &[Entry], pools: Vec<(String, prost_reflect::DescriptorPool)>) -> Self {
        Catalog { tools: entries.iter().filter(|e| e.enabled).map(|e| (e.tool.name.clone(), e.source.clone(), e.kind, e.read_only, e.detail.clone(), e.example.clone())).collect(), pools }
    }
}

fn introspection(cat: Arc<Catalog>) -> Vec<RawTool> {
    let mk = |name: &str, desc: &str, schema: Value, exec: Exec| RawTool { name: name.into(), description: desc.into(), schema, kind: "builtin", read_only: true, destructive: false, idempotent: true, source: "builtin".into(), auth: None, detail: desc.into(), example: None, exec };
    let c1 = cat.clone();
    let list: Exec = Arc::new(move |_| { let c = c1.clone(); Box::pin(async move {
        let mut by: std::collections::BTreeMap<String, Vec<Value>> = Default::default();
        for (n, s, k, ro, _, _) in &c.tools { by.entry(s.clone()).or_default().push(json!({"tool": n, "kind": k, "readOnly": ro})); }
        let sources: Vec<Value> = by.into_iter().map(|(s, t)| { let services: Vec<String> = c.pools.iter().filter(|(l, _)| *l == s).flat_map(|(_, p)| p.services().map(|x| x.full_name().to_string()).filter(|n| !n.starts_with("grpc.reflection.")).collect::<Vec<_>>()).collect(); json!({"source": s, "services": services, "tools": t}) }).collect();
        Output::ok(serde_json::to_string_pretty(&json!({"sources": sources})).unwrap(), None) }) });
    let c2 = cat.clone();
    let describe: Exec = Arc::new(move |a: Value| { let c = c2.clone(); Box::pin(async move {
        let n = a.get("name").and_then(|n| n.as_str()).unwrap_or("");
        if let Some(t) = c.tools.iter().find(|t| t.0 == n) { return Output::ok(t.4.clone(), None); }
        for (_, p) in &c.pools { if let Ok(s) = grpc::schema::describe_symbol(p, n) { return Output::ok(s, None); } }
        Output::err(format!("nothing called {n:?}; use list_services to see tool names, or pass a gRPC symbol such as pkg.Service"), None) }) });
    let c3 = cat;
    let example: Exec = Arc::new(move |a: Value| { let c = c3.clone(); Box::pin(async move {
        let n = a.get("name").and_then(|n| n.as_str()).unwrap_or("");
        match c.tools.iter().find(|t| t.0 == n) { Some(t) => Output::ok(serde_json::to_string_pretty(&t.5.clone().unwrap_or(json!({}))).unwrap(), None), None => Output::err(format!("no tool {n:?}"), None) } }) });
    let name_schema = json!({"type": "object", "properties": {"name": {"type": "string", "description": "a tool name"}}, "required": ["name"]});
    vec![
        mk("list_services", "List the sources, gRPC services and tools this gateway exposes.", json!({"type": "object", "properties": {}}), list),
        mk("describe", "Describe a tool (request/response shape) or a gRPC symbol (service, message, enum).", json!({"type": "object", "properties": {"name": {"type": "string", "description": "a tool name or a gRPC symbol like pkg.Service"}}, "required": ["name"]}), describe),
        mk("example_request", "An example arguments object for a tool.", name_schema, example),
    ]
}

// ---- commands ----------------------------------------------------------------------------------------------------

pub async fn run(args: Vec<String>) -> Result<()> {
    if args.first().map(|s| s.as_str()) == Some("config") { return config_cmd(&args[1..]); }
    let mut a = vec!["unicomm mcp".to_string()]; a.extend(args);
    let cli = match Cli::try_parse_from(a) { Ok(c) => c, Err(e) => { e.print()?; std::process::exit(if e.use_stderr() { 2 } else { 0 }); } };
    match cli.cmd {
        Cmd::List { opts, json } => list_cmd(&opts, json).await,
        Cmd::Call(o) => call_cmd(o).await,
        Cmd::Serve(s) => serve_cmd(s).await,
    }
}

async fn list_cmd(o: &Opts, as_json: bool) -> Result<()> {
    let gw = build(o).await?;
    if as_json {
        let v: Vec<Value> = gw.entries.iter().map(|e| json!({"name": e.tool.name, "kind": e.kind, "access": if e.read_only { "read" } else { "write" }, "destructive": e.destructive, "enabled": e.enabled, "reason": e.reason, "source": e.source, "auth": e.auth, "schemaBytes": e.schema_bytes})).collect();
        println!("{}", redact::redact(&serde_json::to_string_pretty(&v)?));
    } else {
        println!("{:<44} {:<20} {:<6} {:<9} {:<14} {:>7}  {}", "TOOL", "KIND", "ACCESS", "AUTH", "SOURCE", "SCHEMA", "STATUS");
        for e in &gw.entries {
            println!("{:<44} {:<20} {:<6} {:<9} {:<14} {:>7}  {}", e.tool.name, e.kind, if e.read_only { "read" } else if e.destructive { "DELETE" } else { "write" }, e.auth.as_deref().unwrap_or("-"), e.source, e.schema_bytes, if e.enabled { format!("exposed ({})", e.reason) } else { format!("hidden: {}", e.reason) });
        }
        for s in &gw.skipped { println!("  not exposed (client/bidi streaming): {s}"); }
    }
    gw.close().await;
    Ok(())
}

async fn call_cmd(mut o: Opts) -> Result<()> {
    // trailing positionals: TOOL ['{json}']
    let (tool, args) = {
        let last = o.sources.pop().ok_or_else(|| anyhow!("usage: unicomm mcp call SOURCES... TOOL '{{json}}'"))?;
        if last.trim_start().starts_with('{') { let t = o.sources.pop().ok_or_else(|| anyhow!("usage: unicomm mcp call SOURCES... TOOL '{{json}}'"))?; (t, serde_json::from_str::<Value>(&last).context("arguments are not valid JSON")?) } else { (last, json!({})) }
    };
    let gw = build(&o).await?;
    let e = gw.find(&tool).ok_or_else(|| anyhow!("no tool {tool:?}; run unicomm mcp list"))?;
    if !e.enabled { bail!("tool {tool} is not enabled: {}", e.reason); }
    let r = (e.tool.execute)(args, toolnexus::ToolContext::default()).await;
    if let Some(m) = &r.meta { if let Some(kx) = m.get("keyExchange") { eprintln!("* upstream key_exchange={}", kx); } }
    println!("{}", redact::redact(&r.output));
    gw.close().await;
    if r.is_error { std::process::exit(1); }
    Ok(())
}

async fn serve_cmd(s: ServeArgs) -> Result<()> {
    let so = s.serve_opts()?;
    if so.listen.is_none() && (so.require_token.is_some() || so.policy_file.is_some()) { bail!("--require-token and --policy-file protect the --listen endpoint; stdio is owned by the parent process (use --listen)"); }
    let gw = build(&s.opts).await?;
    let ac = Arc::new(serve::AccessControl::load(&so)?);
    let audit = serve::Audit::new(so.audit_log.as_deref(), so.log_args)?;
    let handler = Arc::new(serve::make_handler(&gw.toolkit, &gw.entries, ac.clone(), audit.clone(), &so));
    let n = gw.enabled().count();
    if so.listen.is_some() {
        let r = serve::listen(handler, ac, audit, &so).await?;
        eprintln!("unicomm mcp: {n} tools on {} (policy {})", r.url(), s.opts.policy);
        tokio::select! { _ = r.wait() => {}, _ = tokio::signal::ctrl_c() => {} }
    } else {
        eprintln!("unicomm mcp: {n} tools on stdio");
        serve::stdio(handler, tokio::io::BufReader::new(tokio::io::stdin()), tokio::io::stdout()).await?;
    }
    gw.close().await;
    Ok(())
}

/// `unicomm mcp config claude|cursor|vscode SOURCES... [serve flags]`: a ready client snippet.
fn config_cmd(args: &[String]) -> Result<()> {
    let client = args.first().ok_or_else(|| anyhow!("usage: unicomm mcp config claude|cursor|vscode SOURCES... [flags]"))?;
    let rest = &args[1..];
    let refs: Vec<&str> = rest.iter().map(|s| s.as_str()).collect();
    let sa = parse_serve(&refs).map_err(|e| anyhow!("{e}"))?; // validate the flags now
    let mut env_names: Vec<String> = vec![];
    for a in &sa.opts.auth { if let Ok((_, sp)) = auth::parse_auth_flag(a) { env_names.extend(sp.env_names()); } }
    env_names.sort(); env_names.dedup();
    let mut cmd_args = vec!["mcp".to_string(), "serve".to_string()];
    if sa.listen.is_none() { cmd_args.push("--stdio".into()); }
    cmd_args.extend(rest.iter().cloned());
    let env: serde_json::Map<String, Value> = env_names.iter().map(|n| (n.clone(), json!(format!("<set {n}>")))).collect();
    let entry = |typ: bool| -> Value {
        if let Some(l) = &sa.listen {
            let url = format!("{}://{l}/mcp", if sa.tls { "https" } else { "http" });
            let mut e = json!({"url": url});
            if typ { e["type"] = "http".into(); }
            if let Some(t) = &sa.require_token { if let Ok(auth::ValueRef::Env(n)) = auth::parse_ref(t) { e["headers"] = json!({"Authorization": format!("Bearer ${{{n}}}")}); } }
            e
        } else {
            let mut e = json!({"command": "unicomm", "args": cmd_args});
            if typ { e["type"] = "stdio".into(); }
            if !env.is_empty() { e["env"] = Value::Object(env.clone()); }
            e
        }
    };
    let out = match client.as_str() {
        "claude" | "cursor" => json!({"mcpServers": {"unicomm": entry(client == "claude")}}),
        "vscode" => json!({"servers": {"unicomm": entry(true)}}),
        o => bail!("unknown client {o:?}; use claude, cursor or vscode"),
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
