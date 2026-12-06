//! unicomm-grpc.json: parsing, validation against the descriptors, and the compiled per-method plan.
use super::*;
use prost_reflect::{DescriptorPool, DeserializeOptions, DynamicMessage};
use serde::Deserialize;
use serde_json::Value;

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default, rename_all = "camelCase")]
pub struct FileCfg {
    pub desc: Option<String>,
    pub descs: Vec<String>,
    pub listen: Option<String>,
    pub policy: Option<String>,
    pub defaults: Defaults,
    pub methods: BTreeMap<String, MethodCfg>,
    pub backend: Option<BackendCfg>,
    pub record: Option<String>,
    pub replay: Option<String>,
    pub forward_headers: Vec<String>,
    pub seed: Option<u64>,
    /// true, or a rate 0..1 of calls hit by chaos
    pub chaos: Option<Value>,
    pub admin: Option<String>,
    /// auto-bind GetX/ListX/CreateX/UpdateX/DeleteX to in-memory tables
    pub crud: Option<bool>,
    pub tables: BTreeMap<String, TableCfg>,
    pub bindings: BTreeMap<String, BindingCfg>,
    pub state_file: Option<String>,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default, rename_all = "camelCase")]
pub struct TableCfg { pub message: String, pub id_field: Option<String>, pub id_strategy: Option<String>, pub id_prefix: Option<String>, pub seed: Vec<Value> }

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct BindingCfg { pub table: String, pub action: String }

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default, rename_all = "camelCase")]
pub struct Defaults {
    pub latency_ms: Option<u64>,
    pub jitter_ms: Option<u64>,
    pub error_rate: Option<f64>,
    pub generate: Option<bool>,
    pub stream_count: Option<u32>,
    pub stream_interval_ms: Option<u64>,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default, rename_all = "camelCase")]
pub struct BackendCfg { pub grpc: Option<String>, pub http: Option<String>, pub ca: Option<String> }

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default, rename_all = "camelCase")]
pub struct MethodCfg {
    pub response: Option<Value>,
    pub error: Option<ErrCfg>,
    pub latency_ms: Option<u64>,
    pub jitter_ms: Option<u64>,
    pub error_rate: Option<f64>,
    pub stream_count: Option<u32>,
    pub stream_interval_ms: Option<u64>,
    #[serde(rename = "match")]
    pub matches: Vec<MatchCfg>,
    pub sequence: Vec<Value>,
    pub http: Option<HttpCfg>,
}

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct MatchCfg { pub when: BTreeMap<String, Value>, pub response: Option<Value>, pub error: Option<ErrCfg> }

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default)]
pub struct ErrCfg { pub code: Value, pub message: String }

#[derive(Deserialize, Default, Clone, Debug)]
#[serde(default, rename_all = "camelCase")]
pub struct HttpCfg {
    pub method: Option<String>,
    pub url: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub body: Option<Value>,
    pub response_map: BTreeMap<String, String>,
    pub error_map: BTreeMap<String, Value>,
}

// ---- compiled form -------------------------------------------------------------------------------------
#[derive(Clone, Debug)]
pub struct Resolved { pub latency_ms: u64, pub jitter_ms: u64, pub error_rate: f64, pub generate: bool, pub stream_count: u32, pub stream_interval_ms: u64 }

#[derive(Clone, Debug)]
pub enum Outcome { Resp(Vec<Value>), Err(Status) }

pub enum Cond { Eq(Value), Re(regex::Regex) }
impl std::fmt::Debug for Cond { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { match self { Cond::Eq(v) => write!(f, "Eq({v})"), Cond::Re(r) => write!(f, "Re({r})") } } }
#[derive(Debug)]
pub struct Rule { pub when: Vec<(String, Cond)>, pub out: Outcome }

#[derive(Clone, Debug)]
pub enum BodySpec { Auto, None, Template(Value) }

#[derive(Clone, Debug)]
pub struct HttpPlan {
    pub method: String,
    pub url: String,
    pub headers: BTreeMap<String, String>,
    pub body: BodySpec,
    /// google.api.http body: "*" = every unbound field, a field name = that field, "" = none
    pub body_field: Option<String>,
    pub response_map: BTreeMap<String, String>,
    pub error_map: HashMap<u16, i32>,
}

#[derive(Debug, Default)]
pub struct MethodPlan {
    pub latency_ms: Option<u64>,
    pub jitter_ms: Option<u64>,
    pub error_rate: Option<f64>,
    pub stream_count: Option<u32>,
    pub stream_interval_ms: Option<u64>,
    pub rules: Vec<Rule>,
    pub sequence: Vec<Outcome>,
    pub error: Option<Status>,
    pub response: Option<Vec<Value>>,
    pub http: Option<HttpPlan>,
}

#[derive(Debug)]
pub struct Snapshot { pub defaults: Resolved, pub methods: HashMap<String, MethodPlan>, pub forward_headers: Vec<String>, pub raw: Value, pub tables: BTreeMap<String, TableCfg>, pub binds: HashMap<String, super::crud::Bind> }

pub fn norm_method(k: &str) -> String {
    let k = k.trim_start_matches('/');
    if k.contains('/') { k.to_string() } else { match k.rsplit_once('.') { Some((a, b)) => format!("{a}/{b}"), None => k.to_string() } }
}

pub const CODE_NAMES: [&str; 17] = ["OK", "CANCELLED", "UNKNOWN", "INVALID_ARGUMENT", "DEADLINE_EXCEEDED", "NOT_FOUND", "ALREADY_EXISTS", "PERMISSION_DENIED", "RESOURCE_EXHAUSTED", "FAILED_PRECONDITION", "ABORTED", "OUT_OF_RANGE", "UNIMPLEMENTED", "INTERNAL", "UNAVAILABLE", "DATA_LOSS", "UNAUTHENTICATED"];
pub fn code_name(c: i32) -> &'static str { if c == super::RESET_CODE { return "RESET"; } CODE_NAMES.get(c as usize).copied().unwrap_or("UNKNOWN") }
pub fn parse_code(v: &Value) -> Result<i32> {
    match v {
        Value::Number(n) => { let c = n.as_i64().unwrap_or(-1); if (0..=16).contains(&c) { Ok(c as i32) } else { bail!("grpc status code {n} out of range 0..16") } }
        Value::String(s) => { let u = s.to_ascii_uppercase().replace('-', "_"); if let Ok(n) = u.parse::<i32>() { return parse_code(&Value::from(n)); }
            CODE_NAMES.iter().position(|n| *n == u).map(|i| i as i32).ok_or_else(|| anyhow!("unknown grpc status {s:?}")) }
        Value::Null => Ok(2),
        o => bail!("bad grpc status code {o}"),
    }
}
fn err_status(e: &ErrCfg) -> Result<Status> { Ok(Status::new(parse_code(&e.code)?, e.message.clone())) }

/// Strict (unknown fields rejected): a configured response must fit the output type.
pub fn check_response(out: &prost_reflect::MessageDescriptor, v: &Value) -> Result<()> {
    DynamicMessage::deserialize(out.clone(), v.clone()).map(|_| ()).map_err(|e| anyhow!("response does not fit {}: {e}", out.full_name()))
}
/// Tolerant (unknown fields ignored): upstream bodies and replays.
pub fn encode_tolerant(out: &prost_reflect::MessageDescriptor, v: &Value) -> Result<Bytes, String> {
    let o = DeserializeOptions::new().deny_unknown_fields(false);
    DynamicMessage::deserialize_with_options(out.clone(), v.clone(), &o).map(|m| Bytes::from(m.encode_to_vec())).map_err(|e| e.to_string())
}

fn resp_values(m: &prost_reflect::MethodDescriptor, v: &Value, what: &str) -> Result<Vec<Value>> {
    let items = match v { Value::Array(a) if m.is_server_streaming() => a.clone(), Value::Array(_) => bail!("{what}: an array response is only for server-streaming methods"), o => vec![o.clone()] };
    for i in &items { check_response(&m.output(), i).map_err(|e| anyhow!("{what}: {e}"))?; }
    Ok(items)
}
fn outcome(m: &prost_reflect::MethodDescriptor, resp: &Option<Value>, err: &Option<ErrCfg>, what: &str) -> Result<Outcome> {
    match (resp, err) {
        (_, Some(e)) => Ok(Outcome::Err(err_status(e)?)),
        (Some(v), None) => { if let Some(e) = v.get("_grpc_error") { return Ok(Outcome::Err(Status::new(parse_code(&e["code"])?, e["message"].as_str().unwrap_or("")))); } Ok(Outcome::Resp(resp_values(m, v, what)?)) }
        (None, None) => bail!("{what}: needs a response or an error"),
    }
}

pub fn parse_cond(v: &Value) -> Result<Cond> {
    if let Some(o) = v.as_object() { if let Some(r) = o.get("regex") { return Ok(Cond::Re(regex::Regex::new(r.as_str().ok_or_else(|| anyhow!("regex must be a string"))?).map_err(|e| anyhow!("bad regex: {e}"))?)); } }
    Ok(Cond::Eq(v.clone()))
}

pub fn http_plan(c: &HttpCfg, ctx: &str) -> Result<HttpPlan> {
    let (mut method, mut url) = (c.method.clone().map(|m| m.to_ascii_uppercase()), c.url.clone());
    // "GET /users/{id}" in url is accepted too
    if let Some(u) = &url { if let Some((m, rest)) = u.split_once(' ') { if method.is_none() && matches!(m, "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD") { method = Some(m.to_string()); url = Some(rest.trim().to_string()); } } }
    let method = method.unwrap_or_else(|| "POST".into());
    if !matches!(method.as_str(), "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD") { bail!("{ctx}: unsupported http method {method}"); }
    let url = url.ok_or_else(|| anyhow!("{ctx}: http needs a url"))?;
    let body = match &c.body { None => BodySpec::Auto, Some(Value::String(s)) if s == "json" || s == "auto" => BodySpec::Auto, Some(Value::String(s)) if s == "none" => BodySpec::None, Some(v) => BodySpec::Template(v.clone()) };
    let mut error_map = HashMap::new();
    for (k, v) in &c.error_map { error_map.insert(k.parse::<u16>().map_err(|_| anyhow!("{ctx}: errorMap key {k:?} is not an http status"))?, parse_code(v).map_err(|e| anyhow!("{ctx}: errorMap {k}: {e}"))?); }
    Ok(HttpPlan { method, url, headers: c.headers.clone(), body, body_field: None, response_map: c.response_map.clone(), error_map })
}

/// Validates the merged configuration against the descriptors.
pub fn compile(cfg: &FileCfg, pool: &DescriptorPool, http_base: bool, raw: Value) -> Result<Snapshot> {
    let d = &cfg.defaults;
    let defaults = Resolved { latency_ms: d.latency_ms.unwrap_or(0), jitter_ms: d.jitter_ms.unwrap_or(0), error_rate: d.error_rate.unwrap_or(0.0).clamp(0.0, 1.0), generate: d.generate.unwrap_or(true), stream_count: d.stream_count.unwrap_or(3), stream_interval_ms: d.stream_interval_ms.unwrap_or(0) };
    let mut methods = HashMap::new();
    for (key, mc) in &cfg.methods {
        let path = norm_method(key);
        let (svc, name) = path.split_once('/').ok_or_else(|| anyhow!("method {key:?}: use pkg.Service/Method"))?;
        let m = pool.get_service_by_name(svc).and_then(|s| s.methods().find(|m| m.name() == name)).ok_or_else(|| anyhow!("config method {key:?} matches no method in the descriptor set"))?;
        let what = format!("method {path}");
        let mut p = MethodPlan { latency_ms: mc.latency_ms, jitter_ms: mc.jitter_ms, error_rate: mc.error_rate.map(|r| r.clamp(0.0, 1.0)), stream_count: mc.stream_count, stream_interval_ms: mc.stream_interval_ms, ..Default::default() };
        if mc.http.is_some() && (mc.response.is_some() || mc.error.is_some()) { bail!("{what}: http cannot be combined with response/error"); }
        if let Some(e) = &mc.error { p.error = Some(err_status(e)?); }
        if let Some(r) = &mc.response {
            if let Some(e) = r.get("_grpc_error") { p.error = Some(Status::new(parse_code(&e["code"])?, e["message"].as_str().unwrap_or(""))); } else { p.response = Some(resp_values(&m, r, &what)?); }
        }
        for (i, r) in mc.matches.iter().enumerate() {
            let mut when = vec![];
            for (k, v) in &r.when { when.push((k.clone(), parse_cond(v).map_err(|e| anyhow!("{what} match[{i}] {k}: {e}"))?)); }
            p.rules.push(Rule { when, out: outcome(&m, &r.response, &r.error, &format!("{what} match[{i}]"))? });
        }
        for (i, s) in mc.sequence.iter().enumerate() {
            let (resp, err) = seq_entry(s)?;
            p.sequence.push(outcome(&m, &resp, &err, &format!("{what} sequence[{i}]"))?);
        }
        if let Some(h) = &mc.http {
            let plan = http_plan(h, &what)?;
            if !plan.url.starts_with("http://") && !plan.url.starts_with("https://") && !http_base { bail!("{what}: relative http url {:?} needs a base (--http-backend URL or backend.http)", plan.url); }
            p.http = Some(plan);
        }
        methods.insert(path, p);
    }
    let (tables, binds) = super::crud::plan(cfg, pool, &methods)?;
    Ok(Snapshot { defaults, methods, forward_headers: cfg.forward_headers.clone(), raw, tables, binds })
}

/// A sequence entry is {"error": {...}}, {"response": {...}}, or a bare response object.
fn seq_entry(s: &Value) -> Result<(Option<Value>, Option<ErrCfg>)> {
    if let Some(o) = s.as_object() {
        if let Some(e) = o.get("error") { return Ok((None, Some(serde_json::from_value(e.clone()).map_err(|e| anyhow!("bad error: {e}"))?))); }
        if o.len() == 1 { if let Some(r) = o.get("response") { return Ok((Some(r.clone()), None)); } }
    }
    Ok((Some(s.clone()), None))
}

