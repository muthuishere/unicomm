//! Record (calls forwarded to a backend, as JSON files plus an editable unicomm-grpc.json) and replay.
use super::config::*;
use super::http_backend::{lookup, Upstream};
use super::*;
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const CONFIG_NAME: &str = "unicomm-grpc.json";

pub fn strip_defaults(v: &Value) -> Value {
    match v {
        Value::Object(o) => Value::Object(o.iter().filter_map(|(k, x)| { let s = strip_defaults(x); if is_default(&s) { None } else { Some((k.clone(), s)) } }).collect()),
        Value::Array(a) => Value::Array(a.iter().map(strip_defaults).collect()),
        o => o.clone(),
    }
}
fn is_default(v: &Value) -> bool { match v { Value::Null => true, Value::Bool(b) => !b, Value::String(s) => s.is_empty(), Value::Number(n) => n.as_f64() == Some(0.0), Value::Array(a) => a.is_empty(), Value::Object(o) => o.is_empty() } }
pub fn req_eq(a: &Value, b: &Value) -> bool { a == b || strip_defaults(a) == strip_defaults(b) }

pub fn leaves(v: &Value, prefix: &str, out: &mut Map<String, Value>) {
    match v {
        Value::Object(o) => for (k, x) in o { leaves(x, &if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") }, out) },
        Value::Null => {}
        o => { out.insert(prefix.to_string(), o.clone()); }
    }
}

pub struct Recorder { dir: PathBuf, n: std::sync::atomic::AtomicU64, cfg: Mutex<Value> }
impl Recorder {
    pub fn new(dir: &str, desc_paths: &[String]) -> Result<Recorder> {
        std::fs::create_dir_all(dir).map_err(|e| anyhow!("--record {dir}: {e}"))?;
        let p = Path::new(dir).join(CONFIG_NAME);
        let mut cfg: Value = std::fs::read_to_string(&p).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_else(|| json!({"methods": {}}));
        if !cfg["methods"].is_object() { cfg["methods"] = json!({}); }
        if !desc_paths.is_empty() { if desc_paths.len() == 1 { cfg["desc"] = json!(desc_paths[0]); } else { cfg["descs"] = json!(desc_paths); } }
        let n = std::fs::read_dir(dir).map(|d| d.filter_map(|e| e.ok()).filter(|e| e.file_name().to_string_lossy().ends_with(".json") && e.file_name() != CONFIG_NAME).count()).unwrap_or(0);
        Ok(Recorder { dir: PathBuf::from(dir), n: std::sync::atomic::AtomicU64::new(n as u64), cfg: Mutex::new(cfg) })
    }
    pub fn dir(&self) -> String { self.dir.display().to_string() }

    #[allow(clippy::too_many_arguments)]
    pub fn write(&self, method: &str, streaming: bool, req_full: &Value, req_compact: &Value, resp: &[Value], st: &Status, ms: u64, via: &str, up: Option<&Upstream>) {
        let n = self.n.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
        let response = if streaming { Value::Array(resp.to_vec()) } else { resp.first().cloned().unwrap_or(Value::Null) };
        let status = json!({"code": st.code, "name": code_name(st.code), "message": st.message});
        let rec = json!({"method": method, "request": req_full, "response": response, "status": status, "timing_ms": ms, "ts": now_ms(), "via": via, "upstream": up.map(|u| json!({"url": u.url, "http_status": u.status, "key_exchange": u.key_exchange}))});
        let file = self.dir.join(format!("{n:04}-{}.json", method.replace('/', ".")));
        let _ = std::fs::write(&file, serde_json::to_vec_pretty(&rec).unwrap_or_default());
        // the editable config: one match rule per distinct request
        let mut when = Map::new();
        leaves(req_compact, "", &mut when);
        let mut rule = json!({"when": when});
        if st.code == 0 { rule["response"] = response; } else { rule["error"] = json!({"code": code_name(st.code), "message": st.message}); }
        let mut cfg = self.cfg.lock().unwrap();
        let m = cfg["methods"].as_object_mut().unwrap().entry(method.to_string()).or_insert_with(|| json!({}));
        let rules = m.as_object_mut().unwrap().entry("match").or_insert_with(|| json!([]));
        let arr = rules.as_array_mut().unwrap();
        if let Some(i) = arr.iter().position(|r| r["when"] == rule["when"]) { arr[i] = rule; } else { arr.push(rule); }
        let _ = std::fs::write(self.dir.join(CONFIG_NAME), serde_json::to_vec_pretty(&*cfg).unwrap_or_default());
    }
}

pub struct Entry { pub req: Value, pub resp: Vec<Value>, pub err: Option<Status> }
pub struct Replay { entries: HashMap<String, Vec<Entry>>, pub dir: String }
impl Replay {
    pub fn load(dir: &str) -> Result<Replay> {
        let mut entries: HashMap<String, Vec<(String, Entry)>> = HashMap::new();
        for e in std::fs::read_dir(dir).map_err(|e| anyhow!("--replay {dir}: {e}"))? {
            let p = e?.path();
            let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
            if !name.ends_with(".json") || name == CONFIG_NAME { continue; }
            let Ok(v) = serde_json::from_str::<Value>(&std::fs::read_to_string(&p)?) else { continue };
            let Some(method) = v["method"].as_str().map(norm_method) else { continue };
            let code = v["status"]["code"].as_i64().unwrap_or(0) as i32;
            let resp = match &v["response"] { Value::Array(a) => a.clone(), Value::Null => vec![], o => vec![o.clone()] };
            let err = (code != 0).then(|| Status::new(code, v["status"]["message"].as_str().unwrap_or("")));
            entries.entry(method).or_default().push((name, Entry { req: v["request"].clone(), resp, err }));
        }
        let entries = entries.into_iter().map(|(k, mut v)| { v.sort_by(|a, b| a.0.cmp(&b.0)); (k, v.into_iter().map(|x| x.1).collect()) }).collect();
        Ok(Replay { entries, dir: dir.to_string() })
    }
    pub fn has(&self, method: &str) -> bool { self.entries.contains_key(method) }
    pub fn total(&self) -> usize { self.entries.values().map(|v| v.len()).sum() }
    /// The cursor cycles through recordings of the same request.
    pub fn lookup(&self, method: &str, req: &Value, cursor: &Mutex<HashMap<String, usize>>) -> Option<&Entry> {
        let c: Vec<&Entry> = self.entries.get(method)?.iter().filter(|e| req_eq(&e.req, req)).collect();
        if c.is_empty() { return None; }
        let mut g = cursor.lock().unwrap();
        let i = g.entry(strip_defaults(req).to_string()).or_insert(0);
        let e = c[*i % c.len()];
        *i += 1;
        Some(e)
    }
}
#[allow(dead_code)]
fn _l(v: &Value) -> Option<&Value> { lookup(v, "") }
