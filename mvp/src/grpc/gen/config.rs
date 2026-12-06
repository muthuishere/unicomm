//! unicomm-grpc.json: the shared config written by pull/init and read by `grpc serve --config` and the call helpers.
use super::*;
use super::example::{example, validate};
use prost_reflect::{DescriptorPool, MethodDescriptor};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};

pub const CONFIG_FILE: &str = "unicomm-grpc.json";

/// grpc.reflection / grpc.health are infrastructure, not part of a user's API.
pub fn is_infra(svc: &str) -> bool { svc.starts_with("grpc.") }

pub fn user_methods(pool: &DescriptorPool) -> Vec<MethodDescriptor> {
    pool.services().filter(|s| !is_infra(s.full_name())).flat_map(|s| s.methods().collect::<Vec<_>>()).collect()
}
pub fn method_key(m: &MethodDescriptor) -> String { format!("{}/{}", m.parent_service().full_name(), m.name()) }

pub fn http_rule(m: &MethodDescriptor) -> Option<HttpRuleX> {
    use prost::Message;
    MethodOptX::decode(m.options().encode_to_vec().as_slice()).ok().and_then(|o| o.http)
}

fn cap(s: &str) -> String { let mut c = s.chars(); c.next().map(|x| x.to_uppercase().collect::<String>() + c.as_str()).unwrap_or_default() }

/// CRUD tables inferred from method names (GetX / ListXs / CreateX / UpdateX / DeleteX): consumed by serve --crud.
fn crud(pool: &DescriptorPool) -> (Value, Value) {
    let mut tables = Map::new();
    let mut bindings = Map::new();
    for m in user_methods(pool) {
        let n = m.name();
        let Some((action, rest)) = [("Get", "get"), ("List", "list"), ("Create", "create"), ("Update", "update"), ("Delete", "delete")].iter().find_map(|(p, a)| n.strip_prefix(p).filter(|r| !r.is_empty() && r.starts_with(char::is_uppercase)).map(|r| (*a, r.to_string()))) else { continue };
        let single = if action == "list" { rest.strip_suffix("ies").map(|r| format!("{r}y")).or_else(|| rest.strip_suffix('s').map(String::from)).unwrap_or(rest.clone()) } else { rest.clone() };
        let table = format!("{}s", single.to_lowercase());
        let t = tables.entry(table.clone()).or_insert_with(|| json!({"message": Value::Null, "idField": "id", "idStrategy": "uuid", "idPrefix": "", "seed": []}));
        if t["message"].is_null() && matches!(action, "get" | "create" | "update") {
            let out = m.output();
            let msg = if out.full_name() == "google.protobuf.Empty" { m.input() } else { out };
            let id = msg.fields().find(|f| f.name() == "id").or_else(|| msg.fields().find(|f| f.name().ends_with("_id"))).map(|f| f.json_name().to_string()).unwrap_or_else(|| "id".into());
            t["message"] = json!(msg.full_name()); t["idField"] = json!(id); t["idPrefix"] = json!(format!("{}_", single.to_lowercase().chars().take(3).collect::<String>()));
        }
        bindings.insert(method_key(&m), json!({"table": table, "action": action}));
    }
    tables.retain(|_, t| !t["message"].is_null());
    let live: std::collections::BTreeSet<String> = tables.keys().cloned().collect();
    bindings.retain(|_, b| b["table"].as_str().map(|t| live.contains(t)).unwrap_or(false));
    (Value::Object(tables), Value::Object(bindings))
}

pub struct CfgOpts { pub examples: bool, pub crud: bool, pub listen: String, pub desc_file: String }

pub fn build_config(p: &Pulled, pool: &DescriptorPool, o: &CfgOpts) -> anyhow::Result<Value> {
    let mut methods = Map::new();
    for m in user_methods(pool) {
        let key = method_key(&m);
        let mut e = Map::new();
        if let Some(h) = p.http.get(&key) { e.insert("http".into(), h.clone()); }
        let resp = if o.examples && !p.responses.contains_key(&key) { let ex = example(&m.output(), true); validate(&m.output(), &ex)?; Some(ex) } else { p.responses.get(&key).cloned() };
        if let Some(r) = resp { e.insert("response".into(), if m.is_server_streaming() { json!([r]) } else { r }); }
        methods.insert(key, Value::Object(e));
    }
    let tables = if o.crud { Some(crud(pool)) } else { None };
    let mut c = json!({ "desc": o.desc_file, "listen": o.listen, "policy": "hybrid", "defaults": {"latencyMs": 0, "jitterMs": 0, "errorRate": 0.0, "generate": true}, "methods": methods });
    if let Some(b) = &p.backend { c["backend"] = b.clone(); }
    if let Some((t, b)) = tables { c["tables"] = t; c["bindings"] = b; }
    if !p.notes.is_empty() { c["_notes"] = json!(p.notes); }
    c["_source"] = json!(p.origin);
    Ok(c)
}

/// What a local schema location resolved to.
pub struct Loaded { pub pool: DescriptorPool, pub config: Option<Value>, pub config_path: Option<PathBuf>, pub desc_bytes: Vec<u8>, pub desc_path: Option<PathBuf>, pub proto_path: Option<PathBuf> }
impl Loaded {
    pub fn listen(&self) -> Option<String> { self.config.as_ref().and_then(|c| c["listen"].as_str()).map(String::from) }
}

fn from_config(path: &Path) -> anyhow::Result<Loaded> {
    let text = std::fs::read_to_string(path).map_err(|e| anyhow!("cannot read {}: {e}", path.display()))?;
    let c: Value = serde_json::from_str(&text).map_err(|e| anyhow!("{} is not valid JSON: {e}", path.display()))?;
    let d = c["desc"].as_str().ok_or_else(|| anyhow!("{} has no \"desc\"", path.display()))?;
    let dp = path.parent().unwrap_or(Path::new(".")).join(d);
    let bytes = std::fs::read(&dp).map_err(|e| anyhow!("cannot read descriptor {} named by {}: {e}", dp.display(), path.display()))?;
    Ok(Loaded { pool: pool_of(&bytes)?, config: Some(c), config_path: Some(path.into()), desc_bytes: bytes, desc_path: Some(dp), proto_path: None })
}

/// A pulled/initialised directory, a unicomm-grpc.json, a .desc, or a .proto.
pub fn load_local(src: &str) -> anyhow::Result<Loaded> {
    let p = Path::new(src);
    if p.is_dir() {
        if p.join(CONFIG_FILE).is_file() { return from_config(&p.join(CONFIG_FILE)); }
        let mut descs: Vec<PathBuf> = std::fs::read_dir(p)?.filter_map(|e| e.ok().map(|e| e.path())).filter(|f| f.extension().map(|x| x == "desc").unwrap_or(false)).collect();
        descs.sort();
        if let Some(d) = descs.first() { let b = std::fs::read(d)?; return Ok(Loaded { pool: pool_of(&b)?, config: None, config_path: None, desc_bytes: b, desc_path: Some(d.clone()), proto_path: None }); }
        let b = source::compile_dir(p)?;
        return Ok(Loaded { pool: pool_of(&b)?, config: None, config_path: None, desc_bytes: b, desc_path: None, proto_path: None });
    }
    if !p.is_file() { bail!("{src} is not a directory or file"); }
    match p.extension().and_then(|e| e.to_str()).unwrap_or("") {
        "json" => from_config(p),
        "proto" => { let b = source::compile_files(&[p.to_path_buf()], &[])?; Ok(Loaded { pool: pool_of(&b)?, config: None, config_path: None, desc_bytes: b, desc_path: None, proto_path: Some(p.to_path_buf()) }) }
        _ => { let b = std::fs::read(p)?; Ok(Loaded { pool: pool_of(&b).map_err(|e| anyhow!("{src}: {e}"))?, config: None, config_path: None, desc_bytes: b, desc_path: Some(p.to_path_buf()), proto_path: None }) }
    }
}
/// true when src names something load_local can read (so call/info can tell it from host:port)
pub fn is_local(src: &str) -> bool { Path::new(src).exists() }

/// Did-you-mean for a method or service name.
pub fn suggest(want: &str, have: &[String]) -> String {
    let w = want.to_lowercase();
    let mut scored: Vec<(usize, &String)> = have.iter().map(|h| (lev(&w, &h.to_lowercase()).min(lev(&w, &h.rsplit(['/', '.']).next().unwrap_or(h).to_lowercase())), h)).collect();
    scored.sort();
    let best: Vec<&String> = scored.iter().filter(|(d, _)| *d <= (w.len() / 2).max(3)).take(3).map(|(_, h)| *h).collect();
    if best.is_empty() { format!("available: {}", have.iter().take(8).cloned().collect::<Vec<_>>().join(", ")) } else { format!("did you mean {}?", best.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" or ")) }
}
fn lev(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() { let mut cur = vec![i]; for j in 1..=b.len() { cur.push((prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + (a[i - 1] != b[j - 1]) as usize)); } prev = cur; }
    prev[b.len()]
}
pub fn _cap(s: &str) -> String { cap(s) }
