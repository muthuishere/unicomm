//! Stateful CRUD over in-memory tables: GetX / ListX / CreateX / UpdateX / DeleteX bound to a table of JSON entities.
use super::config::*;
use super::fake::{hex, uuid, Rng};
use super::http_backend::{lookup, nk, remove_path, scalar, set_path};
use super::sim::MInfo;
use super::*;
use prost_reflect::{DescriptorPool, DynamicMessage, Kind as PK, MessageDescriptor, SerializeOptions};
use serde_json::{json, Value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action { Get, List, Create, Update, Delete }
impl Action {
    pub fn parse(s: &str) -> Option<Action> { Some(match s.to_ascii_lowercase().as_str() { "get" => Action::Get, "list" => Action::List, "create" => Action::Create, "update" => Action::Update, "delete" => Action::Delete, _ => return None }) }
    pub fn name(self) -> &'static str { match self { Action::Get => "get", Action::List => "list", Action::Create => "create", Action::Update => "update", Action::Delete => "delete" } }
}
#[derive(Clone, Debug)]
pub struct Bind { pub table: String, pub action: Action }

fn snake(s: &str) -> String {
    let mut o = String::new();
    for (i, c) in s.chars().enumerate() { if c.is_ascii_uppercase() { if i > 0 { o.push('_'); } o.push(c.to_ascii_lowercase()); } else { o.push(c); } }
    o
}
fn pluralize(s: &str) -> String {
    let b = s.as_bytes();
    if s.ends_with('s') || s.ends_with('x') || s.ends_with("ch") || s.ends_with("sh") { format!("{s}es") }
    else if s.ends_with('y') && b.len() > 1 && !b"aeiou".contains(&b[b.len() - 2]) { format!("{}ies", &s[..s.len() - 1]) }
    else { format!("{s}s") }
}

fn is_empty_msg(m: &MessageDescriptor) -> bool { m.full_name() == "google.protobuf.Empty" }
/// The entity a method's output carries: the message itself when it has an id, else its single message field.
fn entity_of(out: &MessageDescriptor, id: &str) -> Option<MessageDescriptor> {
    if is_empty_msg(out) { return None; }
    if out.get_field_by_name(id).is_some() { return Some(out.clone()); }
    let ms: Vec<_> = out.fields().filter(|f| !f.is_list() && !f.is_map()).filter_map(|f| match f.kind() { PK::Message(m) if !m.full_name().starts_with("google.protobuf.") => Some(m), _ => None }).collect();
    if ms.len() == 1 { Some(ms[0].clone()) } else { Some(out.clone()) }
}
fn list_entity(out: &MessageDescriptor, streaming: bool, id: &str) -> Option<MessageDescriptor> {
    if streaming { return entity_of(out, id); }
    out.fields().find(|f| f.is_list() && !f.is_map()).and_then(|f| match f.kind() { PK::Message(m) => Some(m), _ => None })
}

/// Validates the tables/bindings and adds the --crud naming-convention bindings.
pub fn plan(cfg: &FileCfg, pool: &DescriptorPool, methods: &HashMap<String, MethodPlan>) -> Result<(BTreeMap<String, TableCfg>, HashMap<String, Bind>)> {
    let mut tables = cfg.tables.clone();
    let mut binds = HashMap::new();
    for (name, t) in &tables {
        let m = pool.get_message_by_name(&t.message).ok_or_else(|| anyhow!("table {name}: message {:?} is not in the descriptor set", t.message))?;
        let id = t.id_field.clone().unwrap_or_else(|| "id".into());
        if m.get_field_by_name(&id).is_none() { bail!("table {name}: {} has no field {id:?} (set idField)", t.message); }
        if let Some(s) = &t.id_strategy { if !matches!(s.as_str(), "uuid" | "prefix" | "seq") { bail!("table {name}: idStrategy must be uuid, prefix or seq"); } }
    }
    let find = |path: &str| -> Option<prost_reflect::MethodDescriptor> { let (s, m) = path.split_once('/')?; pool.get_service_by_name(s)?.methods().find(|x| x.name() == m) };
    for (k, b) in &cfg.bindings {
        let path = norm_method(k);
        let m = find(&path).ok_or_else(|| anyhow!("binding {k:?} matches no method in the descriptor set"))?;
        if m.is_client_streaming() { bail!("binding {k:?}: client-streaming methods cannot be CRUD actions"); }
        let action = Action::parse(&b.action).ok_or_else(|| anyhow!("binding {k:?}: action must be get, list, create, update or delete"))?;
        if !tables.contains_key(&b.table) { bail!("binding {k:?}: unknown table {:?}", b.table); }
        binds.insert(path, Bind { table: b.table.clone(), action });
    }
    if cfg.crud.unwrap_or(false) {
        let explicit = |p: &str| methods.get(p).map(|m| m.http.is_some() || !m.rules.is_empty() || !m.sequence.is_empty() || m.error.is_some() || m.response.is_some()).unwrap_or(false);
        let mut all = vec![];
        for svc in pool.services() {
            let n = svc.full_name().to_string();
            if n.starts_with("grpc.health.") || n.starts_with("grpc.reflection.") { continue; }
            for m in svc.methods() { all.push((format!("{n}/{}", m.name()), m)); }
        }
        let parse = |name: &str| -> Option<(Action, String)> {
            for (p, a) in [("Get", Action::Get), ("List", Action::List), ("Create", Action::Create), ("Update", Action::Update), ("Delete", Action::Delete)] {
                if let Some(r) = name.strip_prefix(p) { if r.chars().next().map(|c| c.is_ascii_uppercase()).unwrap_or(false) { return Some((a, r.to_string())); } }
            }
            None
        };
        for pass in 0..2 {
            for (path, m) in &all {
                if binds.contains_key(path) || explicit(path) || m.is_client_streaming() { continue; }
                let Some((a, rest)) = parse(m.name()) else { continue };
                if (pass == 0) == (a == Action::Delete) { continue; }
                let tname = if a == Action::List { snake(&rest) } else { pluralize(&snake(&rest)) };
                let ent = match a { Action::List => list_entity(&m.output(), m.is_server_streaming(), "id"), Action::Delete => tables.get(&tname).and_then(|t| pool.get_message_by_name(&t.message)).or_else(|| entity_of(&m.output(), "id")), _ => entity_of(&m.output(), "id") };
                let Some(ent) = ent else { continue };
                if !tables.contains_key(&tname) {
                    let sing = snake(ent.name());
                    let idf = if ent.get_field_by_name("id").is_some() { "id".to_string() } else if ent.get_field_by_name(&format!("{sing}_id")).is_some() { format!("{sing}_id") } else { continue };
                    tables.insert(tname.clone(), TableCfg { message: ent.full_name().to_string(), id_field: Some(idf), ..Default::default() });
                }
                binds.insert(path.clone(), Bind { table: tname, action: a });
            }
        }
    }
    Ok((tables, binds))
}

// ---- runtime state -----------------------------------------------------------------------------------------------
pub struct Table { pub name: String, pub msg: MessageDescriptor, pub id_field: String, strategy: String, prefix: String, pub rows: Vec<Value>, seq: u64, int_id: bool }
#[derive(Default)]
pub struct Crud { pub tables: BTreeMap<String, Table>, pub loaded: Value, pub state_file: Option<String> }

fn normalize(msg: &MessageDescriptor, v: &Value) -> Result<Value> {
    let m = DynamicMessage::deserialize_with_options(msg.clone(), v.clone(), &prost_reflect::DeserializeOptions::new().deny_unknown_fields(false)).map_err(|e| anyhow!("{}: {e}", msg.full_name()))?;
    m.serialize_with_options(serde_json::value::Serializer, &SerializeOptions::new().use_proto_field_name(true).stringify_64_bit_integers(false).skip_default_fields(true)).map_err(|e| anyhow!("{e}"))
}
fn sid(v: &Value) -> Option<String> { scalar(v).filter(|s| !s.is_empty()) }
fn row_id(t: &Table, row: &Value) -> String { lookup(row, &t.id_field).and_then(sid).unwrap_or_default() }

impl Table {
    fn find(&self, id: &str) -> Option<usize> { self.rows.iter().position(|r| row_id(self, r) == id) }
    fn gen_id(&mut self, seed: u64) -> Value {
        loop {
            self.seq += 1;
            let id = if self.int_id { json!(self.seq) } else {
                let mut r = Rng::keyed(seed, &[self.msg.full_name().as_bytes(), &self.seq.to_le_bytes()]);
                let body = match self.strategy.as_str() { "seq" => self.seq.to_string(), "prefix" => hex(&mut r, 8), _ => uuid(&mut r) };
                Value::String(format!("{}{}", self.prefix, body))
            };
            if sid(&id).map(|s| self.find(&s).is_none()).unwrap_or(true) { return id; }
        }
    }
}

impl Crud {
    /// Adds tables that do not exist yet (seeded, or restored from the state file); existing tables keep their rows.
    pub fn sync(&mut self, cfgs: &BTreeMap<String, TableCfg>, pool: &DescriptorPool, seed: u64) -> Result<()> {
        for (name, c) in cfgs {
            if self.tables.contains_key(name) { continue; }
            let msg = pool.get_message_by_name(&c.message).ok_or_else(|| anyhow!("table {name}: unknown message {}", c.message))?;
            let id_field = c.id_field.clone().unwrap_or_else(|| "id".into());
            let int_id = msg.get_field_by_name(&id_field).map(|f| !matches!(f.kind(), PK::String)).unwrap_or(false);
            let strategy = c.id_strategy.clone().unwrap_or_else(|| "uuid".into());
            let prefix = c.id_prefix.clone().unwrap_or_else(|| if strategy == "prefix" { format!("{}_", name.chars().take(3).collect::<String>()) } else { String::new() });
            let mut t = Table { name: name.clone(), msg: msg.clone(), id_field, strategy, prefix, rows: vec![], seq: 0, int_id };
            if let Some(saved) = self.loaded.get("tables").and_then(|x| x.get(name)) {
                t.rows = saved["rows"].as_array().cloned().unwrap_or_default();
                t.seq = saved["seq"].as_u64().unwrap_or(t.rows.len() as u64);
            } else {
                for (i, s) in c.seed.iter().enumerate() {
                    let mut row = normalize(&msg, s).map_err(|e| anyhow!("table {name} seed[{i}]: {e}"))?;
                    if lookup(&row, &t.id_field).and_then(sid).is_none() { let id = t.gen_id(seed); row.as_object_mut().unwrap().insert(t.id_field.clone(), id); }
                    t.rows.push(row);
                }
                t.seq = t.seq.max(t.rows.len() as u64);
            }
            self.tables.insert(name.clone(), t);
        }
        Ok(())
    }
    pub fn save(&self) {
        let Some(p) = &self.state_file else { return };
        let tables: serde_json::Map<String, Value> = self.tables.iter().map(|(n, t)| (n.clone(), json!({"message": t.msg.full_name(), "rows": t.rows, "seq": t.seq}))).collect();
        let tmp = format!("{p}.tmp");
        if std::fs::write(&tmp, serde_json::to_vec_pretty(&json!({"tables": tables})).unwrap_or_default()).is_ok() { let _ = std::fs::rename(&tmp, p); }
    }
    pub fn to_json(&self) -> Value {
        Value::Object(self.tables.iter().map(|(n, t)| (n.clone(), json!({"message": t.msg.full_name(), "idField": t.id_field, "count": t.rows.len(), "rows": t.rows}))).collect())
    }
}

// ---- executing one call -------------------------------------------------------------------------------------------
fn entity_in(t: &Table, req: &MessageDescriptor, compact: &Value) -> Value {
    if req.full_name() == t.msg.full_name() { return compact.clone(); }
    let subs: Vec<_> = req.fields().filter(|f| !f.is_list() && matches!(f.kind(), PK::Message(m) if m.full_name() == t.msg.full_name())).collect();
    if subs.len() == 1 { return lookup(compact, subs[0].name()).cloned().unwrap_or_else(|| json!({})); }
    let names: std::collections::HashSet<String> = t.msg.fields().map(|f| f.name().to_string()).collect();
    Value::Object(compact.as_object().map(|o| o.iter().filter(|(k, _)| names.contains(*k)).map(|(k, v)| (k.clone(), v.clone())).collect()).unwrap_or_default())
}
fn req_id(t: &Table, req: &MessageDescriptor, full: &Value) -> Option<String> {
    let sing = snake(t.msg.name());
    let mut cands = vec![lookup(full, &t.id_field).and_then(sid), lookup(full, &format!("{sing}_id")).and_then(sid), lookup(full, "name").and_then(sid).map(|n| n.rsplit('/').next().unwrap_or("").to_string())];
    for f in req.fields() { if matches!(f.kind(), PK::Message(m) if m.full_name() == t.msg.full_name()) { cands.push(lookup(full, &format!("{}.{}", f.name(), t.id_field)).and_then(sid)); } }
    cands.into_iter().flatten().find(|s| !s.is_empty())
}
fn out_shape(t: &Table, out: &MessageDescriptor, row: &Value) -> Result<Bytes, Status> {
    let v = if out.full_name() == t.msg.full_name() { row.clone() }
        else if is_empty_msg(out) { json!({}) }
        else if let Some(f) = out.fields().find(|f| !f.is_list() && matches!(f.kind(), PK::Message(m) if m.full_name() == t.msg.full_name())) { json!({ f.name(): row }) }
        else { row.clone() };
    encode_tolerant(out, &v).map_err(|e| Status::new(code::INTERNAL, format!("crud response: {e}")))
}
fn merge(dst: &mut Value, src: &Value, skip: &str) {
    let (Some(d), Some(s)) = (dst.as_object_mut(), src.as_object()) else { return };
    for (k, v) in s {
        if k == skip { continue; }
        match (d.get_mut(k), v) { (Some(x), Value::Object(_)) if x.is_object() => merge(x, v, ""), _ => { d.insert(k.clone(), v.clone()); } }
    }
}
fn loose(a: &Value, b: &str) -> bool { scalar(a).map(|s| s == b).unwrap_or(false) }
const PAGING: [&str; 9] = ["page_size", "page_token", "filter", "order_by", "limit", "offset", "page", "per_page", "show_deleted"];

/// Returns the response messages and whether the table changed.
pub fn exec(c: &mut Crud, seed: u64, mi: &MInfo, b: &Bind, full: &Value, compact: &Value) -> Result<(Vec<Bytes>, bool), Status> {
    let t = c.tables.get_mut(&b.table).ok_or_else(|| Status::new(code::INTERNAL, format!("no table {}", b.table)))?;
    let nf = |id: &str| Status::new(code::NOT_FOUND, format!("{} {id} not found", t.name));
    match b.action {
        Action::Get => {
            let id = req_id(t, &mi.input, full).ok_or_else(|| Status::new(code::INVALID_ARGUMENT, "request carries no id"))?;
            let i = t.find(&id).ok_or_else(|| nf(&id))?;
            Ok((vec![out_shape(t, &mi.output, &t.rows[i])?], false))
        }
        Action::Delete => {
            let id = req_id(t, &mi.input, full).ok_or_else(|| Status::new(code::INVALID_ARGUMENT, "request carries no id"))?;
            let i = t.find(&id).ok_or_else(|| nf(&id))?;
            let row = t.rows.remove(i);
            Ok((vec![out_shape(t, &mi.output, &row)?], true))
        }
        Action::Create => {
            let mut ent = entity_in(t, &mi.input, compact);
            if !ent.is_object() { ent = json!({}); }
            match lookup(&ent, &t.id_field).and_then(sid) {
                Some(id) => if t.find(&id).is_some() { return Err(Status::new(code::ALREADY_EXISTS, format!("{} {id} already exists", t.name))); },
                None => { let id = t.gen_id(seed); ent.as_object_mut().unwrap().insert(t.id_field.clone(), id); }
            }
            let row = normalize(&t.msg, &ent).map_err(|e| Status::new(code::INVALID_ARGUMENT, e.to_string()))?;
            let o = out_shape(t, &mi.output, &row)?;
            t.rows.push(row);
            Ok((vec![o], true))
        }
        Action::Update => {
            let ent = entity_in(t, &mi.input, compact);
            let id = lookup(&ent, &t.id_field).and_then(sid).or_else(|| req_id(t, &mi.input, full)).ok_or_else(|| Status::new(code::INVALID_ARGUMENT, "update needs an id"))?;
            let i = t.find(&id).ok_or_else(|| nf(&id))?;
            let mask: Vec<String> = mi.input.fields().find(|f| matches!(f.kind(), PK::Message(m) if m.full_name() == "google.protobuf.FieldMask")).and_then(|f| lookup(full, f.name()).cloned())
                .map(|v| match v { Value::String(s) => s.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()).collect(), Value::Array(a) => a.iter().filter_map(sid).collect(), _ => vec![] }).unwrap_or_default();
            let idf = t.id_field.clone();
            let msg = t.msg.clone();
            let row = &mut t.rows[i];
            if mask.is_empty() { merge(row, &ent, &idf); } else {
                for p in mask {
                    let mut segs: Vec<String> = p.split('.').map(str::to_string).collect();
                    if let Some(f) = msg.fields().find(|f| nk(f.name()) == nk(&segs[0])) { segs[0] = f.name().to_string(); }
                    let key = segs.join(".");
                    if key == idf { continue; }
                    match lookup(&ent, &key).cloned() { Some(v) => set_path(row, &key, v), None => remove_path(row, &key) }
                }
            }
            let row = row.clone();
            Ok((vec![out_shape(t, &mi.output, &row)?], true))
        }
        Action::List => {
            let mut filters: Vec<(String, String)> = vec![];
            if let Some(o) = compact.as_object() { for (k, v) in o { if !PAGING.contains(&k.as_str()) && t.msg.get_field_by_name(k).is_some() { if let Some(s) = scalar(v) { filters.push((k.clone(), s)); } } } }
            if let Some(f) = lookup(compact, "filter").and_then(|v| v.as_str()) {
                for tok in f.replace(" AND ", " ").replace("&&", " ").split_whitespace() { if let Some((k, v)) = tok.split_once('=') { filters.push((k.trim().to_string(), v.trim_matches(|c| c == '"' || c == '\'').to_string())); } }
            }
            let rows: Vec<&Value> = t.rows.iter().filter(|r| filters.iter().all(|(k, v)| lookup(r, k).map(|x| loose(x, v)).unwrap_or(false))).collect();
            let size = ["page_size", "limit", "per_page"].iter().find_map(|k| lookup(full, k).and_then(|v| v.as_u64())).filter(|n| *n > 0).map(|n| n as usize);
            let start = match lookup(full, "page_token").and_then(sid) { Some(tok) => tok.parse::<usize>().map_err(|_| Status::new(code::INVALID_ARGUMENT, "invalid page_token"))?, None => 0 };
            let end = size.map(|n| (start + n).min(rows.len())).unwrap_or(rows.len());
            let page: Vec<&Value> = rows.iter().skip(start).take(end.saturating_sub(start)).copied().collect();
            let next = (end < rows.len()).then(|| end.to_string());
            if mi.output.full_name() == t.msg.full_name() || (mi.server_streaming() && entity_of(&mi.output, &t.id_field).map(|e| e.full_name() == t.msg.full_name()).unwrap_or(false)) {
                return Ok((page.iter().map(|r| out_shape(t, &mi.output, r)).collect::<Result<_, _>>()?, false));
            }
            let rf = mi.output.fields().find(|f| f.is_list() && matches!(f.kind(), PK::Message(m) if m.full_name() == t.msg.full_name())).ok_or_else(|| Status::new(code::INTERNAL, format!("{} has no repeated {} field", mi.output.full_name(), t.msg.name())))?;
            let mut o = serde_json::Map::new();
            o.insert(rf.name().to_string(), Value::Array(page.iter().map(|r| (*r).clone()).collect()));
            for f in mi.output.fields() {
                match nk(f.name()).as_str() {
                    "nextpagetoken" => { if let Some(n) = &next { o.insert(f.name().to_string(), json!(n)); } }
                    "totalsize" | "total" | "totalcount" | "count" => { o.insert(f.name().to_string(), json!(rows.len())); }
                    _ => {}
                }
            }
            Ok((vec![encode_tolerant(&mi.output, &Value::Object(o)).map_err(|e| Status::new(code::INTERNAL, e))?], false))
        }
    }
}
