//! Message inference from sample JSON (merged across samples), and best-effort Postman / HAR collections built on it.
use super::*;
use serde_json::{json, Value};

#[derive(Clone, Debug, PartialEq)]
pub enum JT { Null, Bool, Int, Float, Str, Time, Arr(Box<JT>), Obj(BTreeMap<String, JT>), Mixed }

fn is_time(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() >= 20 && b[4] == b'-' && b[7] == b'-' && b[10] == b'T' && b[13] == b':' && b[16] == b':' && (s.ends_with('Z') || s[19..].contains(['+', '-'])) && b[..4].iter().all(u8::is_ascii_digit)
}
pub fn jt_of(v: &Value) -> JT {
    match v {
        Value::Null => JT::Null, Value::Bool(_) => JT::Bool,
        Value::Number(n) => if n.is_i64() || n.is_u64() { JT::Int } else { JT::Float },
        Value::String(s) => if is_time(s) { JT::Time } else { JT::Str },
        Value::Array(a) => JT::Arr(Box::new(a.iter().map(jt_of).reduce(merge).unwrap_or(JT::Null))),
        Value::Object(o) => JT::Obj(o.iter().map(|(k, v)| (k.clone(), jt_of(v))).collect()),
    }
}
pub fn merge(a: JT, b: JT) -> JT {
    use JT::*;
    match (a, b) {
        (a, b) if a == b => a,
        (Null, x) | (x, Null) => x,
        (Int, Float) | (Float, Int) => Float,
        (Str, Time) | (Time, Str) => Str,
        (Arr(a), Arr(b)) => Arr(Box::new(merge(*a, *b))),
        (Obj(mut a), Obj(b)) => { for (k, v) in b { let m = match a.remove(&k) { Some(x) => merge(x, v), None => v }; a.insert(k, m); } Obj(a) }
        _ => Mixed,
    }
}

pub struct Infer { pub pkg: String, pub msgs: Vec<MsgSpec>, names: BTreeSet<String> }
impl Infer {
    pub fn new(pkg: &str) -> Infer { Infer { pkg: pkg.into(), msgs: vec![], names: BTreeSet::new() } }
    pub fn reserve(&mut self, n: &str) -> String { let b = pascal(n); let mut x = b.clone(); let mut i = 2; while self.names.contains(&x) { x = format!("{b}{i}"); i += 1; } self.names.insert(x.clone()); x }
    pub fn full(&self, n: &str) -> String { format!("{}.{}", self.pkg, n) }
    fn scalar(&mut self, j: &JT, hint: &str) -> (Ty, bool) {
        match j {
            JT::Bool => (Ty::Scalar(t::BOOL), false), JT::Int => (Ty::Scalar(t::INT64), false), JT::Float => (Ty::Scalar(t::DOUBLE), false), JT::Str => (Ty::Scalar(t::STRING), false),
            JT::Time => (Ty::wkt("Timestamp"), false), JT::Null | JT::Mixed => (Ty::wkt("Value"), false),
            JT::Obj(_) => { let n = self.message(hint, j); (Ty::Msg(self.full(&n)), false) }
            JT::Arr(_) => (Ty::wkt("Value"), true),
        }
    }
    /// Builds a message from the merged sample type; returns its (unique) name.
    pub fn message(&mut self, hint: &str, j: &JT) -> String {
        let name = self.reserve(hint);
        let JT::Obj(props) = j else { return name };
        let mut m = MsgSpec { name: name.clone(), ..Default::default() };
        let mut taken = BTreeSet::new();
        for (k, v) in props {
            let mut fname = ident(k); while !taken.insert(fname.clone()) { fname.push('_'); }
            let h = format!("{name}{}", pascal(k));
            let mut f = FieldSpec::new(&fname, Ty::Scalar(t::STRING)); f.json = Some(k.clone());
            match v {
                JT::Arr(inner) => {
                    f.repeated = true;
                    match &**inner {
                        JT::Arr(_) => { let w = self.reserve(&format!("{h}List")); let (t, _) = self.scalar(&JT::Null, &h); let _ = t;
                            self.msgs.push(MsgSpec { name: w.clone(), fields: vec![{ let mut x = FieldSpec::new("items", Ty::wkt("Value")); x.repeated = true; x }], ..Default::default() }); f.ty = Ty::Msg(self.full(&w)); }
                        other => { f.ty = self.scalar(other, &format!("{h}Item")).0; }
                    }
                }
                other => f.ty = self.scalar(other, &h).0,
            }
            m.fields.push(f);
        }
        self.msgs.push(m);
        name
    }
}

pub fn merge_samples(samples: &[Value]) -> JT {
    let mut it = samples.iter().flat_map(|s| match s { Value::Array(a) if !a.is_empty() && a.iter().all(Value::is_object) => a.clone(), o => vec![o.clone()] }).map(|v| jt_of(&v));
    it.next().map(|f| it.fold(f, merge)).unwrap_or(JT::Null)
}

pub struct JsonOpts { pub message: String, pub service: String, pub method: String, pub request: Vec<Value>, pub samples: Vec<Value>, pub stem: Option<String> }

/// `--from-json`: rpc Method(Empty or inferred request) returns (inferred message).
pub fn from_samples(o: &JsonOpts) -> anyhow::Result<Pulled> {
    if o.samples.is_empty() { bail!("no JSON samples given"); }
    let (pkg, msg) = o.message.rsplit_once('.').map(|(p, m)| (p.to_string(), m.to_string())).unwrap_or(("api".into(), o.message.clone()));
    let (spkg, svc) = o.service.rsplit_once('.').map(|(p, m)| (p.to_string(), m.to_string())).unwrap_or((pkg.clone(), o.service.clone()));
    if spkg != pkg { bail!("--name and --service must share a package ({pkg} vs {spkg})"); }
    let mut inf = Infer::new(&pkg);
    let j = merge_samples(&o.samples);
    if !matches!(j, JT::Obj(_)) { bail!("samples must be JSON objects (or an array of objects)"); }
    let out = inf.message(&msg, &j);
    let input = if o.request.is_empty() { "google.protobuf.Empty".to_string() } else {
        let rj = merge_samples(&o.request); if !matches!(rj, JT::Obj(_)) { bail!("request samples must be JSON objects"); }
        let n = inf.message(&format!("{}Request", pascal(&o.method)), &rj); inf.full(&n)
    };
    let stem = o.stem.clone().unwrap_or_else(|| lower_pkg(&svc));
    let output = inf.full(&out);
    let file = FileSpec { name: format!("{stem}.proto"), package: pkg.clone(), messages: inf.msgs, enums: vec![], services: vec![SvcSpec { name: svc.clone(), methods: vec![MethodSpec { name: o.method.clone(), input, output, client_streaming: false, server_streaming: false, http: None, comment: Some(format!("inferred from {} sample(s)", o.samples.len())) }], comment: None }] };
    let set = assemble(vec![file.to_bytes()?])?; pool_of(&set)?;
    let key = format!("{pkg}.{svc}/{}", o.method);
    let mut p = Pulled { stem, set, origin: format!("{} JSON sample(s)", o.samples.len()), notes: vec!["types inferred from samples: int64 for integers, double for decimals, Timestamp for RFC 3339 strings".into()], ..Default::default() };
    p.responses.insert(key, o.samples[0].clone());
    Ok(p)
}

// ---- Postman / HAR (best effort) ------------------------------------------------------------------------

struct Req { name: String, method: String, url: String, path: String, query: Vec<String>, body: Vec<Value>, responses: Vec<Value> }

fn split_url(u: &str) -> (String, String, Vec<String>) {
    let (rest, q) = u.split_once('?').map(|(a, b)| (a, Some(b))).unwrap_or((u, None));
    let (origin, path) = match rest.find("://") { Some(i) => match rest[i + 3..].find('/') { Some(j) => (rest[..i + 3 + j].to_string(), rest[i + 3 + j..].to_string()), None => (rest.to_string(), "/".into()) }, None => (String::new(), if rest.starts_with('/') || rest.starts_with('{') { rest.to_string() } else { format!("/{rest}") }) };
    let query = q.map(|q| q.split('&').filter_map(|p| p.split('=').next()).filter(|s| !s.is_empty()).map(String::from).collect()).unwrap_or_default();
    (origin, path, query)
}
fn templ_segment(s: &str, n: &mut usize) -> String {
    let id = !s.is_empty() && (s.chars().all(|c| c.is_ascii_digit()) || (s.len() >= 16 && s.chars().all(|c| c.is_ascii_hexdigit() || c == '-')));
    if id { *n += 1; if *n == 1 { "{id}".into() } else { format!("{{id{n}}}") } } else { s.to_string() }
}

fn collect_postman(items: &[Value], out: &mut Vec<Req>, vars: &BTreeMap<String, String>) {
    for it in items {
        if let Some(sub) = it.get("item").and_then(Value::as_array) { collect_postman(sub, out, vars); continue; }
        let Some(r) = it.get("request") else { continue };
        let method = r.get("method").and_then(Value::as_str).unwrap_or("GET").to_uppercase();
        let raw = match r.get("url") { Some(Value::String(s)) => s.clone(), Some(u) => u.get("raw").and_then(Value::as_str).unwrap_or("").to_string(), None => String::new() };
        let mut raw = raw;
        for (k, v) in vars { raw = raw.replace(&format!("{{{{{k}}}}}"), v); }
        let (origin, path, mut query) = split_url(&raw);
        let path = path.split('/').map(|s| if let Some(p) = s.strip_prefix(':') { format!("{{{p}}}") } else { s.to_string() }).collect::<Vec<_>>().join("/");
        if let Some(q) = r.pointer("/url/query").and_then(Value::as_array) { for p in q { if let Some(k) = p.get("key").and_then(Value::as_str) { if !query.contains(&k.to_string()) { query.push(k.into()); } } } }
        let body = r.pointer("/body/raw").and_then(Value::as_str).and_then(|s| serde_json::from_str::<Value>(s).ok()).into_iter().collect();
        let responses = it.get("response").and_then(Value::as_array).map(|a| a.iter().filter_map(|x| x.get("body").and_then(Value::as_str)).filter_map(|s| serde_json::from_str::<Value>(s).ok()).collect()).unwrap_or_default();
        out.push(Req { name: it.get("name").and_then(Value::as_str).unwrap_or("Call").to_string(), method, url: origin, path, query, body, responses });
    }
}
fn collect_har(doc: &Value, out: &mut Vec<Req>) {
    let Some(entries) = doc.pointer("/log/entries").and_then(Value::as_array) else { return };
    for e in entries {
        let method = e.pointer("/request/method").and_then(Value::as_str).unwrap_or("GET").to_uppercase();
        let Some(url) = e.pointer("/request/url").and_then(Value::as_str) else { continue };
        let (origin, path, query) = split_url(url);
        let mut n = 0; let path = path.split('/').map(|s| templ_segment(s, &mut n)).collect::<Vec<_>>().join("/");
        let json_in = |p: &str| e.pointer(p).and_then(Value::as_str).and_then(|s| serde_json::from_str::<Value>(s).ok());
        let mime = e.pointer("/response/content/mimeType").and_then(Value::as_str).unwrap_or("");
        if !mime.is_empty() && !mime.contains("json") { continue; }
        out.push(Req { name: String::new(), method, url: origin, path, query, body: json_in("/request/postData/text").into_iter().collect(), responses: json_in("/response/content/text").into_iter().collect() });
    }
}

/// Postman v2.x collection (`is_har = false`) or HAR. Requests with the same method and path template are merged.
pub fn from_collection(doc: &Value, is_har: bool, pkg: &str, svc: &str, stem: Option<String>) -> anyhow::Result<Pulled> {
    let mut reqs = Vec::new();
    let mut vars = BTreeMap::new();
    if is_har { collect_har(doc, &mut reqs); } else {
        for v in doc.get("variable").and_then(Value::as_array).into_iter().flatten() { if let (Some(k), Some(x)) = (v.get("key").and_then(Value::as_str), v.get("value").and_then(Value::as_str)) { vars.insert(k.to_string(), x.to_string()); } }
        collect_postman(doc.get("item").and_then(Value::as_array).map(Vec::as_slice).unwrap_or(&[]), &mut reqs, &vars);
    }
    if reqs.is_empty() { bail!("no usable requests found in the {}", if is_har { "HAR (only JSON responses are kept)" } else { "Postman collection" }); }
    let mut groups: BTreeMap<(String, String), Vec<&Req>> = BTreeMap::new();
    for r in &reqs { groups.entry((r.method.clone(), r.path.clone())).or_default().push(r); }
    let mut inf = Infer::new(pkg);
    let mut svcs = SvcSpec { name: svc.into(), comment: Some("BEST EFFORT: generated from recorded requests; types are inferred from the examples seen".into()), ..Default::default() };
    let mut http = BTreeMap::new(); let mut responses = BTreeMap::new();
    let mut used = BTreeSet::new(); let mut origin = String::new();
    for ((method, path), rs) in &groups {
        let first = rs[0];
        if origin.is_empty() { origin = first.url.clone(); }
        let base = if !first.name.is_empty() { pascal(&first.name) } else {
            format!("{}{}", pascal(&method.to_lowercase()), path.split('/').filter(|s| !s.is_empty()).map(|s| if s.starts_with('{') { format!("By{}", pascal(s)) } else { pascal(s) }).collect::<String>())
        };
        let mut mname = base.clone(); let mut i = 2; while !used.insert(mname.clone()) { mname = format!("{base}{i}"); i += 1; }
        // request: path variables, query keys (strings), merged JSON body
        let mut fields: Vec<FieldSpec> = Vec::new();
        let mut taken = BTreeSet::new();
        let mut path_t = path.clone();
        for seg in path.split('/').filter(|s| s.starts_with('{') && s.ends_with('}')) { let n = ident(&seg[1..seg.len() - 1]); taken.insert(n.clone()); fields.push(FieldSpec::new(&n, Ty::Scalar(t::STRING))); }
        let mut qnames = Vec::new();
        for q in rs.iter().flat_map(|r| r.query.iter()).collect::<BTreeSet<_>>() { let mut n = ident(q); while !taken.insert(n.clone()) { n.push('_'); } let mut f = FieldSpec::new(&n, Ty::Scalar(t::STRING)); f.json = Some(q.clone()); fields.push(f); qnames.push(n); }
        let bodies: Vec<Value> = rs.iter().flat_map(|r| r.body.clone()).collect();
        let has_body = !bodies.is_empty();
        if has_body { if let JT::Obj(props) = merge_samples(&bodies) {
            for (k, v) in props { let mut n = ident(&k); while !taken.insert(n.clone()) { n.push('_'); }
                let mut f = FieldSpec::new(&n, Ty::Scalar(t::STRING)); f.json = Some(k.clone());
                let hh = format!("{mname}Request{}", pascal(&k));
                match &v { JT::Arr(inner) => { f.repeated = true; f.ty = inf.scalar(inner, &hh).0; } o => f.ty = inf.scalar(o, &hh).0 }
                fields.push(f); }
        } }
        let input = if fields.is_empty() { "google.protobuf.Empty".to_string() } else { let n = inf.reserve(&format!("{mname}Request")); inf.msgs.push(MsgSpec { name: n.clone(), fields, ..Default::default() }); inf.full(&n) };
        let resp: Vec<Value> = rs.iter().flat_map(|r| r.responses.clone()).collect();
        let mut wrap = None;
        let output = match resp.first() { None => "google.protobuf.Empty".to_string(), Some(_) => {
            let j = merge_samples(&resp);
            match j { JT::Obj(_) => { let n = inf.message(&format!("{mname}Response"), &j); inf.full(&n) }
                JT::Arr(inner) => { wrap = Some("items"); let n = inf.reserve(&format!("{mname}Response")); let (t, _) = inf.scalar(&inner, &format!("{n}Item"));
                    let mut f = FieldSpec::new("items", t); f.repeated = true; inf.msgs.push(MsgSpec { name: n.clone(), fields: vec![f], ..Default::default() }); inf.full(&n) }
                _ => "google.protobuf.Empty".to_string() } } };
        for seg in path.split('/').filter(|s| s.starts_with('{')) { let n = ident(&seg[1..seg.len() - 1]); path_t = path_t.replace(seg, &format!("{{{n}}}")); }
        let key = format!("{pkg}.{svc}/{mname}");
        let url = if first.url.is_empty() { path_t.clone() } else { format!("{}{}", first.url, path_t) };
        let mut h = json!({"method": method, "url": url, "headers": {}, "body": if has_body { "json" } else { "none" }, "errorMap": {}});
        if !qnames.is_empty() { h["query"] = json!(qnames); }
        if let Some(w) = wrap { h["responseWrap"] = json!(w); }
        http.insert(key.clone(), h);
        if let Some(r) = resp.first() { responses.insert(key, r.clone()); }
        svcs.methods.push(MethodSpec { name: mname, input, output, client_streaming: false, server_streaming: false, http: Some(HttpRuleX::new(method, &path_t, has_body.then_some("*"))), comment: Some(format!("{method} {path}")) });
    }
    let stem = stem.unwrap_or_else(|| lower_pkg(svc));
    let file = FileSpec { name: format!("{stem}.proto"), package: pkg.into(), messages: inf.msgs, enums: vec![], services: vec![svcs] };
    let set = assemble(vec![file.to_bytes()?])?; pool_of(&set)?;
    Ok(Pulled { stem, set, http, responses, backend: (!origin.is_empty()).then(|| json!({"http": origin})),
        notes: vec![format!("BEST EFFORT ({}): request/response types are inferred from recorded examples; path ids are guessed, path/query values are strings", if is_har { "HAR" } else { "Postman" })],
        origin: format!("{} (best effort)", if is_har { "HAR capture" } else { "Postman collection" }), ..Default::default() })
}
