//! OpenAPI 3 / Swagger 2 (already parsed to JSON) -> proto3 service with google.api.http annotations and per-method http mappings.
//! Request messages are flat: path params, query params and (when the body is an object) the body properties side by side.
use super::*;
use serde_json::{json, Map, Value};

#[derive(Default, Clone)]
pub struct Opts { pub package: Option<String>, pub service: Option<String>, pub stem: Option<String>, pub base_url: Option<String> }

#[derive(Clone)]
struct Shape { ty: Ty, repeated: bool, map: Option<(Ty, Ty)>, optional: bool }
impl Shape { fn of(ty: Ty) -> Shape { Shape { ty, repeated: false, map: None, optional: false } } }
struct Scope { msg: String, enums: Vec<EnumSpec> }

struct Cx<'a> {
    doc: &'a Value, pkg: String, msgs: Vec<MsgSpec>, enums: Vec<EnumSpec>, names: BTreeSet<String>, values: BTreeSet<String>,
    done: BTreeMap<String, Shape>, notes: Vec<String>,
}

fn s_of<'v>(v: &'v Value, k: &str) -> Option<&'v str> { v.get(k).and_then(Value::as_str) }
fn note(c: &mut Cx, n: String) { if !c.notes.contains(&n) { c.notes.push(n); } }

impl<'a> Cx<'a> {
    fn uniq(&mut self, base: &str) -> String {
        let b = pascal(base);
        let mut n = b.clone(); let mut i = 2;
        while self.names.contains(&n) { n = format!("{b}{i}"); i += 1; }
        self.names.insert(n.clone());
        n
    }
    fn full(&self, n: &str) -> String { format!("{}.{}", self.pkg, n) }
    fn resolve(&self, r: &str) -> Option<&'a Value> { let d: &'a Value = self.doc; d.pointer(r.trim_start_matches('#')) }
    fn object_like(&self, s: &Value) -> bool {
        if let Some(r) = s_of(s, "$ref") { return self.resolve(r).map(|t| self.object_like(t)).unwrap_or(false); }
        s.get("properties").map(|p| p.as_object().map(|o| !o.is_empty()).unwrap_or(false)).unwrap_or(false) || s.get("allOf").is_some()
    }
    fn collect_props(&self, s: &'a Value, out: &mut BTreeMap<String, &'a Value>, depth: usize) {
        if depth > 16 { return; }
        if let Some(r) = s_of(s, "$ref") { if let Some(t) = self.resolve(r) { self.collect_props(t, out, depth + 1); } return; }
        if let Some(a) = s.get("allOf").and_then(Value::as_array) { for p in a { self.collect_props(p, out, depth + 1); } }
        if let Some(p) = s.get("properties").and_then(Value::as_object) { for (k, v) in p { out.insert(k.clone(), v); } }
    }

    fn ref_shape(&mut self, r: &str, depth: usize) -> anyhow::Result<Shape> {
        let comp = r.rsplit('/').next().unwrap_or(r).to_string();
        if let Some(s) = self.done.get(&comp) { return Ok(s.clone()); }
        let Some(target) = self.resolve(r) else { bail!("unresolved reference {r}") };
        if self.object_like(target) || target.get("oneOf").is_some() || target.get("anyOf").is_some() {
            let name = self.uniq(&comp);
            let sh = Shape::of(Ty::Msg(self.full(&name)));
            self.done.insert(comp, sh.clone());
            self.message_named(&name, target, depth + 1)?;
            return Ok(sh);
        }
        if target.get("enum").and_then(Value::as_array).map(|a| a.iter().all(Value::is_string) && !a.is_empty()).unwrap_or(false) && matches!(s_of(target, "type"), None | Some("string")) {
            let name = self.uniq(&comp);
            let vals = enum_values(target);
            let e = self.enum_spec(&name, &vals, &self.values.clone(), s_of(target, "description"));
            for (n, _) in &e.values { self.values.insert(n.clone()); }
            self.enums.push(e);
            let sh = Shape::of(Ty::Enum(self.full(&name)));
            self.done.insert(comp, sh.clone());
            return Ok(sh);
        }
        let mut sc = Scope { msg: self.full(&pascal(&comp)), enums: vec![] };
        let sh = self.shape(target, &comp, &mut sc, depth + 1)?;
        if !sc.enums.is_empty() { self.enums.extend(sc.enums); }
        self.done.insert(comp, sh.clone());
        Ok(sh)
    }

    fn enum_spec(&mut self, name: &str, vals: &[String], taken: &BTreeSet<String>, comment: Option<&str>) -> EnumSpec {
        let up = name.to_ascii_uppercase();
        let mut vs: Vec<String> = Vec::new();
        for v in vals { let i = ident(v); if i != *v { note(self, format!("enum {name}: value {v:?} is spelled {i} in the proto (JSON from the backend will not match until mapped)")); } if !vs.contains(&i) { vs.push(i); } }
        let clash = vs.iter().any(|v| taken.contains(v) || self.names.contains(v));
        let mut values = vec![(format!("{up}_UNSPECIFIED"), 0)];
        for (i, v) in vs.iter().enumerate() { values.push((if clash { format!("{up}_{v}") } else { v.clone() }, i as i32 + 1)); }
        EnumSpec { name: name.into(), values, comment: comment.map(String::from) }
    }

    fn message_named(&mut self, name: &str, s: &'a Value, depth: usize) -> anyhow::Result<()> {
        let full = self.full(name);
        let mut m = MsgSpec { name: name.into(), comment: s_of(s, "description").map(String::from), ..Default::default() };
        let mut sc = Scope { msg: full, enums: vec![] };
        if let Some(arr) = ["oneOf", "anyOf"].iter().find_map(|k| s.get(*k).and_then(Value::as_array)) {
            let branches: Vec<&Value> = arr.iter().filter(|b| s_of(b, "type") != Some("null")).collect();
            m.oneofs.push("value".into());
            let mut used = BTreeSet::new();
            for (i, b) in branches.iter().enumerate() {
                let base = s_of(b, "$ref").map(|r| r.rsplit('/').next().unwrap_or("").to_string()).unwrap_or_else(|| s_of(b, "type").map(|t| format!("{t}_value")).unwrap_or_else(|| format!("option{}", i + 1)));
                let mut fname = ident(&base); fname = fname[..1].to_ascii_lowercase() + &fname[1..];
                while !used.insert(fname.clone()) { fname.push('_'); }
                let mut sh = self.shape(b, &format!("{name}{}", pascal(&fname)), &mut sc, depth + 1)?;
                if sh.repeated || sh.map.is_some() { sh = self.wrap_list(sh, &format!("{name}{}", pascal(&fname))); }
                let mut f = FieldSpec::new(&fname, sh.ty); f.oneof = Some(0);
                m.fields.push(f);
            }
            m.enums = sc.enums; self.msgs.push(m);
            return Ok(());
        }
        let mut props = BTreeMap::new();
        self.collect_props(s, &mut props, 0);
        let mut taken = BTreeSet::new();
        for (p, ps) in props {
            let sh = self.shape(ps, &format!("{name}{}", pascal(&p)), &mut sc, depth + 1)?;
            m.fields.push(field_of(&p, sh, ps, &mut taken));
        }
        m.enums = sc.enums;
        self.msgs.push(m);
        Ok(())
    }

    /// a message holding one repeated/map field, for places proto forbids them (list of lists, oneof member, map value)
    fn wrap_list(&mut self, sh: Shape, hint: &str) -> Shape {
        let name = self.uniq(&format!("{hint}List"));
        let mut f = FieldSpec::new(if sh.map.is_some() { "values" } else { "items" }, sh.ty); f.repeated = sh.repeated; f.map = sh.map;
        self.msgs.push(MsgSpec { name: name.clone(), fields: vec![f], ..Default::default() });
        Shape::of(Ty::Msg(self.full(&name)))
    }

    fn shape(&mut self, s: &'a Value, ctx: &str, sc: &mut Scope, depth: usize) -> anyhow::Result<Shape> {
        if depth > 30 { return Ok(Shape::of(Ty::wkt("Value"))); }
        if let Some(r) = s_of(s, "$ref") { return self.ref_shape(r, depth); }
        let mut optional = s.get("nullable") == Some(&Value::Bool(true));
        for k in ["oneOf", "anyOf"] {
            if let Some(arr) = s.get(k).and_then(Value::as_array) {
                let branches: Vec<&'a Value> = arr.iter().filter(|b| s_of(b, "type") != Some("null")).collect();
                if branches.len() < arr.len() { optional = true; }
                if branches.len() == 1 { let mut sh = self.shape(branches[0], ctx, sc, depth + 1)?; sh.optional |= optional; return Ok(sh); }
                if branches.len() > 1 { let name = self.uniq(ctx); self.message_named(&name, s, depth + 1)?; return Ok(Shape { optional, ..Shape::of(Ty::Msg(self.full(&name))) }); }
            }
        }
        if let Some(a) = s.get("allOf").and_then(Value::as_array) {
            if a.len() == 1 && s.get("properties").is_none() { let mut sh = self.shape(&a[0], ctx, sc, depth + 1)?; sh.optional |= optional; return Ok(sh); }
            let name = self.uniq(ctx); self.message_named(&name, s, depth + 1)?; return Ok(Shape::of(Ty::Msg(self.full(&name))));
        }
        let ty = match s.get("type") {
            Some(Value::String(t)) => Some(t.clone()),
            Some(Value::Array(a)) => { if a.iter().any(|x| x == "null") { optional = true; } a.iter().filter_map(Value::as_str).find(|t| *t != "null").map(String::from) }
            _ => None,
        };
        let fmt = s_of(s, "format").unwrap_or("");
        let sh = match ty.as_deref() {
            Some("string") | None if s.get("enum").and_then(Value::as_array).map(|a| !a.is_empty() && a.iter().all(Value::is_string)).unwrap_or(false) => {
                let name = pascal(ctx.rsplit(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or("Enum"));
                let mut en = name.clone(); let mut i = 2;
                while sc.enums.iter().any(|e| e.name == en) { en = format!("{name}{i}"); i += 1; }
                let taken: BTreeSet<String> = sc.enums.iter().flat_map(|e| e.values.iter().map(|v| v.0.clone())).collect();
                let e = self.enum_spec(&en, &enum_values(s), &taken, s_of(s, "description"));
                let t = Ty::Enum(format!("{}.{}", sc.msg, en));
                sc.enums.push(e);
                Shape::of(t)
            }
            Some("string") => Shape::of(match fmt { "date-time" => Ty::wkt("Timestamp"), "byte" | "binary" => Ty::Scalar(t::BYTES), _ => Ty::Scalar(t::STRING) }),
            Some("integer") => Shape::of(Ty::Scalar(if fmt == "int64" { t::INT64 } else { t::INT32 })),
            Some("number") => Shape::of(Ty::Scalar(if fmt == "float" { 2 } else { t::DOUBLE })),
            Some("boolean") => Shape::of(Ty::Scalar(t::BOOL)),
            Some("array") => {
                let items = s.get("items").cloned().unwrap_or(json!({}));
                let items: &'a Value = Box::leak(Box::new(items));
                let inner = self.shape(items, &format!("{ctx}Item"), sc, depth + 1)?;
                if inner.repeated || inner.map.is_some() { let w = self.wrap_list(inner, ctx); Shape { repeated: true, ..w } } else { Shape { repeated: true, optional: false, ..inner } }
            }
            _ if s.get("properties").is_some() => { let name = self.uniq(ctx); self.message_named(&name, s, depth + 1)?; Shape::of(Ty::Msg(self.full(&name))) }
            Some("object") | None => match s.get("additionalProperties") {
                Some(ap) if ap.is_object() && !ap.as_object().map(Map::is_empty).unwrap_or(true) => {
                    let ap: &'a Value = ap;
                    let mut v = self.shape(ap, &format!("{ctx}Value"), sc, depth + 1)?;
                    if v.repeated || v.map.is_some() { v = self.wrap_list(v, &format!("{ctx}Value")); }
                    Shape { ty: Ty::Scalar(t::STRING), repeated: false, map: Some((Ty::Scalar(t::STRING), v.ty)), optional: false }
                }
                _ => if ty.is_some() { Shape::of(Ty::wkt("Struct")) } else { Shape::of(Ty::wkt("Value")) },
            },
            Some(other) => { note_unknown(self, other); Shape::of(Ty::wkt("Value")) }
        };
        Ok(Shape { optional: optional || sh.optional, ..sh })
    }
}
fn note_unknown(c: &mut Cx, t: &str) { note(c, format!("unknown schema type {t:?} mapped to google.protobuf.Value")); }

fn enum_values(s: &Value) -> Vec<String> { s.get("enum").and_then(Value::as_array).map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default() }

fn field_of(prop: &str, sh: Shape, schema: &Value, taken: &mut BTreeSet<String>) -> FieldSpec {
    let mut name = ident(prop);
    while !taken.insert(name.clone()) { name.push('_'); }
    let is_msg = matches!(sh.ty, Ty::Msg(_));
    FieldSpec { name, json: Some(prop.to_string()), repeated: sh.repeated, optional: sh.optional && !sh.repeated && sh.map.is_none() && !is_msg, map: sh.map, ty: sh.ty, oneof: None, comment: s_of(schema, "description").map(String::from) }
}

fn status_name(code: u16) -> Option<&'static str> {
    Some(match code { 400 => "INVALID_ARGUMENT", 401 => "UNAUTHENTICATED", 403 => "PERMISSION_DENIED", 404 => "NOT_FOUND", 409 => "ALREADY_EXISTS", 412 => "FAILED_PRECONDITION", 422 => "INVALID_ARGUMENT", 429 => "RESOURCE_EXHAUSTED", 500 => "INTERNAL", 501 => "UNIMPLEMENTED", 503 => "UNAVAILABLE", 504 => "DEADLINE_EXCEEDED", _ => return None })
}

fn server_base(doc: &Value) -> Option<String> {
    if let Some(u) = doc.pointer("/servers/0/url").and_then(Value::as_str) {
        let mut u = u.to_string();
        if let Some(vars) = doc.pointer("/servers/0/variables").and_then(Value::as_object) { for (k, v) in vars { if let Some(d) = s_of(v, "default") { u = u.replace(&format!("{{{k}}}"), d); } } }
        return Some(u);
    }
    if let Some(h) = s_of(doc, "host") {
        let scheme = doc.get("schemes").and_then(Value::as_array).and_then(|a| a.iter().filter_map(Value::as_str).find(|s| *s == "https").or_else(|| a.first().and_then(Value::as_str))).unwrap_or("https");
        return Some(format!("{scheme}://{h}{}", s_of(doc, "basePath").unwrap_or("")));
    }
    s_of(doc, "basePath").map(String::from)
}

fn json_schema_of<'a>(c: &Cx<'a>, container: &'a Value) -> Option<&'a Value> {
    let container = if let Some(r) = s_of(container, "$ref") { c.resolve(r)? } else { container };
    if let Some(s) = container.get("schema") { return Some(s); }
    let content = container.get("content")?.as_object()?;
    let pick = content.iter().find(|(k, _)| k.contains("json")).or_else(|| content.iter().next())?;
    pick.1.get("schema")
}

pub fn convert(doc: &Value, o: &Opts) -> anyhow::Result<Pulled> {
    let paths = doc.get("paths").and_then(Value::as_object).ok_or_else(|| anyhow!("not an OpenAPI/Swagger document: no \"paths\" object"))?;
    let title = doc.pointer("/info/title").and_then(Value::as_str).unwrap_or("api");
    let pkg = o.package.clone().unwrap_or_else(|| lower_pkg(title));
    let stem = o.stem.clone().unwrap_or_else(|| lower_pkg(title));
    let mut c = Cx { doc, pkg: pkg.clone(), msgs: vec![], enums: vec![], names: BTreeSet::new(), values: BTreeSet::new(), done: BTreeMap::new(), notes: vec![], };
    let svc_name = o.service.clone().unwrap_or_else(|| { let p = pascal(title); if p.ends_with("Service") || p.ends_with("Api") || p.ends_with("API") { p } else { format!("{p}Service") } });
    let svc_name = svc_name.rsplit('.').next().unwrap().to_string();
    c.names.insert(svc_name.clone());
    let base = o.base_url.clone().or_else(|| server_base(doc)).unwrap_or_default();
    let base = base.trim_end_matches('/').to_string();
    if base.is_empty() { note(&mut c, "no servers/host in the spec: set backend.http (or pass --base-url)".into()); }
    let mut svc = SvcSpec { name: svc_name.clone(), comment: doc.pointer("/info/description").and_then(Value::as_str).map(String::from), ..Default::default() };
    let mut http = BTreeMap::new();
    let mut used_methods = BTreeSet::new();
    for (path, item) in paths {
        let Some(item_o) = item.as_object() else { continue };
        for verb in ["get", "put", "post", "delete", "patch"] {
            let Some(op) = item_o.get(verb) else { continue };
            let mut params: Vec<&Value> = Vec::new();
            for src in [item_o.get("parameters"), op.get("parameters")].into_iter().flatten().filter_map(Value::as_array) {
                for p in src {
                    let p = if let Some(r) = s_of(p, "$ref") { match c.resolve(r) { Some(t) => t, None => continue } } else { p };
                    params.retain(|q| !(s_of(q, "name") == s_of(p, "name") && s_of(q, "in") == s_of(p, "in")));
                    params.push(p);
                }
            }
            let mname = {
                let base_name = match s_of(op, "operationId") { Some(id) => pascal(id), None => {
                    let segs: Vec<String> = path.split('/').filter(|s| !s.is_empty()).map(|s| if s.starts_with('{') { format!("By{}", pascal(s)) } else { pascal(s) }).collect();
                    format!("{}{}", pascal(verb), segs.join(""))
                } };
                let mut n = base_name.clone(); let mut i = 2;
                while !used_methods.insert(n.clone()) { n = format!("{base_name}{i}"); i += 1; }
                n
            };
            let req_name = c.uniq(&format!("{mname}Request"));
            let req_full = c.full(&req_name);
            let mut sc = Scope { msg: req_full, enums: vec![] };
            let mut req = MsgSpec { name: req_name.clone(), ..Default::default() };
            let mut taken = BTreeSet::new();
            let mut path_t = path.clone();
            let mut query = Vec::new();
            let mut body_schema: Option<&Value> = None;
            for p in &params {
                let (Some(pn), Some(loc)) = (s_of(p, "name"), s_of(p, "in")) else { continue };
                match loc {
                    "path" | "query" => {
                        let schema = p.get("schema").unwrap_or(p);
                        let mut sh = c.shape(schema, &format!("{req_name}{}", pascal(pn)), &mut sc, 1)?;
                        if loc == "path" { sh.optional = false; }
                        if sh.map.is_some() { sh = Shape::of(Ty::wkt("Struct")); }
                        let mut f = field_of(pn, sh, p, &mut taken);
                        if loc == "path" { path_t = path_t.replace(&format!("{{{pn}}}"), &format!("{{{}}}", f.name)); }
                        else { query.push(f.name.clone()); }
                        f.comment = f.comment.or_else(|| s_of(schema, "description").map(String::from));
                        req.fields.push(f);
                    }
                    "body" => body_schema = p.get("schema"),
                    "header" | "cookie" => note(&mut c, format!("{verb} {path}: {loc} parameter {pn:?} is not part of the request message; put it in the method's http.headers")),
                    _ => note(&mut c, format!("{verb} {path}: {loc} parameter {pn:?} (form data) is not supported")),
                }
            }
            if let Some(rb) = op.get("requestBody") { body_schema = json_schema_of(&c, rb); }
            let has_body = body_schema.is_some() && matches!(verb, "post" | "put" | "patch" | "delete");
            if has_body {
                let b = body_schema.unwrap();
                if c.object_like(b) {
                    let mut props = BTreeMap::new(); c.collect_props(b, &mut props, 0);
                    for (p, ps) in props {
                        let sh = c.shape(ps, &format!("{req_name}{}", pascal(&p)), &mut sc, 1)?;
                        req.fields.push(field_of(&p, sh, ps, &mut taken));
                    }
                } else {
                    let sh = c.shape(b, &format!("{req_name}Body"), &mut sc, 1)?;
                    if sh.repeated || sh.map.is_some() { note(&mut c, format!("{verb} {path}: body is an array/map; it is wrapped in field \"body\" but the backend expects the bare JSON")); }
                    req.fields.push(field_of("body", sh, b, &mut taken));
                }
            }
            let input = if req.fields.is_empty() { c.names.remove(&req_name); "google.protobuf.Empty".to_string() } else {
                req.enums = sc.enums; req.comment = Some(format!("{} {path}", verb.to_uppercase()));
                c.msgs.push(req); c.full(&req_name)
            };
            // response
            let mut out_wrap = None;
            let mut codes: Vec<u16> = Vec::new();
            let mut rsp_schema: Option<&Value> = None;
            if let Some(rs) = op.get("responses").and_then(Value::as_object) {
                for (k, v) in rs {
                    if let Ok(n) = k.parse::<u16>() { if n >= 400 { codes.push(n); } if (200..300).contains(&n) && rsp_schema.is_none() { rsp_schema = json_schema_of(&c, v); } }
                    else if k == "default" && rsp_schema.is_none() { rsp_schema = json_schema_of(&c, v); }
                }
            }
            let output = match rsp_schema {
                None => "google.protobuf.Empty".to_string(),
                Some(s) => {
                    let hint = format!("{mname}Response");
                    let wname = pascal(&hint);
                    let mut rsc = Scope { msg: c.full(&wname), enums: vec![] };
                    let sh = c.shape(s, &hint, &mut rsc, 1)?;
                    match (&sh.ty, sh.repeated, sh.map.is_some()) {
                        (Ty::Msg(n), false, false) if !n.starts_with("google.protobuf.") || n.ends_with("Empty") => n.clone(),
                        _ => {
                            let wn = c.uniq(&hint);
                            out_wrap = Some(if sh.map.is_some() { "values" } else if sh.repeated { "items" } else { "value" });
                            let mut f = FieldSpec::new(out_wrap.unwrap(), sh.ty); f.repeated = sh.repeated; f.map = sh.map;
                            c.msgs.push(MsgSpec { name: wn.clone(), fields: vec![f], enums: rsc.enums, comment: Some("wrapper: the backend returns a bare JSON value".into()), ..Default::default() });
                            if out_wrap == Some("value") && wn != wname { note(&mut c, format!("response of {mname} wrapped under a different name {wn}")); }
                            c.full(&wn)
                        }
                    }
                }
            };
            let key = format!("{pkg}.{svc_name}/{mname}");
            let url = if base.is_empty() { path_t.clone() } else { format!("{base}{path_t}") };
            let mut err = Map::new();
            for code in &codes { if let Some(n) = status_name(*code) { err.insert(code.to_string(), json!(n)); } }
            let mut h = json!({ "method": verb.to_uppercase(), "url": url, "headers": {}, "body": if has_body { "json" } else { "none" }, "errorMap": err });
            if !query.is_empty() { h["query"] = json!(query); }
            if let Some(w) = out_wrap { h["responseWrap"] = json!(w); }
            http.insert(key, h);
            svc.methods.push(MethodSpec { name: mname, input, output, client_streaming: false, server_streaming: false, http: Some(HttpRuleX::new(verb, &path_t, has_body.then_some("*"))),
                comment: s_of(op, "summary").or_else(|| s_of(op, "description")).map(|s| s.lines().next().unwrap_or("").to_string()) });
        }
    }
    if svc.methods.is_empty() { bail!("the spec has no operations (get/put/post/delete/patch under paths)"); }
    let file = FileSpec { name: format!("{stem}.proto"), package: pkg, messages: c.msgs, enums: c.enums, services: vec![svc] };
    let set = assemble(vec![file.to_bytes()?])?;
    pool_of(&set)?;
    Ok(Pulled { stem, set, http, backend: (!base.is_empty()).then(|| json!({"http": base})), notes: c.notes, origin: format!("OpenAPI/Swagger spec {title:?}"), ..Default::default() })
}
