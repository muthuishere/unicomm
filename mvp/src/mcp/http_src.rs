//! HTTP upstreams as MCP tools: OpenAPI 3 / Swagger 2 documents (one tool per operation) and plain `http:METHOD:URL` endpoint tools.
use super::auth::Credential;
use super::grpc_src::Common;
use super::redact::pct_encode;
use super::tools::{sanitize_name, Exec, Output, RawTool};
use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Map, Value};
use std::sync::Arc;

pub struct Loaded { pub spec: Value, pub base_url: String, pub spec_host: Option<String> }

fn host_of_url(u: &str) -> Option<String> { super::http::split_url(u).ok().map(|x| x.1) }

/// Reads an OpenAPI/Swagger document (URL or file; JSON only) and works out the API base URL.
pub async fn load(spec_ref: &str, c: &Common, base_flag: Option<&str>, cred: Option<&Arc<Credential>>) -> Result<Loaded> {
    let (text, spec_host, spec_url) = if spec_ref.starts_with("http://") || spec_ref.starts_with("https://") {
        let host = host_of_url(spec_ref);
        let mut headers = vec![];
        if let (Some(cr), Some(h)) = (cred, &host) { if let Ok(i) = cr.inject(h).await { headers.extend(i.headers); } }
        let r = c.http.request("GET", spec_ref, &headers, None, 8 << 20).await.with_context(|| "fetch the OpenAPI document")?;
        if r.status / 100 != 2 { bail!("OpenAPI document: HTTP {}", r.status); }
        (r.text(), host, Some(spec_ref.to_string()))
    } else { (std::fs::read_to_string(spec_ref).with_context(|| format!("read {spec_ref}"))?, None, None) };
    let spec: Value = serde_json::from_str(&text).map_err(|_| anyhow!("OpenAPI document is not JSON (YAML is not supported yet; convert it with e.g. yq -o=json)"))?;
    let base = if let Some(b) = base_flag { b.trim_end_matches('/').to_string() }
    else if let Some(s) = spec.pointer("/servers/0/url").and_then(|s| s.as_str()) {
        if s.starts_with("http://") || s.starts_with("https://") { s.trim_end_matches('/').to_string() }
        else if let Some(u) = &spec_url { let (sc, h, p, _) = super::http::split_url(u)?; let hp = if (sc == "https" && p == 443) || (sc == "http" && p == 80) { h } else { format!("{h}:{p}") }; format!("{sc}://{hp}{}", if s.starts_with('/') { s.to_string() } else { format!("/{s}") }).trim_end_matches('/').to_string() }
        else { bail!("the document's server URL {s:?} is relative; pass --base-url") }
    } else if let Some(h) = spec.get("host").and_then(|h| h.as_str()) {
        let sc = spec.pointer("/schemes/0").and_then(|s| s.as_str()).unwrap_or("https");
        format!("{sc}://{h}{}", spec.get("basePath").and_then(|b| b.as_str()).unwrap_or("").trim_end_matches('/'))
    } else if let Some(u) = &spec_url { let (sc, h, p, _) = super::http::split_url(u)?; format!("{sc}://{h}:{p}") }
    else { bail!("no servers[0] in the document; pass --base-url") };
    Ok(Loaded { spec, base_url: base, spec_host })
}

fn resolve<'a>(spec: &'a Value, v: &'a Value) -> &'a Value {
    let mut cur = v;
    for _ in 0..8 { match cur.get("$ref").and_then(|r| r.as_str()).and_then(|r| r.strip_prefix('#')) { Some(p) => match spec.pointer(p) { Some(t) => cur = t, None => return cur }, None => return cur } }
    cur
}

/// Rewrites local schema refs to #/$defs/NAME and copies the reachable definitions into `defs`.
fn lift_refs(v: &mut Value, spec: &Value, defs: &mut Map<String, Value>, depth: usize) {
    if depth > 40 { return; }
    match v {
        Value::Object(m) => {
            if let Some(Value::String(r)) = m.get("$ref").cloned() {
                if let Some(name) = r.strip_prefix("#/components/schemas/").or_else(|| r.strip_prefix("#/definitions/")) {
                    let name = name.to_string();
                    if !defs.contains_key(&name) {
                        defs.insert(name.clone(), Value::Null);
                        if let Some(t) = spec.pointer(r.strip_prefix('#').unwrap()) { let mut t = t.clone(); lift_refs(&mut t, spec, defs, depth + 1); defs.insert(name.clone(), t); }
                    }
                    m.insert("$ref".into(), format!("#/$defs/{name}").into());
                }
            }
            for (_, x) in m.iter_mut() { lift_refs(x, spec, defs, depth + 1); }
        }
        Value::Array(a) => for x in a { lift_refs(x, spec, defs, depth + 1) },
        _ => {}
    }
}

const METHODS: &[&str] = &["get", "put", "post", "delete", "patch", "head", "options"];

pub fn tools(label: &str, l: &Loaded, c: &Common, cred: Option<Arc<Credential>>) -> Result<Vec<RawTool>> {
    let spec = &l.spec;
    let paths = spec.get("paths").and_then(|p| p.as_object()).ok_or_else(|| anyhow!("document has no paths"))?;
    // header/query names that carry credentials: never exposed to the model when a credential is configured
    let mut auth_names: Vec<String> = vec!["authorization".into(), "cookie".into()];
    let schemes = spec.pointer("/components/securitySchemes").or_else(|| spec.get("securityDefinitions")).and_then(|s| s.as_object());
    if let Some(s) = schemes { for v in s.values() { if v.get("type").and_then(|t| t.as_str()) == Some("apiKey") { if let Some(n) = v.get("name").and_then(|n| n.as_str()) { auth_names.push(n.to_ascii_lowercase()); } } } }
    let mut out = vec![]; let mut seen = std::collections::HashSet::new();
    for (path, item) in paths {
        for method in METHODS {
            let Some(op) = item.get(*method) else { continue };
            let mut params: Vec<Value> = vec![];
            for p in item.get("parameters").and_then(|p| p.as_array()).into_iter().flatten().chain(op.get("parameters").and_then(|p| p.as_array()).into_iter().flatten()) { params.push(resolve(spec, p).clone()); }
            let mut name = sanitize_name(&op.get("operationId").and_then(|o| o.as_str()).map(String::from).unwrap_or_else(|| format!("{method}_{path}")));
            while !seen.insert(name.clone()) { name.push('_'); }
            let mut defs = Map::new(); let mut props = Map::new(); let mut required: Vec<Value> = vec![];
            let mut plan: Vec<(String, String)> = vec![]; // (name, in)
            for p in &params {
                let (Some(pn), Some(loc)) = (p.get("name").and_then(|n| n.as_str()), p.get("in").and_then(|n| n.as_str())) else { continue };
                if loc == "cookie" { continue; }
                if loc == "body" { let mut s = p.get("schema").cloned().unwrap_or(json!({})); lift_refs(&mut s, spec, &mut defs, 0); props.insert("body".into(), s); if p.get("required") == Some(&json!(true)) { required.push("body".into()); } plan.push(("body".into(), "body".into())); continue; }
                if (loc == "header" || loc == "query") && cred.is_some() && auth_names.contains(&pn.to_ascii_lowercase()) { continue; }
                if loc == "header" && auth_names.contains(&pn.to_ascii_lowercase()) { continue; }
                let mut s = p.get("schema").cloned().unwrap_or_else(|| { let mut o = Map::new(); for k in ["type", "items", "enum", "format"] { if let Some(x) = p.get(k) { o.insert(k.into(), x.clone()); } } if o.is_empty() { json!({"type": "string"}) } else { Value::Object(o) } });
                lift_refs(&mut s, spec, &mut defs, 0);
                if let (Some(d), Some(o)) = (p.get("description"), s.as_object_mut()) { o.insert("description".into(), d.clone()); }
                props.insert(pn.to_string(), s);
                if p.get("required") == Some(&json!(true)) || loc == "path" { required.push(pn.into()); }
                plan.push((pn.to_string(), loc.to_string()));
            }
            if let Some(rb) = op.get("requestBody") {
                let rb = resolve(spec, rb);
                let sch = rb.pointer("/content/application~1json/schema").or_else(|| rb.pointer("/content").and_then(|c| c.as_object()).and_then(|c| c.values().next()).and_then(|v| v.get("schema")));
                let mut s = sch.cloned().unwrap_or(json!({}));
                lift_refs(&mut s, spec, &mut defs, 0);
                props.insert("body".into(), s);
                if rb.get("required") == Some(&json!(true)) { required.push("body".into()); }
                plan.push(("body".into(), "body".into()));
            }
            let mut schema = json!({"type": "object", "properties": props});
            if !required.is_empty() { schema["required"] = Value::Array(required); }
            if !defs.is_empty() { schema["$defs"] = Value::Object(defs); }
            let summary = op.get("summary").and_then(|s| s.as_str()).unwrap_or("");
            let descr = op.get("description").and_then(|s| s.as_str()).unwrap_or("");
            let mut description = format!("{} {}{}", method.to_uppercase(), path, if summary.is_empty() && descr.is_empty() { String::new() } else { format!(" - {}", if descr.is_empty() { summary } else { descr }) });
            if description.len() > 1500 { description.truncate(1500); }
            let read_only = matches!(*method, "get" | "head");
            let exec = http_op(c.clone(), l.base_url.clone(), method.to_uppercase(), path.clone(), plan, cred.clone());
            out.push(RawTool { name, description, schema, kind: "openapi", read_only, destructive: *method == "delete", idempotent: matches!(*method, "get" | "head" | "put" | "delete" | "options"),
                source: label.into(), auth: cred.as_ref().map(|c| c.kind.to_string()), detail: format!("{} {}{}\n{summary}\n{descr}", method.to_uppercase(), l.base_url, path), example: None, exec });
        }
    }
    Ok(out)
}

fn scalar(v: &Value) -> String { match v { Value::String(s) => s.clone(), x => x.to_string() } }

fn http_op(c: Common, base: String, method: String, path: String, plan: Vec<(String, String)>, cred: Option<Arc<Credential>>) -> Exec {
    Arc::new(move |args: Value| {
        let (c, base, method, path, plan, cred) = (c.clone(), base.clone(), method.clone(), path.clone(), plan.clone(), cred.clone());
        Box::pin(async move {
            let mut p = path.clone(); let mut query: Vec<(String, String)> = vec![]; let mut headers: Vec<(String, String)> = vec![]; let mut body: Option<Vec<u8>> = None;
            for (n, loc) in &plan {
                let v = args.get(n);
                match (loc.as_str(), v) {
                    ("path", Some(v)) => p = p.replace(&format!("{{{n}}}"), &pct_encode(&scalar(v))),
                    ("path", None) => return Output::err(format!("missing required path parameter {n:?}"), None),
                    ("query", Some(Value::Array(a))) => for x in a { query.push((n.clone(), scalar(x))) },
                    ("query", Some(v)) => query.push((n.clone(), scalar(v))),
                    ("header", Some(v)) => headers.push((n.clone(), scalar(v))),
                    ("body", Some(v)) => { body = Some(v.to_string().into_bytes()); headers.push(("content-type".into(), "application/json".into())); }
                    _ => {}
                }
            }
            send(&c, &format!("{base}{p}"), &method, query, headers, body, cred.as_ref()).await
        })
    })
}

async fn send(c: &Common, url: &str, method: &str, mut query: Vec<(String, String)>, mut headers: Vec<(String, String)>, body: Option<Vec<u8>>, cred: Option<&Arc<Credential>>) -> Output {
    let host = match super::http::split_url(url) { Ok(u) => u.1, Err(e) => return Output::err(format!("{e:#}"), None) };
    if let Some(cr) = cred { match cr.inject(&host).await { Ok(i) => { headers.extend(i.headers); query.extend(i.query); } Err(e) => return Output::err(format!("{e:#}"), None) } }
    let mut full = url.to_string();
    for (i, (k, v)) in query.iter().enumerate() { full.push(if i == 0 && !url.contains('?') { '?' } else { '&' }); full.push_str(&format!("{}={}", pct_encode(k), pct_encode(v))); }
    match c.http.request(method, &full, &headers, body, c.max_result).await {
        Ok(r) => {
            let kx = Some(r.kx.meta());
            let mut t = r.text(); if r.truncated { t.push_str("\n[response body truncated by --max-result-bytes]"); }
            if r.status / 100 == 2 { Output::ok(t, kx) } else { Output::err(format!("HTTP {}: {t}", r.status), kx) }
        }
        Err(e) => Output::err(format!("{e:#}"), None),
    }
}

/// `http:METHOD:URL`: a single endpoint tool. {name} placeholders in the URL come from the arguments; the remaining
/// arguments become the query (GET/HEAD/DELETE) or the JSON body.
pub fn endpoint_tool(label: &str, method: &str, url: &str, schema: Option<Value>, c: &Common, cred: Option<Arc<Credential>>) -> Result<RawTool> {
    let method = method.to_ascii_uppercase();
    if !["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].contains(&method.as_str()) { bail!("unsupported HTTP method {method}"); }
    super::http::split_url(url)?;
    let read_only = matches!(method.as_str(), "GET" | "HEAD");
    let (c2, url2, m2, cred2) = (c.clone(), url.to_string(), method.clone(), cred.clone());
    let exec: Exec = Arc::new(move |args: Value| {
        let (c, url, method, cred) = (c2.clone(), url2.clone(), m2.clone(), cred2.clone());
        Box::pin(async move {
            let mut rest = args.as_object().cloned().unwrap_or_default();
            let mut u = url.clone();
            for k in rest.keys().cloned().collect::<Vec<_>>() { let ph = format!("{{{k}}}"); if u.contains(&ph) { let v = rest.remove(&k).unwrap(); u = u.replace(&ph, &pct_encode(&scalar(&v))); } }
            if u.contains('{') { return Output::err("the URL has unfilled {placeholders}".into(), None); }
            let (mut query, mut headers, mut body) = (vec![], vec![], None);
            if matches!(method.as_str(), "GET" | "HEAD" | "DELETE") { for (k, v) in rest { query.push((k, scalar(&v))); } }
            else if !rest.is_empty() { body = Some(Value::Object(rest).to_string().into_bytes()); headers.push(("content-type".into(), "application/json".into())); }
            send(&c, &u, &method, query, headers, body, cred.as_ref()).await
        })
    });
    Ok(RawTool { name: label.to_string(), description: format!("HTTP {method} {}", url.split('?').next().unwrap_or(url)), schema: schema.unwrap_or_else(|| json!({"type": "object"})), kind: "http",
        read_only, destructive: method == "DELETE", idempotent: matches!(method.as_str(), "GET" | "HEAD" | "PUT" | "DELETE"), source: label.into(), auth: cred.as_ref().map(|c| c.kind.to_string()), detail: format!("HTTP {method} {url}"), example: None, exec })
}
