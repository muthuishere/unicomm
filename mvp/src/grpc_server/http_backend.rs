//! gRPC -> REST transcoding: request JSON becomes an HTTP call (path params, query or JSON body), the JSON answer
//! becomes the output message, HTTP status becomes grpc-status. Upstream https uses the PQ policy (key exchange reported).
use super::config::*;
use super::*;
use http_body_util::Full;
use prost_reflect::MessageDescriptor;
use serde_json::Value;

// ---- google.api.http annotation (field 72295728 of MethodOptions), read without needing annotations.proto ---------------
#[derive(Clone, PartialEq, prost::Message)]
struct HttpRule {
    #[prost(string, tag = "1")] selector: String,
    #[prost(string, tag = "2")] get: String,
    #[prost(string, tag = "3")] put: String,
    #[prost(string, tag = "4")] post: String,
    #[prost(string, tag = "5")] delete: String,
    #[prost(string, tag = "6")] patch: String,
    #[prost(string, tag = "7")] body: String,
}
#[derive(Clone, PartialEq, prost::Message)]
struct MethodOpts { #[prost(message, optional, tag = "72295728")] http: Option<HttpRule> }

/// The google.api.http binding of a method, if the descriptor carries one.
pub fn annotation_plan(m: &prost_reflect::MethodDescriptor) -> Option<HttpPlan> {
    let raw = m.options().encode_to_vec();
    let r = MethodOpts::decode(raw.as_slice()).ok()?.http?;
    let (method, url) = [("GET", &r.get), ("PUT", &r.put), ("POST", &r.post), ("DELETE", &r.delete), ("PATCH", &r.patch)].into_iter().find(|(_, u)| !u.is_empty()).map(|(m, u)| (m.to_string(), u.clone()))?;
    Some(HttpPlan { method, url, headers: BTreeMap::new(), body: BodySpec::Auto, body_field: Some(r.body), response_map: BTreeMap::new(), error_map: HashMap::new() })
}

/// What a method maps to when only a base URL is known: POST /pkg.Service/Method with the whole request as JSON.
pub fn default_plan(m: &prost_reflect::MethodDescriptor) -> HttpPlan {
    HttpPlan { method: "POST".into(), url: format!("/{}/{}", m.parent_service().full_name(), m.name()), headers: BTreeMap::new(), body: BodySpec::Auto, body_field: None, response_map: BTreeMap::new(), error_map: HashMap::new() }
}

// ---- JSON helpers ---------------------------------------------------------------------------------------------
pub fn nk(s: &str) -> String { s.chars().filter(|c| *c != '_').collect::<String>().to_ascii_lowercase() }
/// Dotted path lookup; a segment matches a key exactly, or ignoring case and underscores (user_id == userId).
pub fn lookup<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    let mut cur = v;
    for seg in path.split('.') {
        let o = cur.as_object()?;
        cur = match o.get(seg) { Some(x) => x, None => { let n = nk(seg); o.iter().find(|(k, _)| nk(k) == n)?.1 } };
    }
    Some(cur)
}
pub fn remove_path(v: &mut Value, path: &str) {
    let segs: Vec<&str> = path.split('.').collect();
    let mut cur = v;
    for (i, seg) in segs.iter().enumerate() {
        let Some(o) = cur.as_object_mut() else { return };
        let key = if o.contains_key(*seg) { seg.to_string() } else { let n = nk(seg); match o.keys().find(|k| nk(k) == n) { Some(k) => k.clone(), None => return } };
        if i + 1 == segs.len() { o.remove(&key); return; }
        cur = o.get_mut(&key).unwrap();
    }
}
pub fn set_path(v: &mut Value, path: &str, val: Value) {
    let mut cur = v;
    let segs: Vec<&str> = path.split('.').collect();
    for (i, seg) in segs.iter().enumerate() {
        if !cur.is_object() { *cur = Value::Object(Default::default()); }
        let o = cur.as_object_mut().unwrap();
        if i + 1 == segs.len() { o.insert(seg.to_string(), val); return; }
        cur = o.entry(seg.to_string()).or_insert_with(|| Value::Object(Default::default()));
    }
}
pub fn scalar(v: &Value) -> Option<String> { match v { Value::String(s) => Some(s.clone()), Value::Number(n) => Some(n.to_string()), Value::Bool(b) => Some(b.to_string()), _ => None } }
fn pct(s: &str, keep_slash: bool) -> String {
    let mut o = String::new();
    for b in s.bytes() { if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') || (keep_slash && b == b'/') { o.push(b as char) } else { o.push_str(&format!("%{b:02X}")) } }
    o
}
fn flatten_query(v: &Value, prefix: &str, out: &mut Vec<(String, String)>) {
    match v {
        Value::Object(o) => for (k, x) in o { flatten_query(x, &if prefix.is_empty() { k.clone() } else { format!("{prefix}.{k}") }, out) },
        Value::Array(a) => for x in a { flatten_query(x, prefix, out) },
        Value::Null => {}
        o => if let Some(s) = scalar(o) { out.push((prefix.to_string(), s)) },
    }
}
/// Replaces {path} (and {path=pattern}) in s. Err(name) for a variable the request does not carry.
fn interp(s: &str, full: &Value, encode: bool, used: &mut Vec<String>) -> Result<String, String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('{') {
        out.push_str(&rest[..i]);
        let Some(j) = rest[i..].find('}') else { out.push_str(&rest[i..]); return Ok(out) };
        let inner = &rest[i + 1..i + j];
        let (name, pat) = match inner.split_once('=') { Some((a, b)) => (a, Some(b)), None => (inner, None) };
        let v = lookup(full, name).and_then(scalar).filter(|s| !s.is_empty()).ok_or_else(|| name.to_string())?;
        used.push(name.to_string());
        out.push_str(&if encode { pct(&v, pat.is_some()) } else { v });
        rest = &rest[i + j + 1..];
    }
    out.push_str(rest);
    Ok(out)
}
fn template(v: &Value, full: &Value) -> Value {
    match v {
        Value::String(s) => {
            if s.len() > 2 && s.starts_with('{') && s.ends_with('}') && !s[1..s.len() - 1].contains(['{', '}']) { if let Some(x) = lookup(full, &s[1..s.len() - 1]) { return x.clone(); } }
            Value::String(interp(s, full, false, &mut vec![]).unwrap_or_else(|_| s.clone()))
        }
        Value::Array(a) => Value::Array(a.iter().map(|x| template(x, full)).collect()),
        Value::Object(o) => Value::Object(o.iter().map(|(k, x)| (k.clone(), template(x, full))).collect()),
        o => o.clone(),
    }
}

// ---- building the request --------------------------------------------------------------------------------------
pub struct Prepared { pub method: String, pub url: String, pub headers: Vec<(String, String)>, pub body: Option<Bytes> }

pub fn prepare(plan: &HttpPlan, base: Option<&str>, full: &Value, compact: &Value, md: &HeaderMap, forward: &[String], stream: bool) -> Result<Prepared, Status> {
    let mut used = vec![];
    let path = interp(&plan.url, full, true, &mut used).map_err(|n| Status::new(code::INVALID_ARGUMENT, format!("path parameter {{{n}}} is missing from the request")))?;
    let mut url = if path.starts_with("http://") || path.starts_with("https://") { path } else {
        let b = base.ok_or_else(|| Status::new(code::INTERNAL, format!("relative http url {path:?} but no base URL")))?;
        format!("{}/{}", b.trim_end_matches('/'), path.trim_start_matches('/'))
    };
    let mut rest = compact.clone();
    for u in &used { remove_path(&mut rest, u); }
    let bodyless = matches!(plan.method.as_str(), "GET" | "DELETE" | "HEAD");
    let (mut query, mut body): (Vec<(String, String)>, Option<Value>) = (vec![], None);
    match &plan.body {
        BodySpec::Template(t) => body = Some(template(t, full)),
        BodySpec::None => flatten_query(&rest, "", &mut query),
        BodySpec::Auto => match plan.body_field.as_deref() {
            _ if bodyless => flatten_query(&rest, "", &mut query),
            None | Some("*") => body = Some(rest),
            Some("") => flatten_query(&rest, "", &mut query),
            Some(f) => { let b = lookup(&rest, f).cloned(); remove_path(&mut rest, f); flatten_query(&rest, "", &mut query); body = Some(b.unwrap_or(Value::Object(Default::default()))); }
        },
    }
    if !query.is_empty() {
        let q: Vec<String> = query.iter().map(|(k, v)| format!("{}={}", pct(k, false), pct(v, false))).collect();
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str(&q.join("&"));
    }
    let mut headers: Vec<(String, String)> = vec![];
    for (k, v) in &plan.headers { headers.push((k.clone(), interp(v, full, false, &mut vec![]).unwrap_or_else(|_| v.clone()))); }
    for name in forward { if let Some(v) = md.get(name.as_str()).and_then(|v| v.to_str().ok()) { headers.push((name.clone(), v.to_string())); } }
    headers.push(("accept".into(), if stream { "application/x-ndjson, text/event-stream, application/json".into() } else { "application/json".into() }));
    let body = body.map(|b| { headers.push(("content-type".into(), "application/json".into())); Bytes::from(b.to_string()) });
    Ok(Prepared { method: plan.method.clone(), url, headers, body })
}

// ---- the HTTP client -------------------------------------------------------------------------------------------
#[derive(Clone, Debug)]
pub struct Upstream { pub url: String, pub status: u16, pub key_exchange: String, pub ms: u64 }

pub struct HttpClient { policy: Policy, ca: Option<String>, tls: std::sync::Mutex<Option<tokio_rustls::TlsConnector>>, pub base: Option<String>, pub timeout: Duration }
pub struct Reply { pub status: u16, pub headers: HeaderMap, pub body: hyper::body::Incoming, pub up: Upstream }

impl HttpClient {
    pub fn new(base: Option<String>, policy: Policy, ca: Option<String>) -> HttpClient { HttpClient { policy, ca, tls: std::sync::Mutex::new(None), base, timeout: Duration::from_secs(30) } }
    fn connector(&self) -> Result<tokio_rustls::TlsConnector, Status> {
        let mut g = self.tls.lock().unwrap();
        if g.is_none() {
            let cfg = client_tls_auth(self.policy.kx(), self.ca.as_deref(), self.ca.is_none(), &[b"http/1.1"], None).map_err(|e| Status::new(code::INTERNAL, format!("upstream TLS config: {e}")))?;
            *g = Some(tokio_rustls::TlsConnector::from(cfg));
        }
        Ok(g.clone().unwrap())
    }

    pub async fn send(&self, p: Prepared, deadline: Option<Instant>) -> Result<Reply, Status> {
        let start = Instant::now();
        let uri: http::Uri = p.url.parse().map_err(|e| Status::new(code::INTERNAL, format!("bad upstream url {}: {e}", p.url)))?;
        let tls = uri.scheme_str() == Some("https");
        let host = uri.host().ok_or_else(|| Status::new(code::INTERNAL, format!("upstream url {} has no host", p.url)))?.trim_matches(|c| c == '[' || c == ']').to_string();
        let port = uri.port_u16().unwrap_or(if tls { 443 } else { 80 });
        let limit = deadline.map(|d| d.saturating_duration_since(Instant::now())).unwrap_or(self.timeout).min(self.timeout.max(Duration::from_millis(1)));
        let limit = if deadline.is_some() { deadline.unwrap().saturating_duration_since(Instant::now()) } else { limit };
        let dl = Status::new(code::DEADLINE_EXCEEDED, format!("upstream {} timed out", p.url));
        let work = async {
            let tcp = tokio::net::TcpStream::connect((host.as_str(), port)).await.map_err(|e| Status::new(code::UNAVAILABLE, format!("upstream {host}:{port}: {e}")))?;
            let _ = tcp.set_nodelay(true);
            let mut kx = "plaintext".to_string();
            let authority = uri.authority().map(|a| a.to_string()).unwrap_or_else(|| host.clone());
            let pq = uri.path_and_query().map(|x| x.to_string()).unwrap_or_else(|| "/".into());
            let mut rb = Request::builder().method(p.method.as_str()).uri(pq).header(header::HOST, authority).header(header::USER_AGENT, "unicomm-grpc-sim");
            for (k, v) in &p.headers { rb = rb.header(k.as_str(), v.as_str()); }
            let req = rb.body(Full::new(p.body.clone().unwrap_or_default())).map_err(|e| Status::new(code::INTERNAL, format!("bad upstream request: {e}")))?;
            let res = if tls {
                let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|e| Status::new(code::INTERNAL, format!("bad upstream host: {e}")))?;
                let t = self.connector()?.connect(name, tcp).await.map_err(|e| Status::new(code::UNAVAILABLE, format!("upstream TLS ({}): {e}", self.policy.name())))?;
                kx = t.get_ref().1.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or("none".into());
                let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(t)).await.map_err(|e| Status::new(code::UNAVAILABLE, format!("upstream http: {e}")))?;
                tokio::spawn(async move { let _ = c.await; });
                s.send_request(req).await
            } else {
                let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tcp)).await.map_err(|e| Status::new(code::UNAVAILABLE, format!("upstream http: {e}")))?;
                tokio::spawn(async move { let _ = c.await; });
                s.send_request(req).await
            }.map_err(|e| Status::new(code::UNAVAILABLE, format!("upstream request: {e}")))?;
            Ok::<_, Status>((res, kx))
        };
        let (res, kx) = tokio::time::timeout(limit, work).await.map_err(|_| dl)??;
        let (parts, body) = res.into_parts();
        let up = Upstream { url: p.url.clone(), status: parts.status.as_u16(), key_exchange: kx, ms: start.elapsed().as_millis() as u64 };
        event(serde_json::json!({"ts": now_ms(), "event": "upstream", "method": p.method, "url": up.url, "status": up.status, "key_exchange": up.key_exchange, "post_quantum": up.key_exchange.contains("MLKEM"), "ms": up.ms}));
        Ok(Reply { status: up.status, headers: parts.headers, body, up })
    }
}

// ---- response handling -----------------------------------------------------------------------------------------
pub fn map_status(http: u16, em: &HashMap<u16, i32>) -> i32 {
    if let Some(c) = em.get(&http) { return *c; }
    match http {
        400 => code::INVALID_ARGUMENT, 401 => code::UNAUTHENTICATED, 403 => code::PERMISSION_DENIED, 404 => code::NOT_FOUND,
        408 | 504 => code::DEADLINE_EXCEEDED, 409 => code::ALREADY_EXISTS, 412 => code::FAILED_PRECONDITION, 429 => code::RESOURCE_EXHAUSTED,
        499 => code::CANCELLED, 501 => code::UNIMPLEMENTED, 502 | 503 => code::UNAVAILABLE, 500..=599 => code::INTERNAL, 400..=499 => code::FAILED_PRECONDITION,
        _ => code::UNKNOWN,
    }
}

pub async fn read_body(r: &mut Reply, max: usize) -> Result<Bytes, Status> {
    let mut buf = BytesMut::new();
    while let Some(f) = r.body.frame().await {
        let f = f.map_err(|e| Status::new(code::UNAVAILABLE, format!("upstream body: {e}")))?;
        if let Ok(d) = f.into_data() { buf.extend_from_slice(&d); if buf.len() > max { return Err(Status::new(code::RESOURCE_EXHAUSTED, "upstream body too large")); } }
    }
    Ok(buf.freeze())
}

pub fn error_status(r: &Reply, body: &Bytes, plan: &HttpPlan) -> Status {
    let text = String::from_utf8_lossy(body);
    let msg = serde_json::from_str::<Value>(&text).ok().and_then(|v| lookup(&v, "message").or_else(|| lookup(&v, "error")).and_then(scalar)).unwrap_or_else(|| text.chars().take(200).collect());
    Status::new(map_status(r.status, &plan.error_map), format!("upstream HTTP {}: {}", r.status, msg.trim()))
}

fn apply_map(v: &mut Value, map: &BTreeMap<String, String>) {
    for (from, to) in map {
        let Some(x) = lookup(v, from).cloned() else { continue };
        remove_path(v, from);
        if to == "." || to.is_empty() { if let (Some(t), Some(src)) = (v.as_object_mut(), x.as_object()) { for (k, y) in src { t.insert(k.clone(), y.clone()); } } } else { set_path(v, to, x); }
    }
}

/// One JSON value -> one encoded output message (unknown fields ignored). A bare array becomes the message's only repeated field.
pub fn to_message(out: &MessageDescriptor, mut v: Value, map: &BTreeMap<String, String>) -> Result<Bytes, Status> {
    apply_map(&mut v, map);
    if v.is_array() {
        let reps: Vec<_> = out.fields().filter(|f| f.is_list()).collect();
        if reps.len() == 1 { v = serde_json::json!({ reps[0].name(): v }); }
    }
    if v.is_null() { v = Value::Object(Default::default()); }
    encode_tolerant(out, &v).map_err(|e| Status::new(code::INTERNAL, format!("upstream JSON does not fit {}: {e}", out.full_name())))
}

pub fn unary_body(out: &MessageDescriptor, body: &Bytes, plan: &HttpPlan) -> Result<Bytes, Status> {
    let text = String::from_utf8_lossy(body);
    if text.trim().is_empty() { return to_message(out, Value::Object(Default::default()), &plan.response_map); }
    let v = match serde_json::from_str::<Value>(&text) {
        Ok(v) => v,
        Err(_) => text.lines().find(|l| !l.trim().is_empty()).and_then(|l| serde_json::from_str(l.trim()).ok()).ok_or_else(|| Status::new(code::INTERNAL, "upstream body is not JSON"))?,
    };
    to_message(out, v, &plan.response_map)
}

#[derive(Clone, Copy, PartialEq)]
enum Mode { Sse, Ndjson, Json }
struct Dec { body: hyper::body::Incoming, buf: Vec<u8>, mode: Mode, pend: std::collections::VecDeque<Result<Bytes, Status>>, done: bool, out: MessageDescriptor, map: BTreeMap<String, String> }

impl Dec {
    fn push_json(&mut self, text: &str) {
        let t = text.trim();
        if t.is_empty() { return; }
        match serde_json::from_str::<Value>(t) {
            Ok(v) => { let r = to_message(&self.out, v, &self.map); self.pend.push_back(r); }
            Err(e) => { self.pend.push_back(Err(Status::new(code::INTERNAL, format!("upstream sent invalid JSON: {e}")))); self.done = true; }
        }
    }
    fn drain(&mut self, last: bool) {
        match self.mode {
            Mode::Ndjson => {
                while let Some(i) = self.buf.iter().position(|b| *b == b'\n') { let line: Vec<u8> = self.buf.drain(..=i).collect(); self.push_json(&String::from_utf8_lossy(&line)); if self.done { return; } }
                if last && !self.buf.is_empty() { let l = std::mem::take(&mut self.buf); self.push_json(&String::from_utf8_lossy(&l)); }
            }
            Mode::Sse => {
                loop {
                    let s = String::from_utf8_lossy(&self.buf).replace("\r\n", "\n");
                    let ev = match s.find("\n\n") { Some(i) => Some((s[..i].to_string(), i + 2)), None if last && !s.trim().is_empty() => Some((s.clone(), s.len())), _ => None };
                    let Some((ev, used)) = ev else { break };
                    self.buf = s.as_bytes()[used.min(s.len())..].to_vec();
                    let data: Vec<&str> = ev.lines().filter_map(|l| l.strip_prefix("data:")).map(|d| d.strip_prefix(' ').unwrap_or(d)).collect();
                    let data = data.join("\n");
                    if data.trim() == "[DONE]" { self.done = true; return; }
                    self.push_json(&data);
                    if self.done { return; }
                }
            }
            Mode::Json => if last {
                let text = String::from_utf8_lossy(&std::mem::take(&mut self.buf)).to_string();
                match serde_json::from_str::<Value>(text.trim()) {
                    Ok(Value::Array(a)) => for x in a { let r = to_message(&self.out, x, &self.map); self.pend.push_back(r); },
                    Ok(v) => { let r = to_message(&self.out, v, &self.map); self.pend.push_back(r); }
                    Err(_) => { self.mode = Mode::Ndjson; self.buf = text.into_bytes(); self.drain(true); }
                }
            },
        }
    }
}

/// Server-streaming answer: NDJSON, SSE, or one JSON document (an array is a sequence of messages).
pub fn into_stream(r: Reply, out: MessageDescriptor, map: BTreeMap<String, String>) -> MsgStream {
    let ct = r.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
    let mode = if ct.contains("event-stream") { Mode::Sse } else if ct.contains("ndjson") || ct.contains("jsonl") || ct.contains("x-json-stream") { Mode::Ndjson } else { Mode::Json };
    let st = Dec { body: r.body, buf: vec![], mode, pend: Default::default(), done: false, out, map };
    stream::unfold(st, |mut st| async move {
        loop {
            if let Some(m) = st.pend.pop_front() { if m.is_err() { st.done = true; st.pend.clear(); } return Some((m, st)); }
            if st.done { return None; }
            match st.body.frame().await {
                Some(Ok(f)) => { if let Ok(d) = f.into_data() { st.buf.extend_from_slice(&d); st.drain(false); } }
                Some(Err(e)) => { st.done = true; return Some((Err(Status::new(code::UNAVAILABLE, format!("upstream body: {e}"))), st)); }
                None => { st.done = true; st.drain(true); }
            }
        }
    }).boxed()
}
