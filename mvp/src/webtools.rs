//! Web versions of the CLIs (public demo only): request ("pqcurl in the browser"), cbom for one endpoint, compare.
//! Every entry point takes a check::Guard; the public server always passes Guard::Strict (https/wss only, ports 443 and
//! 8443-8446, public IPs only) and the code dials the one validated IP, never re-resolving. Prototype, not audited.
use crate::check::{parse_target, resolve, Guard, Target};
use crate::{cbom, client_tls, is_pq, quic_client, quic_conn_group, quic_cipher, Policy};
use anyhow::{anyhow, bail, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use serde_json::{json, Map, Value};
use std::net::SocketAddr;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;

pub const BODY_CAP: usize = 256 * 1024;
const REQ_BODY_CAP: usize = 64 * 1024;
const FORBIDDEN_HEADERS: &[&str] = &["host", "connection", "transfer-encoding", "content-length", "upgrade", "te", "trailer", "keep-alive", "expect", "http2-settings"];

#[derive(Clone, Debug)]
pub struct ReqSpec { pub url: String, pub method: String, pub headers: Vec<(String, String)>, pub body: String, pub policy: Policy, pub protocol: String }

fn policy_of(s: &str) -> Result<Policy> { Policy::parse(s).ok_or_else(|| anyhow!("unknown policy {s}: use hybrid, pq-required, cnsa2 or classical")) }

/// Validate the JSON body of POST /api/request. Errors are the caller's fault (HTTP 400).
pub fn parse_spec(v: &Value) -> Result<ReqSpec> {
    let url = v["url"].as_str().ok_or_else(|| anyhow!("url is required"))?.to_string();
    if url.len() > 2048 { bail!("url too long"); }
    let method = v["method"].as_str().unwrap_or("GET").to_ascii_uppercase();
    if !["GET", "POST", "PUT", "DELETE", "HEAD"].contains(&method.as_str()) { bail!("method must be GET, POST, PUT, DELETE or HEAD"); }
    let protocol = v["protocol"].as_str().unwrap_or("auto").to_ascii_lowercase();
    if !["auto", "h1", "h2", "h3", "ws"].contains(&protocol.as_str()) { bail!("protocol must be auto, h1, h2, h3 or ws"); }
    let policy = policy_of(v["policy"].as_str().unwrap_or("hybrid"))?;
    let body = v["body"].as_str().unwrap_or("").to_string();
    if body.len() > REQ_BODY_CAP { bail!("body too large (max {} KiB)", REQ_BODY_CAP / 1024); }
    let mut headers = Vec::new();
    if let Some(h) = v.get("headers").filter(|h| !h.is_null()) {
        let m = h.as_object().ok_or_else(|| anyhow!("headers must be an object"))?;
        if m.len() > 20 { bail!("at most 20 headers"); }
        let mut total = 0;
        for (k, val) in m {
            let val = val.as_str().ok_or_else(|| anyhow!("header values must be strings"))?;
            let lk = k.to_ascii_lowercase();
            if FORBIDDEN_HEADERS.contains(&lk.as_str()) || lk.starts_with("proxy-") || lk.starts_with("sec-websocket") { bail!("header {k} is set by the tool and cannot be overridden"); }
            http::HeaderName::from_bytes(k.as_bytes()).map_err(|_| anyhow!("invalid header name {k}"))?;
            http::HeaderValue::from_str(val).map_err(|_| anyhow!("invalid value for header {k}"))?;
            total += k.len() + val.len();
            headers.push((k.clone(), val.to_string()));
        }
        if total > 8 * 1024 { bail!("headers too large"); }
    }
    Ok(ReqSpec { url, method, headers, body, policy, protocol })
}

#[derive(Default)]
struct Resp { status: u16, protocol: String, group: String, cipher: String, version: String, cert: Option<cbom::CertInfo>, headers: Vec<(String, String)>, body: Vec<u8>, truncated: bool,
    connect_ms: u128, hs_ms: u128, ws: Option<Vec<String>> }

fn err_json(code: &str, msg: impl Into<String>) -> Value {
    json!({"ok": false, "error_code": code, "error": msg.into(), "status": 0, "protocol": "", "key_exchange": "", "cipher": "", "post_quantum": false, "tls_version": "",
        "cert": Value::Null, "headers": {}, "body": "", "body_truncated": false, "timing_ms": {"connect": 0, "handshake": 0, "total": 0}})
}
/// Map an error text to a stable code. PQ_REQUIRED = the peer could not satisfy a PQ policy (no common ML-KEM group).
fn classify(e: &str, p: Policy) -> &'static str {
    let l = e.to_ascii_lowercase();
    if l.contains("timed out") || l.contains("timeout") { "TIMEOUT" }
    else if l.contains("unknownissuer") || l.contains("badsignature") || l.contains("invalid peer certificate") || l.contains("certnotvalid") || l.contains("notvalidforname") || l.contains("expired") || l.contains("unsupportedsignature") { "CERT" }
    else if l.contains("connect failed") || l.contains("cannot resolve") { "CONNECT" }
    else if p.requires_pq() && (l.contains("handshake") || l.contains("alert") || l.contains("nokxgroupsincommon") || l.contains("peer is incompatible") || l.contains("connection closed") || l.contains("reset")) { "PQ_REQUIRED" }
    else if l.contains("bad request") || l.contains("invalid") { "BAD_REQUEST" }
    else { "ERROR" }
}

fn resp_json(r: Resp, total_ms: u128) -> Value {
    let mut headers = Map::new();
    for (k, v) in r.headers.into_iter().take(100) {
        match headers.get_mut(&k) { Some(Value::String(s)) => { s.push_str(", "); s.push_str(&v); } _ => { headers.insert(k, Value::String(v)); } }
    }
    let cert = r.cert.map(|c| json!({"subject": c.subject, "issuer": c.issuer, "sig_alg": c.sig_alg,
        "key": if c.key_detail.is_empty() { c.key_alg.clone() } else { format!("{} {}", c.key_alg, c.key_detail) }, "not_after": c.not_after})).unwrap_or(Value::Null);
    let mut v = json!({"ok": true, "status": r.status, "protocol": r.protocol, "key_exchange": r.group, "cipher": r.cipher, "post_quantum": is_pq(&r.group), "tls_version": r.version,
        "cert": cert, "headers": headers, "body": String::from_utf8_lossy(&r.body), "body_truncated": r.truncated,
        "timing_ms": {"connect": r.connect_ms, "handshake": r.hs_ms, "total": total_ms}});
    if let Some(w) = r.ws { v["ws_messages"] = json!(w); }
    v
}

async fn read_body<B>(mut b: B) -> Result<(Vec<u8>, bool)> where B: hyper::body::Body<Data = Bytes> + Unpin, B::Error: std::fmt::Display {
    let mut out = Vec::new();
    while let Some(f) = b.frame().await { // every frame, so the connection is not left half-read; but never keep more than the cap
        let f = f.map_err(|e| anyhow!("body: {e}"))?;
        if let Ok(d) = f.into_data() {
            if out.len() + d.len() > BODY_CAP { out.extend_from_slice(&d[..BODY_CAP - out.len()]); return Ok((out, true)); }
            out.extend_from_slice(&d);
        }
    }
    Ok((out, false))
}

fn build_req(spec: &ReqSpec, t: &Target, h1: bool) -> Result<hyper::Request<Full<Bytes>>> {
    let uri = if h1 { t.path.clone() } else { format!("https://{}{}", t.host_header(), t.path) };
    let body = if spec.method == "GET" || spec.method == "HEAD" { Bytes::new() } else { Bytes::from(spec.body.clone().into_bytes()) };
    let mut req = hyper::Request::builder().method(spec.method.as_str()).uri(uri).body(Full::new(body)).map_err(|e| anyhow!("invalid request: {e}"))?;
    let h = req.headers_mut();
    if h1 { h.insert(http::header::HOST, http::HeaderValue::from_str(&t.host_header())?); }
    h.insert(http::header::USER_AGENT, http::HeaderValue::from_static(concat!("unicomm-web/", env!("CARGO_PKG_VERSION"))));
    h.insert(http::header::ACCEPT, http::HeaderValue::from_static("*/*"));
    for (k, v) in &spec.headers { h.insert(http::HeaderName::from_bytes(k.as_bytes())?, http::HeaderValue::from_str(v)?); }
    Ok(req)
}

fn cert_of(c: &rustls::ClientConnection) -> Option<cbom::CertInfo> {
    c.peer_certificates().and_then(|v| v.first()).and_then(|d| cbom::parse_cert(d.as_ref()).ok())
}

async fn request_inner(spec: &ReqSpec, t: &Target, addr: SocketAddr, to: Duration) -> Result<Resp> {
    let kx = spec.policy.kx();
    let proto = if spec.protocol == "ws" || t.wss() { "ws" } else { spec.protocol.as_str() };
    if proto == "h3" { return h3_request(spec, t, addr, to).await; }
    let alpn: Vec<&[u8]> = match proto { "h2" => vec![b"h2"], "h1" | "ws" => vec![b"http/1.1"], _ => vec![b"h2", b"http/1.1"] };
    let cfg = client_tls(kx, None, true, &alpn)?;
    let sni = ServerName::try_from(t.host.clone()).map_err(|_| anyhow!("invalid server name"))?;
    let c0 = Instant::now();
    let tcp = tokio::time::timeout(to, TcpStream::connect(addr)).await.map_err(|_| anyhow!("connect timed out"))?.map_err(|e| anyhow!("connect failed: {e}"))?;
    let connect_ms = c0.elapsed().as_millis();
    let h0 = Instant::now();
    let tls = tokio::time::timeout(to, tokio_rustls::TlsConnector::from(cfg).connect(sni, tcp)).await.map_err(|_| anyhow!("handshake timed out"))?
        .map_err(|e| anyhow!("{}", e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()).map(|r| format!("{r:?}")).unwrap_or_else(|| e.to_string())))?;
    let hs_ms = h0.elapsed().as_millis();
    let (conn, alpn_neg) = { let c = tls.get_ref().1; (c, c.alpn_protocol().map(|a| a.to_vec())) };
    let mut r = Resp { connect_ms, hs_ms,
        group: conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or("none".into()),
        cipher: conn.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or("?".into()),
        version: conn.protocol_version().map(|v| format!("{v:?}")).unwrap_or("?".into()), cert: cert_of(conn), ..Default::default() };
    if proto == "ws" {
        let url = format!("wss://{}{}", t.host_header(), t.path);
        let (mut ws, resp) = tokio::time::timeout(to, tokio_tungstenite::client_async(url.as_str(), tls)).await.map_err(|_| anyhow!("websocket upgrade timed out"))?.map_err(|e| anyhow!("websocket upgrade failed: {e}"))?;
        r.status = resp.status().as_u16(); r.protocol = "WebSocket".into();
        r.headers = resp.headers().iter().map(|(k, v)| (k.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
        use futures_util::{SinkExt, StreamExt};
        if !spec.body.is_empty() { ws.send(tokio_tungstenite::tungstenite::Message::Text(spec.body.clone().into())).await.map_err(|e| anyhow!("send failed: {e}"))?; }
        let mut msgs = Vec::new(); let mut bytes = 0;
        let deadline = Instant::now() + to;
        while msgs.len() < 5 && bytes < BODY_CAP {
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left.min(Duration::from_secs(2)), ws.next()).await {
                Ok(Some(Ok(m))) => { if m.is_close() { break; } if let Ok(s) = m.to_text() { bytes += s.len(); msgs.push(s.chars().take(BODY_CAP / 5).collect()); } else { msgs.push(format!("[{} binary bytes]", m.len())); } }
                _ => break,
            }
        }
        let _ = ws.close(None).await;
        r.ws = Some(msgs);
        return Ok(r);
    }
    let h2 = alpn_neg.as_deref() == Some(b"h2");
    let req = build_req(spec, t, !h2)?;
    let resp = if h2 {
        r.protocol = "HTTP/2".into();
        let (mut s, c) = hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await.map_err(|e| anyhow!("h2 handshake: {e}"))?;
        tokio::spawn(async move { let _ = c.await; });
        tokio::time::timeout(to, s.send_request(req)).await.map_err(|_| anyhow!("response timed out"))?.map_err(|e| anyhow!("request failed: {e}"))?
    } else {
        r.protocol = "HTTP/1.1".into();
        let (mut s, c) = hyper::client::conn::http1::handshake(TokioIo::new(tls)).await.map_err(|e| anyhow!("h1 handshake: {e}"))?;
        tokio::spawn(async move { let _ = c.await; });
        tokio::time::timeout(to, s.send_request(req)).await.map_err(|_| anyhow!("response timed out"))?.map_err(|e| anyhow!("request failed: {e}"))?
    };
    r.status = resp.status().as_u16();
    r.headers = resp.headers().iter().map(|(k, v)| (k.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
    let (b, tr) = tokio::time::timeout(to, read_body(resp.into_body())).await.map_err(|_| anyhow!("body timed out"))??;
    r.body = b; r.truncated = tr;
    Ok(r)
}

async fn h3_request(spec: &ReqSpec, t: &Target, addr: SocketAddr, to: Duration) -> Result<Resp> {
    use bytes::Buf;
    let kx = spec.policy.kx();
    let cfg = client_tls(kx, None, true, &[b"h3"])?;
    let mut ep = quinn::Endpoint::client(if addr.is_ipv6() { "[::]:0".parse()? } else { "0.0.0.0:0".parse()? })?;
    ep.set_default_client_config(quic_client(cfg)?);
    let h0 = Instant::now();
    let conn = tokio::time::timeout(to, ep.connect(addr, &t.host).map_err(|e| anyhow!("{e}"))?).await.map_err(|_| anyhow!("QUIC handshake timed out (UDP blocked, or no HTTP/3 here)"))?.map_err(|e| anyhow!("{e}"))?;
    let hs_ms = h0.elapsed().as_millis();
    let cert = conn.peer_identity().and_then(|i| i.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>().ok()).and_then(|v| v.first().and_then(|d| cbom::parse_cert(d.as_ref()).ok()));
    let mut r = Resp { connect_ms: 0, hs_ms, group: quic_conn_group(&conn, kx), cipher: quic_cipher(kx), version: "TLSv1_3".into(), cert, protocol: "HTTP/3".into(), ..Default::default() };
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn)).await.map_err(|e| anyhow!("h3: {e}"))?;
    tokio::spawn(async move { let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await; });
    let req = build_req(spec, t, false)?;
    let (parts, body) = req.into_parts();
    let body = body.collect().await.map(|b| b.to_bytes()).unwrap_or_default();
    let mut stream = send.send_request(http::Request::from_parts(parts, ())).await.map_err(|e| anyhow!("request failed: {e}"))?;
    if !body.is_empty() { stream.send_data(body).await.map_err(|e| anyhow!("send failed: {e}"))?; }
    stream.finish().await.map_err(|e| anyhow!("finish failed: {e}"))?;
    let resp = tokio::time::timeout(to, stream.recv_response()).await.map_err(|_| anyhow!("response timed out"))?.map_err(|e| anyhow!("response failed: {e}"))?;
    r.status = resp.status().as_u16();
    r.headers = resp.headers().iter().map(|(k, v)| (k.to_string(), String::from_utf8_lossy(v.as_bytes()).into_owned())).collect();
    let end = Instant::now() + to;
    'rd: while let Ok(Ok(Some(mut c))) = tokio::time::timeout(end.saturating_duration_since(Instant::now()), stream.recv_data()).await {
        while c.has_remaining() {
            let ch = c.chunk(); let n = ch.len();
            if r.body.len() + n > BODY_CAP { r.body.extend_from_slice(&ch[..BODY_CAP - r.body.len()]); r.truncated = true; break 'rd; }
            r.body.extend_from_slice(ch); c.advance(n);
        }
    }
    Ok(r)
}

async fn request_at(spec: &ReqSpec, t: &Target, addr: SocketAddr, total: Duration) -> Value {
    let t0 = Instant::now();
    match tokio::time::timeout(total, request_inner(spec, t, addr, total)).await {
        Ok(Ok(r)) => resp_json(r, t0.elapsed().as_millis()),
        Ok(Err(e)) => { let m = format!("{e:#}"); err_json(classify(&m, spec.policy), m) }
        Err(_) => err_json("TIMEOUT", format!("no complete answer within {}s", total.as_secs())),
    }
}

/// POST /api/request. Err = refused or malformed before any connection (answer 400).
pub async fn request(spec: &ReqSpec, guard: Guard, total: Duration) -> Result<Value> {
    let t = parse_target(&spec.url)?;
    if !matches!(t.scheme.as_str(), "https" | "wss") && guard == Guard::Strict { bail!("only https:// and wss:// targets are allowed"); }
    if t.plain() { bail!("only https:// and wss:// targets are supported"); }
    let addr = resolve(&t, guard, total / 4).await?;
    Ok(request_at(spec, &t, addr, total * 3 / 4).await)
}

/// GET /api/compare: the same GET under the four policies (auto protocol) plus hybrid over HTTP/3.
pub async fn compare(url: &str, guard: Guard, total: Duration) -> Result<Value> {
    let t = parse_target(url)?;
    if t.plain() || (guard == Guard::Strict && !matches!(t.scheme.as_str(), "https" | "wss")) { bail!("only https:// and wss:// targets are allowed"); }
    if t.wss() { bail!("compare takes an https:// URL"); }
    let addr = resolve(&t, guard, total / 4).await?;
    let per = total * 3 / 4;
    let jobs: Vec<(Policy, &str)> = vec![(Policy::Hybrid, "auto"), (Policy::PqRequired, "auto"), (Policy::Cnsa2, "auto"), (Policy::Classical, "auto"), (Policy::Hybrid, "h3")];
    let rows = futures_util::future::join_all(jobs.into_iter().map(|(p, proto)| {
        let spec = ReqSpec { url: url.to_string(), method: "GET".into(), headers: vec![], body: String::new(), policy: p, protocol: proto.into() };
        let t = t.clone();
        async move {
            let v = request_at(&spec, &t, addr, per).await;
            let mut row = json!({"policy": p.name(), "protocol": if v["ok"] == json!(true) { v["protocol"].clone() } else { json!(if proto == "h3" { "HTTP/3" } else { "auto" }) },
                "ok": v["ok"], "key_exchange": v["key_exchange"]});
            if v["ok"] != json!(true) { row["error_code"] = v["error_code"].clone(); row["error"] = v["error"].clone(); }
            row
        }
    })).await;
    Ok(json!({"rows": rows}))
}

fn item_of(issue: &str) -> &'static str {
    let l = issue.to_ascii_lowercase();
    if l.starts_with("leaf:") { "certificate" }
    else if l.contains("tls 1.3 required") { "tls version" }
    else if l.contains("key exchange") || l.contains("mlkem") || l.contains("post-quantum") { "key exchange" }
    else { "cipher" }
}

/// GET /api/cbom: the live-endpoint CBOM findings (cbom::scan_at on the validated IP), as rows.
pub async fn cbom_endpoint(url: &str, guard: Guard, total: Duration) -> Result<Value> {
    let t = parse_target(url)?;
    if t.plain() || (guard == Guard::Strict && !matches!(t.scheme.as_str(), "https" | "wss")) { bail!("only https:// and wss:// targets are allowed"); }
    let addr = resolve(&t, guard, total / 4).await?;
    let target = format!("{}:{}", if t.host.contains(':') { format!("[{}]", t.host) } else { t.host.clone() }, t.port);
    let a = match tokio::time::timeout(total * 3 / 4, cbom::scan_at(&target, Some(addr))).await { Ok(a) => a, Err(_) => bail!("scan timed out") };
    Ok(cbom_rows(&t.host_header(), &a))
}

pub fn cbom_rows(target: &str, a: &cbom::Asset) -> Value {
    let mut rows = Vec::new();
    let sev = |s: cbom::Severity| s.as_str();
    let values: Vec<(&str, String)> = match (&a.tls, &a.cert) {
        (Some(t), c) => { let mut v = vec![("tls version", t.version.clone()), ("key exchange", t.group.clone()), ("cipher", t.cipher.clone())];
            if let Some(c) = c { v.push(("certificate", format!("{} {} key, {} signature, expires {}", c.key_alg, c.key_detail, c.sig_alg, c.not_after))); } v }
        _ => vec![],
    };
    for (item, value) in values {
        let fs: Vec<&cbom::Finding> = a.findings.iter().filter(|f| item_of(&f.issue) == item).collect();
        if fs.is_empty() { rows.push(json!({"severity": "INFO", "item": item, "detail": value, "cnsa2": true})); }
        for f in fs { rows.push(json!({"severity": sev(f.severity), "item": item, "detail": format!("{} | fix: {}", f.issue, f.fix), "cnsa2": false})); }
    }
    if let Some(e) = &a.error { rows.push(json!({"severity": "INFO", "item": "handshake", "detail": e, "cnsa2": false})); }
    if a.tls.is_none() { for f in &a.findings { rows.push(json!({"severity": sev(f.severity), "item": "endpoint", "detail": format!("{} | fix: {}", f.issue, f.fix), "cnsa2": false})); } }
    json!({"target": target, "findings": rows})
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn spec_validation() {
        let ok = parse_spec(&json!({"url": "https://example.com", "method": "post", "headers": {"X-A": "b"}, "body": "x", "policy": "pq-required", "protocol": "h2"})).unwrap();
        assert_eq!((ok.method.as_str(), ok.policy, ok.protocol.as_str()), ("POST", Policy::PqRequired, "h2"));
        for bad in [json!({}), json!({"url": "https://a.com", "method": "TRACE"}), json!({"url": "https://a.com", "protocol": "h9"}), json!({"url": "https://a.com", "policy": "x"}),
            json!({"url": "https://a.com", "headers": {"Host": "evil"}}), json!({"url": "https://a.com", "headers": {"a\r\nb": "c"}}), json!({"url": "https://a.com", "headers": {"x": "a\r\nb: c"}}),
            json!({"url": "https://a.com", "body": "x".repeat(70000)})] {
            assert!(parse_spec(&bad).is_err(), "{bad}");
        }
    }
    #[test]
    fn private_targets_refused() {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        for u in ["https://127.0.0.1/", "https://10.1.2.3/", "https://169.254.169.254/", "https://[::1]/", "https://localhost/", "https://127.0.0.1:22/", "http://example.com/"] {
            let spec = ReqSpec { url: u.into(), method: "GET".into(), headers: vec![], body: String::new(), policy: Policy::Hybrid, protocol: "auto".into() };
            assert!(rt.block_on(request(&spec, Guard::Strict, Duration::from_secs(3))).is_err(), "{u}");
            assert!(rt.block_on(compare(u, Guard::Strict, Duration::from_secs(3))).is_err(), "{u}");
            assert!(rt.block_on(cbom_endpoint(u, Guard::Strict, Duration::from_secs(3))).is_err(), "{u}");
        }
    }
    #[test]
    fn error_codes_and_shapes() {
        assert_eq!(classify("handshake timed out", Policy::Hybrid), "TIMEOUT");
        assert_eq!(classify("AlertReceived(HandshakeFailure)", Policy::PqRequired), "PQ_REQUIRED");
        assert_eq!(classify("AlertReceived(HandshakeFailure)", Policy::Hybrid), "ERROR");
        assert_eq!(classify("invalid peer certificate: UnknownIssuer", Policy::Hybrid), "CERT");
        let e = err_json("TIMEOUT", "x");
        let mut k: Vec<&str> = e.as_object().unwrap().keys().map(|s| s.as_str()).collect(); k.sort();
        assert_eq!(k, ["body", "body_truncated", "cert", "cipher", "error", "error_code", "headers", "key_exchange", "ok", "post_quantum", "protocol", "status", "timing_ms", "tls_version"]);
        let ok = resp_json(Resp { status: 200, group: "X25519MLKEM768".into(), ws: Some(vec!["a".into()]), headers: vec![("a".into(), "1".into()), ("a".into(), "2".into())], ..Default::default() }, 5);
        assert_eq!((ok["ok"].clone(), ok["post_quantum"].clone(), ok["headers"]["a"].clone(), ok["ws_messages"][0].clone()), (json!(true), json!(true), json!("1, 2"), json!("a")));
    }
    #[test]
    fn cbom_rows_shape() {
        let a = cbom::Asset { kind: "endpoint", location: "x:443".into(), cert: None, error: None,
            tls: Some(cbom::TlsInfo { version: "TLSv1_3".into(), group: "X25519".into(), cipher: "TLS13_AES_128_GCM_SHA256".into() }),
            findings: cbom::judge_tls(&cbom::TlsInfo { version: "TLSv1_3".into(), group: "X25519".into(), cipher: "TLS13_AES_128_GCM_SHA256".into() }) };
        let v = cbom_rows("x", &a);
        let rows = v["findings"].as_array().unwrap();
        assert!(rows.iter().any(|r| r["severity"] == "HIGH" && r["item"] == "key exchange" && r["cnsa2"] == false));
        assert!(rows.iter().any(|r| r["severity"] == "INFO" && r["item"] == "tls version" && r["cnsa2"] == true));
    }
}
