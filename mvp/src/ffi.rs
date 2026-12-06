//! C ABI for UniComm. One shared library, many languages:
//!   Go (purego), C# (P/Invoke), Node/TS, Python (ctypes), Java (FFM).
//! Rules: UTF-8 C strings in; strings returned by the library are freed with uni_string_free.
//! No panics cross the boundary. All calls are blocking; call from a worker thread if needed.
//! ABI v2 adds uni_request_json and uni_version_json (JSON in, JSON out). v1 functions keep working.
//! TLS policy is configurable per request: "hybrid" (default), "pq-required", "cnsa2", "classical" (see lib.rs Policy).
//! Every result reports key_exchange and post_quantum; PQ_REQUIRED is returned only when the policy demands PQ.
// The exported functions are C ABI entry points: callers are C, Go, C#, Python, Java, so an `unsafe` marker means nothing
// to them. Each one null-checks its pointers (see cstr and out_json) instead.
#![allow(clippy::not_unsafe_ptr_arg_deref)]
use crate::*;
use bytes::Buf;
use rustls::pki_types::ServerName;
use std::ffi::{c_char, CStr, CString};
use std::sync::OnceLock;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const ABI_VERSION: i32 = 2;
pub const LIB_VERSION: &str = env!("CARGO_PKG_VERSION");

fn rt() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime"))
}

unsafe fn cstr(p: *const c_char) -> Option<String> {
    if p.is_null() { return None; }
    unsafe { CStr::from_ptr(p) }.to_str().ok().map(|s| s.to_string()).filter(|s| !s.is_empty())
}

fn to_c(v: &serde_json::Value) -> *mut c_char {
    // serde_json escapes control characters, so the string never contains an interior NUL.
    CString::new(v.to_string()).unwrap_or_default().into_raw()
}

fn out_json(out: *mut *mut c_char, v: serde_json::Value) {
    if !out.is_null() { unsafe { *out = to_c(&v); } }
}

/// ABI version of this library (2). Bindings must check it on load (>= 2 for uni_request_json).
#[unsafe(no_mangle)]
pub extern "C" fn uni_abi_version() -> i32 { ABI_VERSION }

/// Frees a string returned by this library.
#[unsafe(no_mangle)]
pub extern "C" fn uni_string_free(p: *mut c_char) {
    if !p.is_null() { unsafe { drop(CString::from_raw(p)); } }
}

/// JSON describing this library: {"abi":2,"version":"0.1.1","policies":[...],"default_policy":"hybrid","key_exchange":{...}}.
/// Free with uni_string_free.
#[unsafe(no_mangle)]
pub extern "C" fn uni_version_json() -> *mut c_char {
    let kx: serde_json::Map<String, serde_json::Value> = Policy::ALL.iter().map(|p| (p.name().to_string(), p.group().into())).collect();
    let names: Vec<_> = Policy::ALL.iter().map(|p| p.name()).collect();
    to_c(&serde_json::json!({
        "abi": ABI_VERSION, "version": LIB_VERSION,
        "policies": names, "default_policy": Policy::DEFAULT.name(),
        "profiles": names, // back-compat key
        "key_exchange": kx,
    }))
}

/// Starts the server in the background (:8443 hybrid and :8446 pq-required, each https+wss+h3).
/// cert_dir: folder with cert.pem/key.pem/ca.pem (created if empty). demo_insecure != 0 adds :8088 plain and :8444 classical.
/// Returns 0 when started, 1 if already started, -1 on bad input.
#[unsafe(no_mangle)]
pub extern "C" fn uni_server_start(cert_dir: *const c_char, demo_insecure: i32) -> i32 {
    static STARTED: OnceLock<()> = OnceLock::new();
    if STARTED.set(()).is_err() { return 1; }
    let dir = unsafe { cstr(cert_dir) }.unwrap_or_else(|| "certs".into());
    std::panic::catch_unwind(|| {
        server::set_cert_dir(&dir);
        let mut args = vec!["unicomm".to_string()];
        if demo_insecure != 0 { args.push("--demo-insecure".into()); }
        rt().spawn(async move { if let Err(e) = server::run(args).await { eprintln!("[unicomm] server stopped: {e:#}"); } });
        std::thread::sleep(std::time::Duration::from_millis(300));
        0
    }).unwrap_or(-1)
}

/// v1: one HTTPS (http3 == 0) or HTTP/3 (http3 != 0) GET.
/// mode: 0 = pq-required, 1 = hybrid, 2 = classical. Anything else is BAD_INPUT.
/// ca_path: optional extra trusted CA (PEM); OS roots are always trusted.
/// *out receives JSON: {"ok","status","protocol","key_exchange","post_quantum","body"|"error"}. Free it with uni_string_free.
/// Returns 0 on success, non-zero on failure (out still holds a JSON error).
#[unsafe(no_mangle)]
pub extern "C" fn uni_request(url: *const c_char, mode: i32, http3: i32, ca_path: *const c_char, out: *mut *mut c_char) -> i32 {
    let (url, ca) = unsafe { (cstr(url), cstr(ca_path)) };
    let policy = match mode { 0 => Policy::PqRequired, 1 => Policy::Hybrid, 2 => Policy::Classical, _ => {
        out_json(out, serde_json::json!({"ok": false, "error_code": "BAD_INPUT", "error": format!("unknown mode {mode}"), "hint": "mode 0 = pq-required, 1 = hybrid, 2 = classical; for cnsa2 use uni_request_json with \"policy\": \"cnsa2\""}));
        return 1;
    } };
    let opts = serde_json::json!({"url": url, "http3": http3 != 0, "ca_path": ca, "policy": policy.name()});
    run_json(&opts.to_string(), out)
}

/// v2: one request, JSON in, JSON out.
/// opts_json: {"url":str (required, https only), "method":"GET", "headers":{k:v}, "body":str, "http3":bool,
///             "ca_path":str|null, "policy":"hybrid"|"pq-required"|"cnsa2"|"classical" (default hybrid),
///             "require_pq":bool (sugar for pq-required), "profile":"default"|"cnsa2" (back-compat alias), "timeout_ms":int}
/// *out_json: {"ok":true,"status","protocol","key_exchange","cipher","post_quantum":bool,"policy","profile","headers","body"}
///         or {"ok":false,"error_code":"PQ_REQUIRED"|"TLS_HANDSHAKE"|"CERT_UNTRUSTED"|"TIMEOUT"|"BAD_INPUT"|"CONNECT"|"HTTP","error","hint"}.
/// Free *out_json with uni_string_free. Returns 0 on success, 1 on a request error, 2 on an internal error.
#[unsafe(no_mangle)]
pub extern "C" fn uni_request_json(opts_json: *const c_char, out_json_p: *mut *mut c_char) -> i32 {
    let opts = unsafe { cstr(opts_json) }.unwrap_or_default();
    run_json(&opts, out_json_p)
}

/// Additive (ABI stays 2): post-quantum primitives, JSON in, JSON out. See pqc.rs call_json for the ops
/// (algorithms, keygen, encapsulate, decapsulate, sign, verify, aead_seal, aead_open, box_seal, box_open); binary values are base64.
/// *out_json: {"ok":true,...} or {"ok":false,"error_code":"BAD_INPUT"|"BAD_KEY"|"AUTH_FAILED"|"CRYPTO","error","hint"}.
/// Private keys appear in the JSON text: the string is freed (not wiped) by uni_string_free, so treat the caller's copy as sensitive.
/// Free *out_json with uni_string_free. Returns 0 on success, 1 on an error reply, 2 on an internal error.
#[unsafe(no_mangle)]
pub extern "C" fn uni_pqc_json(op_json: *const c_char, out_json_p: *mut *mut c_char) -> i32 {
    let opts = unsafe { cstr(op_json) }.unwrap_or_default();
    match std::panic::catch_unwind(|| crate::pqc::call_json_str(&opts)) {
        Ok(v) => { let rc = if v["ok"] == true { 0 } else { 1 }; out_json(out_json_p, v); rc }
        Err(_) => { out_json(out_json_p, serde_json::json!({"ok": false, "error_code": "CRYPTO", "error": "internal panic in unicomm_core", "hint": "this is a bug: please report it"})); 2 }
    }
}

fn run_json(opts: &str, out: *mut *mut c_char) -> i32 {
    let res = std::panic::catch_unwind(|| request_json(opts));
    match res {
        Ok(Ok(v)) => { out_json(out, v); 0 }
        Ok(Err(e)) => { out_json(out, e.to_json()); 1 }
        Err(_) => { out_json(out, UniErr::new("TLS_HANDSHAKE", "internal panic in unicomm_core", "this is a bug: please report it with the options you passed").to_json()); 2 }
    }
}

/// Request error with a stable code (see uni_request_json).
#[derive(Debug)]
pub struct UniErr { pub code: &'static str, pub msg: String, pub hint: String }
impl UniErr {
    fn new(code: &'static str, msg: impl Into<String>, hint: impl Into<String>) -> Self { UniErr { code, msg: msg.into(), hint: hint.into() } }
    fn bad(msg: impl Into<String>, hint: impl Into<String>) -> Self { Self::new("BAD_INPUT", msg, hint) }
    pub fn to_json(&self) -> serde_json::Value { serde_json::json!({"ok": false, "error_code": self.code, "error": self.msg, "hint": self.hint}) }
}
impl std::fmt::Display for UniErr { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "{}: {} ({})", self.code, self.msg, self.hint) } }
impl std::error::Error for UniErr {}

/// Parsed request options.
pub struct Req { pub url: String, uri: http::Uri, method: http::Method, headers: Vec<(String, String)>, body: String, h3: bool, ca: Option<String>, profile: Policy, timeout: Duration }

const KNOWN: &[&str] = &["url", "method", "headers", "body", "http3", "ca_path", "policy", "profile", "require_pq", "timeout_ms"];

pub fn parse_opts(json: &str) -> Result<Req, UniErr> {
    let v: serde_json::Value = serde_json::from_str(json).map_err(|e| UniErr::bad(format!("options are not valid JSON: {e}"), "pass a JSON object such as {\"url\":\"https://localhost:8443/\"}"))?;
    let o = v.as_object().ok_or_else(|| UniErr::bad("options must be a JSON object", "pass {\"url\":\"https://...\"}"))?;
    if let Some(k) = o.keys().find(|k| !KNOWN.contains(&k.as_str())) {
        return Err(UniErr::bad(format!("unknown option \"{k}\""), format!("valid options: {}", KNOWN.join(", "))));
    }
    let s = |k: &str| -> Result<Option<String>, UniErr> {
        match o.get(k) { None | Some(serde_json::Value::Null) => Ok(None), Some(serde_json::Value::String(s)) => Ok(Some(s.clone())),
            Some(_) => Err(UniErr::bad(format!("\"{k}\" must be a string"), "")) }
    };
    let url = s("url")?.filter(|u| !u.is_empty()).ok_or_else(|| UniErr::bad("\"url\" is required", "e.g. {\"url\":\"https://localhost:8443/\"}"))?;
    let uri: http::Uri = url.parse().map_err(|e| UniErr::bad(format!("bad url {url:?}: {e}"), "use an absolute https:// URL"))?;
    if uri.scheme_str() != Some("https") {
        return Err(UniErr::bad(format!("only https:// URLs are allowed (got {:?})", uri.scheme_str().unwrap_or("none")), "this client speaks TLS only (plaintext http:// is out of scope); use https://"));
    }
    if uri.host().is_none() { return Err(UniErr::bad("url has no host", "use https://host[:port]/path")); }
    let method_s = s("method")?.unwrap_or("GET".into()).to_ascii_uppercase();
    let method = http::Method::from_bytes(method_s.as_bytes()).map_err(|_| UniErr::bad(format!("bad method {method_s:?}"), "use GET, POST, PUT, PATCH, DELETE, HEAD or OPTIONS"))?;
    let mut headers = Vec::new();
    match o.get("headers") {
        None | Some(serde_json::Value::Null) => {}
        Some(serde_json::Value::Object(m)) => for (k, v) in m {
            let v = v.as_str().ok_or_else(|| UniErr::bad(format!("header {k:?} must be a string"), "headers is {\"name\":\"value\"}"))?;
            if http::HeaderName::from_bytes(k.as_bytes()).is_err() || http::HeaderValue::from_str(v).is_err() { return Err(UniErr::bad(format!("invalid header {k:?}"), "header names are tokens; values have no control characters")); }
            headers.push((k.clone(), v.to_string()));
        },
        Some(_) => return Err(UniErr::bad("\"headers\" must be an object", "headers is {\"name\":\"value\"}")),
    }
    let body = s("body")?.unwrap_or_default();
    let h3 = match o.get("http3") { None | Some(serde_json::Value::Null) => false, Some(serde_json::Value::Bool(b)) => *b, Some(_) => return Err(UniErr::bad("\"http3\" must be true or false", "")) };
    let ca = s("ca_path")?.filter(|p| !p.is_empty());
    if let Some(p) = &ca { if !std::path::Path::new(p).is_file() { return Err(UniErr::bad(format!("ca_path {p:?} does not exist"), "point ca_path at a PEM CA file, e.g. mvp/certs/ca.pem, or omit it to use the OS trust store")); } }
    let valid = "valid policies: hybrid (default), pq-required, cnsa2, classical";
    let parse_p = |k: &str| -> Result<Option<Policy>, UniErr> {
        s(k)?.map(|n| Policy::parse(&n).ok_or_else(|| UniErr::bad(format!("unknown {k} {n:?}"), valid))).transpose()
    };
    let (pol, prof) = (parse_p("policy")?, parse_p("profile")?);
    if let (Some(a), Some(b)) = (pol, prof) { if a != b { return Err(UniErr::bad(format!("\"policy\" {:?} conflicts with \"profile\" {:?}", a.name(), b.name()), "pass only \"policy\"")); } }
    let require_pq = match o.get("require_pq") { None | Some(serde_json::Value::Null) => false, Some(serde_json::Value::Bool(b)) => *b, Some(_) => return Err(UniErr::bad("\"require_pq\" must be true or false", "")) };
    let mut profile = pol.or(prof).unwrap_or(Policy::DEFAULT);
    if require_pq {
        match profile {
            Policy::Hybrid | Policy::PqRequired => profile = Policy::PqRequired,
            Policy::Cnsa2 => {}
            Policy::Classical => return Err(UniErr::bad("\"require_pq\": true conflicts with policy \"classical\"", "drop require_pq, or use policy \"pq-required\"")),
        }
    }
    if h3 && profile == Policy::Cnsa2 {
        return Err(UniErr::bad("HTTP/3 is not available with policy cnsa2", "rustls QUIC requires TLS13_AES_128_GCM_SHA256 to be negotiable, which CNSA 2.0 (AES-256 only) forbids: use \"http3\": false (HTTPS over TCP) with cnsa2, or policy \"pq-required\" / \"hybrid\" for HTTP/3"));
    }
    let timeout_ms = match o.get("timeout_ms") {
        None | Some(serde_json::Value::Null) => 10_000,
        Some(v) => v.as_u64().filter(|n| *n >= 1 && *n <= 600_000).ok_or_else(|| UniErr::bad("\"timeout_ms\" must be an integer from 1 to 600000", "default is 10000"))?,
    };
    Ok(Req { url, uri, method, headers, body, h3, ca, profile, timeout: Duration::from_millis(timeout_ms) })
}

/// For the local console: same as uni_request_json, as a JSON value (errors included).
pub fn request_value(opts: &str) -> serde_json::Value { match request_json(opts) { Ok(v) => v, Err(e) => e.to_json() } }

fn request_json(opts: &str) -> Result<serde_json::Value, UniErr> {
    let r = parse_opts(opts)?;
    let ms = r.timeout.as_millis();
    rt().block_on(async {
        match tokio::time::timeout(r.timeout, request(&r)).await {
            Ok(x) => x,
            Err(_) => Err(UniErr::new("TIMEOUT", format!("no complete response from {} within {ms} ms", r.url),
                if r.h3 { "nothing answered over QUIC: is HTTP/3 (udp) enabled on that port? try \"http3\": false, or raise timeout_ms" } else { "raise timeout_ms, or check that the server is up and the port is right" })),
        }
    })
}

/// Maps a rustls error to a stable error code.
fn tls_err(e: &rustls::Error, p: Policy) -> UniErr {
    use rustls::{AlertDescription as A, CertificateError as C, Error as E};
    let need = match p {
        Policy::PqRequired => "TLS 1.3 + X25519MLKEM768",
        Policy::Cnsa2 => "TLS 1.3 + MLKEM1024 + AES-256-GCM + ML-DSA-87/P-384 certificate (CNSA 2.0)",
        Policy::Hybrid => "TLS 1.2/1.3 with X25519MLKEM768, X25519, secp256r1 or secp384r1",
        Policy::Classical => "TLS 1.2/1.3 with X25519, secp256r1 or secp384r1",
    };
    match e {
        E::AlertReceived(A::HandshakeFailure | A::InsufficientSecurity | A::ProtocolVersion) | E::PeerIncompatible(_) if p.requires_pq() =>
            UniErr::new("PQ_REQUIRED", format!("the server refused the handshake: it does not support policy {} ({need}); detail: {e}", p.name()),
                format!("policy {} fails closed on servers without {need}. Enable it on the server, or use policy \"hybrid\" to allow classical fallback{}", p.name(), if p == Policy::Cnsa2 { " (or \"pq-required\" if the server only offers X25519MLKEM768)" } else { "" })),
        E::AlertReceived(A::HandshakeFailure | A::InsufficientSecurity | A::ProtocolVersion) | E::PeerIncompatible(_) =>
            UniErr::new("TLS_HANDSHAKE", format!("the server refused the handshake: no common parameters with policy {} ({need}); detail: {e}", p.name()),
                if p == Policy::Classical { "the server may require post-quantum key exchange: use policy \"hybrid\" or \"pq-required\"" } else { "the server accepts none of the offered groups/versions: run 'unicomm cbom --scan host:port' to see what it supports" }),
        E::InvalidCertificate(c) => {
            let hint = match c {
                C::UnknownIssuer | C::BadSignature => "the server's CA is not trusted: run 'unicomm trust install' or pass ca_path (e.g. mvp/certs/ca.pem)",
                C::NotValidForName | C::NotValidForNameContext { .. } => "the certificate does not cover this host name: reissue it with 'unicomm cert issue <host>'",
                C::Expired | C::ExpiredContext { .. } | C::NotValidYet | C::NotValidYetContext { .. } => "the certificate is outside its validity period: reissue it with 'unicomm cert issue' (or 'unicomm ca rotate')",
                _ => "run 'unicomm doctor'; trust the CA with 'unicomm trust install' or pass ca_path",
            };
            UniErr::new("CERT_UNTRUSTED", format!("server certificate rejected: {c:?}"), hint)
        }
        E::UnsupportedNameType => UniErr::bad("the URL host is not a valid TLS server name", "use a DNS name or IP address"),
        _ => UniErr::new("TLS_HANDSHAKE", format!("TLS handshake failed: {e}"), "the server must speak TLS 1.3 on this port; run 'unicomm doctor' or try pqcurl -v"),
    }
}

fn quic_err(e: &quinn::ConnectionError, p: Policy) -> UniErr {
    use quinn::ConnectionError as Q;
    let code = match e { Q::TransportError(t) => Some(t.code), Q::ConnectionClosed(c) => Some(c.error_code), _ => None };
    let text = format!("{e}");
    if text.contains("invalid peer certificate") { // local certificate check failed (quinn keeps only the text)
        let r = if text.contains("UnknownIssuer") || text.contains("BadSignature") { rustls::CertificateError::UnknownIssuer }
            else if text.contains("NotValidForName") { rustls::CertificateError::NotValidForName }
            else if text.contains("Expired") { rustls::CertificateError::Expired } else { rustls::CertificateError::BadEncoding };
        let mut u = tls_err(&rustls::Error::InvalidCertificate(r), p); u.msg = format!("server certificate rejected: {text}"); return u;
    }
    if text.contains("peer is incompatible") || code == Some(quinn::TransportErrorCode::crypto(40)) || code == Some(quinn::TransportErrorCode::crypto(71)) || code == Some(quinn::TransportErrorCode::crypto(70)) {
        let mut u = tls_err(&rustls::Error::AlertReceived(rustls::AlertDescription::HandshakeFailure), p); u.msg = format!("the server refused the QUIC/TLS handshake: it does not support policy {}; detail: {text}", p.name()); return u;
    }
    match e {
        Q::TimedOut => UniErr::new("TIMEOUT", format!("QUIC handshake timed out: {text}"), "nothing answered on udp: is HTTP/3 enabled on that port? try \"http3\": false"),
        Q::TransportError(_) | Q::ConnectionClosed(_) => UniErr::new("TLS_HANDSHAKE", format!("QUIC/TLS handshake failed: {text}"), "the server must speak TLS 1.3 over QUIC on this port"),
        _ => UniErr::new("CONNECT", format!("QUIC connection failed: {text}"), "check the host, port and that udp is reachable"),
    }
}

fn connect_err(host: &str, port: u16, e: impl std::fmt::Display, udp: bool) -> UniErr {
    UniErr::new("CONNECT", format!("cannot connect to {host}:{port}{}: {e}", if udp { " (udp)" } else { "" }),
        "is the server running and listening on that host/port? (unicomm demo server: cd mvp && ./target/release/pq-mvp)")
}

fn http_err(e: impl std::fmt::Display) -> UniErr {
    UniErr::new("HTTP", format!("HTTP exchange failed after the TLS handshake: {e}"), "the TLS handshake succeeded; the server sent an invalid or incomplete HTTP response")
}

fn header_map(h: &http::HeaderMap) -> serde_json::Map<String, serde_json::Value> {
    let mut m = serde_json::Map::new();
    for (k, v) in h { let v = String::from_utf8_lossy(v.as_bytes()).into_owned();
        match m.get_mut(k.as_str()) { Some(serde_json::Value::String(old)) => { old.push_str(", "); old.push_str(&v); } _ => { m.insert(k.as_str().to_string(), v.into()); } } }
    m
}

fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let nl = b.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(std::str::from_utf8(&b[..nl]).ok()?.split(';').next()?.trim(), 16).ok()?;
        b = &b[nl + 2..];
        if size == 0 { return Some(out); }
        if b.len() < size { return None; }
        out.extend_from_slice(&b[..size]);
        b = b.get(size + 2..)?;
    }
}

async fn request(r: &Req) -> Result<serde_json::Value, UniErr> {
    let p = r.profile;
    let kx = p.kx();
    let host = r.uri.host().unwrap_or("localhost").trim_matches(|c| c == '[' || c == ']').to_string();
    let port = r.uri.port_u16().unwrap_or(443);
    let path = r.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string();
    let ok = |status: u16, proto: &str, group: String, cipher: String, headers: serde_json::Map<String, serde_json::Value>, body: &[u8]| serde_json::json!({
        "ok": true, "status": status, "protocol": proto, "key_exchange": group, "cipher": cipher, "post_quantum": is_pq(&group),
        "policy": p.name(), "profile": p.name(), "headers": headers, "body": String::from_utf8_lossy(body)});
    let cfg_err = |e: anyhow::Error| UniErr::bad(format!("{e:#}"), "check ca_path points at a readable PEM CA file");
    if r.h3 {
        let qc = quic_client(client_tls(kx, r.ca.as_deref(), true, &[b"h3"]).map_err(cfg_err)?).map_err(|e| UniErr::new("TLS_HANDSHAKE", format!("{e:#}"), ""))?;
        let addrs: Vec<_> = tokio::net::lookup_host((host.as_str(), port)).await.map_err(|e| connect_err(&host, port, e, true))?.collect();
        let addr = if host == "localhost" { addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()) } else { addrs.first() }.copied().ok_or_else(|| connect_err(&host, port, "no address", true))?;
        let mut ep = quinn::Endpoint::client(if addr.is_ipv6() { "[::]:0".parse().unwrap() } else { "0.0.0.0:0".parse().unwrap() }).map_err(|e| connect_err(&host, port, e, true))?;
        ep.set_default_client_config(qc);
        let conn = ep.connect(addr, &host).map_err(|e| UniErr::bad(format!("cannot start QUIC connection: {e}"), "check the URL host"))?.await.map_err(|e| quic_err(&e, p))?;
        let qgroup = quic_conn_group(&conn, kx);
        if p.requires_pq() && !is_pq(&qgroup) { return Err(UniErr::new("PQ_REQUIRED", format!("negotiated {qgroup}, which is not post-quantum (policy {})", p.name()), "the server must offer the policy's ML-KEM group")); }
        let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn)).await.map_err(http_err)?;
        tokio::spawn(async move { let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await; });
        let mut b = http::Request::builder().method(r.method.clone()).uri(&r.url);
        if !r.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("user-agent")) { b = b.header("user-agent", format!("unicomm/{LIB_VERSION}")); }
        for (k, v) in &r.headers { b = b.header(k, v); }
        let mut req = send.send_request(b.body(()).map_err(|e| UniErr::bad(format!("{e}"), ""))?).await.map_err(http_err)?;
        if !r.body.is_empty() { req.send_data(bytes::Bytes::from(r.body.clone())).await.map_err(http_err)?; }
        req.finish().await.map_err(http_err)?;
        let resp = req.recv_response().await.map_err(http_err)?;
        let mut body = Vec::new();
        while let Some(mut c) = req.recv_data().await.map_err(http_err)? { while c.has_remaining() { let ch = c.chunk().to_vec(); c.advance(ch.len()); body.extend(ch); } }
        return Ok(ok(resp.status().as_u16(), "HTTP/3", qgroup, quic_cipher(kx), header_map(resp.headers()), &body));
    }
    let name = ServerName::try_from(host.clone()).map_err(|_| UniErr::bad(format!("{host:?} is not a valid TLS server name"), "use a DNS name or IP address"))?;
    let cfg = client_tls(kx, r.ca.as_deref(), true, &[b"http/1.1"]).map_err(cfg_err)?;
    let tcp = tokio::net::TcpStream::connect((host.as_str(), port)).await.map_err(|e| connect_err(&host, port, e, false))?;
    let mut s = tokio_rustls::TlsConnector::from(cfg).connect(name, tcp).await.map_err(|e| {
        match e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()) {
            Some(t) => tls_err(t, p),
            None => UniErr::new("TLS_HANDSHAKE", format!("connection closed during the TLS handshake: {e}"), "the port may not speak TLS 1.3 (is it a plaintext port?)"),
        }
    })?;
    let conn = s.get_ref().1;
    let group = conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or("none".into());
    let cipher = conn.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite())).unwrap_or("none".into());
    if p.requires_pq() && !is_pq(&group) { return Err(UniErr::new("PQ_REQUIRED", format!("negotiated {group}, which is not post-quantum (policy {})", p.name()), "the server must offer the policy's ML-KEM group")); }
    let host_hdr = if port == 443 { r.uri.host().unwrap_or(&host).to_string() } else { format!("{}:{port}", r.uri.host().unwrap_or(&host)) };
    let mut req = format!("{} {path} HTTP/1.1\r\nHost: {host_hdr}\r\n", r.method);
    if !r.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("user-agent")) { req.push_str(&format!("User-Agent: unicomm/{LIB_VERSION}\r\n")); }
    for (k, v) in &r.headers { if !["host", "connection", "content-length"].contains(&k.to_ascii_lowercase().as_str()) { req.push_str(&format!("{k}: {v}\r\n")); } }
    if !r.body.is_empty() || matches!(r.method.as_str(), "POST" | "PUT" | "PATCH") { req.push_str(&format!("Content-Length: {}\r\n", r.body.len())); }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(&r.body);
    s.write_all(req.as_bytes()).await.map_err(http_err)?;
    let mut buf = Vec::new();
    let _ = s.read_to_end(&mut buf).await; // peers often close without close_notify; the response is complete with Connection: close
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| http_err("no HTTP response header received"))?;
    let head = String::from_utf8_lossy(&buf[..split]).into_owned();
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    if !status_line.starts_with("HTTP/") { return Err(http_err(format!("not an HTTP response: {status_line:?}"))); }
    let status: u16 = status_line.split_whitespace().nth(1).and_then(|x| x.parse().ok()).ok_or_else(|| http_err(format!("bad status line {status_line:?}")))?;
    let mut hm = http::HeaderMap::new();
    for l in lines { if let Some((k, v)) = l.split_once(':') {
        if let (Ok(k), Ok(v)) = (http::HeaderName::from_bytes(k.trim().as_bytes()), http::HeaderValue::from_str(v.trim())) { hm.append(k, v); } } }
    let raw = &buf[split + 4..];
    let chunked = hm.get("transfer-encoding").and_then(|v| v.to_str().ok()).map(|v| v.to_ascii_lowercase().contains("chunked")).unwrap_or(false);
    let body = if chunked { dechunk(raw).ok_or_else(|| http_err("malformed chunked body"))? } else { raw.to_vec() };
    Ok(ok(status, "HTTP/1.1", group, cipher, header_map(&hm), &body))
}
