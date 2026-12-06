//! Secret redaction: every secret value the gateway ever holds (raw, base64, base64url, hex, percent-encoded,
//! and composed forms such as the Basic header) is registered here, and every string that leaves the process
//! (tool results, errors, audit and log lines) passes through [`redact`].
use base64::Engine;
use std::sync::{OnceLock, RwLock};

const MIN_LEN: usize = 4;
static SECRETS: OnceLock<RwLock<Vec<String>>> = OnceLock::new();
fn store() -> &'static RwLock<Vec<String>> { SECRETS.get_or_init(|| RwLock::new(Vec::new())) }

pub fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

pub fn pct_encode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') { o.push(b as char) } else { o.push_str(&format!("%{b:02X}")) }
    }
    o
}

/// Registers a secret and its derived encodings. Idempotent.
pub fn register(secret: &str) {
    if secret.len() < MIN_LEN { return; }
    let b = secret.as_bytes();
    let mut forms = vec![
        secret.to_string(),
        base64::engine::general_purpose::STANDARD.encode(b),
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(b),
        base64::engine::general_purpose::URL_SAFE.encode(b),
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b),
        hex(b),
        pct_encode(secret),
    ];
    forms.retain(|f| f.len() >= MIN_LEN);
    let mut g = store().write().unwrap();
    for f in forms { if !g.contains(&f) { g.push(f); } }
    // longest first so a composed form is replaced before its parts
    g.sort_by_key(|s| std::cmp::Reverse(s.len()));
}

/// Registers user:pass and its Basic-auth encodings.
pub fn register_basic(user: &str, pass: &str) {
    register(user); register(pass);
    register(&format!("{user}:{pass}"));
}

pub fn redact(s: &str) -> String {
    let g = store().read().unwrap();
    if g.is_empty() { return s.to_string(); }
    let mut out = s.to_string();
    for f in g.iter() { if out.contains(f.as_str()) { out = out.replace(f.as_str(), "[REDACTED]"); } }
    out
}

/// Redacts every string inside a JSON value (keys untouched).
pub fn redact_json(v: &serde_json::Value) -> serde_json::Value {
    use serde_json::Value::*;
    match v {
        String(s) => String(redact(s)),
        Array(a) => Array(a.iter().map(redact_json).collect()),
        Object(m) => Object(m.iter().map(|(k, v)| (k.clone(), redact_json(v))).collect()),
        o => o.clone(),
    }
}
