//! Credentials for upstream sources. A credential is referenced by environment-variable NAME or `sec` name only; literal
//! secret values are refused (command line and config files). Values are resolved once at start, registered with the
//! redactor, bound to the source's host, and injected below the tool interface: they are never part of a tool's arguments
//! or results.
use super::http::HttpClient;
use super::redact;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq)]
pub enum ValueRef { Env(String), Sec(String) }

fn is_ident(s: &str) -> bool { !s.is_empty() && s.len() <= 128 && s.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_') && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') }
fn is_sec_name(s: &str) -> bool { !s.is_empty() && s.len() <= 128 && s.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | '/' | '@')) }

const REFUSED: &str = "a credential must be given as an environment variable NAME ($VAR, env:NAME, or an upper-case NAME) or a sec reference (sec:NAME); literal secret values are refused";

/// Parses a reference to a secret. Never echoes the operand in the error: a literal token looks like a name.
pub fn parse_ref(s: &str) -> Result<ValueRef> {
    let s = s.trim();
    if let Some(n) = s.strip_prefix("${").and_then(|r| r.strip_suffix('}')) { if is_ident(n) { return Ok(ValueRef::Env(n.into())); } bail!("{REFUSED}"); }
    if let Some(n) = s.strip_prefix('$') { if is_ident(n) { return Ok(ValueRef::Env(n.into())); } bail!("{REFUSED}"); }
    if let Some(n) = s.strip_prefix("env:") { if is_ident(n) { return Ok(ValueRef::Env(n.into())); } bail!("{REFUSED}"); }
    if let Some(n) = s.strip_prefix("sec:") { if is_sec_name(n) { return Ok(ValueRef::Sec(n.into())); } bail!("{REFUSED}"); }
    if is_ident(s) && s.chars().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') { return Ok(ValueRef::Env(s.into())); }
    bail!("{REFUSED}")
}

/// A name that is safe to show in an error (a pasted literal secret usually is not name-like).
fn showable(n: &str) -> bool { n.contains('_') || n.len() <= 12 }

pub fn resolve_ref(r: &ValueRef) -> Result<String> {
    let v = match r {
        ValueRef::Env(n) => match std::env::var(n) {
            Ok(v) if !v.is_empty() => v,
            _ => if showable(n) { bail!("environment variable {n} is not set (or empty)") } else { bail!("an environment variable named in the credential is not set; {REFUSED}") },
        },
        ValueRef::Sec(n) => sec_get(n)?,
    };
    redact::register(&v);
    Ok(v)
}

/// `sec get NAME --out FILE` into a fresh 0700 temp dir; the value is read into memory and the file removed. (`sec run` scrubs
/// the child's output, so a value cannot be read back through a pipe.) `UNICOMM_SEC_BIN` overrides the binary (tests).
pub fn sec_get(name: &str) -> Result<String> {
    let bin = std::env::var("UNICOMM_SEC_BIN").unwrap_or_else(|_| "sec".into());
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("unicomm-mcp-sec-{}-{nanos}", std::process::id()));
    std::fs::create_dir(&dir).context("create temp dir for sec")?;
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).ok(); }
    let out = dir.join("v");
    let res = std::process::Command::new(&bin).args(["get", name, "--out"]).arg(&out).stdin(std::process::Stdio::null()).output();
    let val = match res {
        Err(e) => Err(anyhow!("cannot run the sec CLI ({e}); is sec installed and on PATH?")),
        Ok(o) if !o.status.success() => Err(anyhow!("sec could not provide {name:?} (exit {})", o.status.code().unwrap_or(-1))),
        Ok(_) => std::fs::read_to_string(&out).map(|s| s.trim_end_matches(['\n', '\r']).to_string()).map_err(|e| anyhow!("sec wrote no value for {name:?}: {e}")),
    };
    let _ = std::fs::remove_file(&out); let _ = std::fs::remove_dir(&dir);
    let v = val?;
    if v.is_empty() { bail!("sec secret {name:?} is empty"); }
    Ok(v)
}

#[derive(Clone, Debug)]
pub enum AuthSpec {
    Bearer(ValueRef),
    Header(String, ValueRef),
    Basic(ValueRef, ValueRef),
    Query(String, ValueRef),
    GrpcMeta(String, ValueRef),
    OAuth2 { token_url: String, id: ValueRef, secret: ValueRef, scope: Option<String> },
    Mtls { cert: String, key: String },
}
impl AuthSpec {
    pub fn kind(&self) -> &'static str {
        match self { AuthSpec::Bearer(_) => "bearer", AuthSpec::Header(..) => "header", AuthSpec::Basic(..) => "basic", AuthSpec::Query(..) => "query", AuthSpec::GrpcMeta(..) => "grpc-metadata", AuthSpec::OAuth2 { .. } => "oauth2-cc", AuthSpec::Mtls { .. } => "mtls" }
    }
    /// Env variables this spec reads (for printing client config; names only).
    pub fn env_names(&self) -> Vec<String> {
        let mut v = vec![];
        let mut add = |r: &ValueRef| if let ValueRef::Env(n) = r { v.push(n.clone()) };
        match self { AuthSpec::Bearer(r) | AuthSpec::Header(_, r) | AuthSpec::Query(_, r) | AuthSpec::GrpcMeta(_, r) => add(r), AuthSpec::Basic(a, b) => { add(a); add(b) }, AuthSpec::OAuth2 { id, secret, .. } => { add(id); add(secret) }, AuthSpec::Mtls { .. } => {} }
        v
    }
}

/// Splits on ':' but keeps "sec:NAME" / "env:NAME" together.
fn tokens(rest: &str) -> Vec<String> {
    let parts: Vec<&str> = rest.split(':').collect();
    let mut out = vec![]; let mut i = 0;
    while i < parts.len() {
        if (parts[i] == "sec" || parts[i] == "env") && i + 1 < parts.len() { out.push(format!("{}:{}", parts[i], parts[i + 1])); i += 2; } else { out.push(parts[i].to_string()); i += 1; }
    }
    out
}

fn header_name_ok(n: &str) -> bool { !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') }

/// `NAME=KIND:...` as given to `--auth`. Returns the source name it applies to and the spec.
pub fn parse_auth_flag(s: &str) -> Result<(String, AuthSpec)> {
    let (name, spec) = s.split_once('=').ok_or_else(|| anyhow!("--auth wants NAME=KIND:..., for example --auth api=bearer:API_TOKEN"))?;
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':' | '*')) { bail!("--auth: bad source name before '='"); }
    Ok((name.to_string(), parse_spec(spec)?))
}

pub fn parse_spec(spec: &str) -> Result<AuthSpec> {
    let (kind, rest) = spec.split_once(':').ok_or_else(|| anyhow!("auth spec must look like KIND:...; kinds: bearer, header, basic, query, grpc-metadata, oauth2-cc, mtls, sec"))?;
    match kind {
        "bearer" => Ok(AuthSpec::Bearer(parse_ref(rest)?)),
        "sec" => Ok(AuthSpec::Bearer(parse_ref(&format!("sec:{rest}"))?)),
        "header" | "query" | "grpc-metadata" => {
            let (n, r) = rest.split_once(':').ok_or_else(|| anyhow!("{kind}: wants {kind}:NAME:ENVVAR"))?;
            if !header_name_ok(n) { bail!("{kind}: bad name"); }
            let r = parse_ref(r)?;
            Ok(match kind { "header" => AuthSpec::Header(n.into(), r), "query" => AuthSpec::Query(n.into(), r), _ => AuthSpec::GrpcMeta(n.to_ascii_lowercase(), r) })
        }
        "basic" => { let t = tokens(rest); if t.len() != 2 { bail!("basic: wants basic:USER_ENV:PASS_ENV"); } Ok(AuthSpec::Basic(parse_ref(&t[0])?, parse_ref(&t[1])?)) }
        "mtls" => { let (c, k) = rest.split_once(':').ok_or_else(|| anyhow!("mtls: wants mtls:CERT_FILE:KEY_FILE"))?; Ok(AuthSpec::Mtls { cert: c.into(), key: k.into() }) }
        "oauth2-cc" => {
            // the token URL contains ':' (scheme, port): take scheme://authority/path up to the next ':' after the path starts
            let after = rest.find("://").ok_or_else(|| anyhow!("oauth2-cc: wants oauth2-cc:TOKEN_URL:CLIENT_ID_ENV:CLIENT_SECRET_ENV[:scope]"))? + 3;
            let slash = rest[after..].find('/').map(|i| after + i).ok_or_else(|| anyhow!("oauth2-cc: the token URL needs a path"))?;
            let end = rest[slash..].find(':').map(|i| slash + i).ok_or_else(|| anyhow!("oauth2-cc: missing client id/secret references"))?;
            let url = &rest[..end];
            let t = tokens(&rest[end + 1..]);
            if t.len() < 2 || t.len() > 3 { bail!("oauth2-cc: wants oauth2-cc:TOKEN_URL:CLIENT_ID_ENV:CLIENT_SECRET_ENV[:scope]"); }
            Ok(AuthSpec::OAuth2 { token_url: url.into(), id: parse_ref(&t[0])?, secret: parse_ref(&t[1])?, scope: t.get(2).cloned() })
        }
        _ => bail!("unknown auth kind {kind:?}; kinds: bearer, header, basic, query, grpc-metadata, oauth2-cc, mtls, sec"),
    }
}

// ---- config-file guard -------------------------------------------------------------------------------------------

const SECRETISH: &[&str] = &["authorization", "token", "secret", "password", "passwd", "apikey", "api_key", "api-key", "x-api-key", "bearer", "credential", "cookie", "private_key", "privatekey"];
const NOT_SECRET_SUFFIX: &[&str] = &["url", "uri", "endpoint", "type", "mode", "file", "path", "env", "scheme", "name", "header", "param", "location", "in"];

fn ref_like(v: &str) -> bool {
    let v = v.trim();
    let v = ["Bearer ", "Basic ", "Token ", "bearer ", "basic ", "token "].iter().find_map(|p| v.strip_prefix(p)).unwrap_or(v).trim();
    (v.starts_with("${") && v.ends_with('}') || v.starts_with('$') || v.starts_with("env:") || v.starts_with("sec:")) && parse_ref(v).is_ok()
}

/// Rejects a config document that holds literal secrets: values under secret-looking keys must be $ENV, env:NAME or sec:NAME.
/// Never echoes the value.
pub fn check_no_literal_secrets(v: &Value, ctx: &str) -> Result<()> { walk(v, ctx, "") }
fn walk(v: &Value, ctx: &str, path: &str) -> Result<()> {
    match v {
        Value::Object(m) => {
            for (k, val) in m {
                let kl = k.to_ascii_lowercase();
                let secretish = SECRETISH.iter().any(|s| kl.contains(s)) && !NOT_SECRET_SUFFIX.iter().any(|s| kl.ends_with(s));
                let p = if path.is_empty() { k.clone() } else { format!("{path}.{k}") };
                if secretish { if let Value::String(s) = val { if !s.is_empty() && !ref_like(s) { bail!("{ctx}: field {p:?} holds what looks like a literal secret; a config file may only reference secrets as \"$ENV\", \"env:NAME\" or \"sec:NAME\""); } } }
                walk(val, ctx, &p)?;
            }
            Ok(())
        }
        Value::Array(a) => { for (i, x) in a.iter().enumerate() { walk(x, ctx, &format!("{path}[{i}]"))?; } Ok(()) }
        _ => Ok(()),
    }
}

/// A config value that may be a reference ("$X", "${X}", "env:X", "sec:X", optionally after "Bearer "/"Basic "/"Token "):
/// the resolved value (registered for redaction); anything else is returned unchanged.
pub fn expand_ref_value(s: &str) -> Result<String> {
    let t = s.trim();
    for p in ["Bearer ", "Basic ", "Token ", "bearer ", "basic ", "token "] {
        if let Some(r) = t.strip_prefix(p) { if ref_like(r) { return Ok(format!("{p}{}", resolve_ref(&parse_ref(r.trim())?)?)); } }
    }
    if ref_like(t) { return resolve_ref(&parse_ref(t)?); }
    Ok(s.to_string())
}

/// Resolves the references under secret-looking keys of a (already checked) config document, in place.
pub fn resolve_config_refs(v: &mut Value) -> Result<()> {
    match v {
        Value::Object(m) => {
            for (k, val) in m.iter_mut() {
                let kl = k.to_ascii_lowercase();
                let secretish = SECRETISH.iter().any(|s| kl.contains(s)) && !NOT_SECRET_SUFFIX.iter().any(|s| kl.ends_with(s));
                match val { Value::String(s) if secretish => { *s = expand_ref_value(s)?; } other => resolve_config_refs(other)? }
            }
            Ok(())
        }
        Value::Array(a) => { for x in a { resolve_config_refs(x)?; } Ok(()) }
        _ => Ok(()),
    }
}

// ---- resolved credentials ----------------------------------------------------------------------------------------

#[derive(Default, Debug)]
pub struct Injected { pub headers: Vec<(String, String)>, pub query: Vec<(String, String)>, pub metadata: Vec<(String, String)> }

pub struct OAuth2 {
    token_url: String, id: String, secret: String, scope: Option<String>, http: HttpClient,
    cache: tokio::sync::Mutex<Option<(String, Instant)>>,
    pub fetches: std::sync::atomic::AtomicUsize,
}
impl OAuth2 {
    async fn token(&self) -> Result<String> {
        let mut g = self.cache.lock().await;
        if let Some((t, exp)) = g.as_ref() { if Instant::now() < *exp { return Ok(t.clone()); } }
        let mut body = "grant_type=client_credentials".to_string();
        if let Some(s) = &self.scope { body.push_str(&format!("&scope={}", redact::pct_encode(s))); }
        let basic = base64::engine::general_purpose::STANDARD.encode(format!("{}:{}", self.id, self.secret));
        let hdrs = vec![("content-type".to_string(), "application/x-www-form-urlencoded".to_string()), ("authorization".to_string(), format!("Basic {basic}"))];
        self.fetches.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let r = self.http.request("POST", &self.token_url, &hdrs, Some(body.into_bytes()), 64 * 1024).await.map_err(|e| anyhow!("oauth2 token request failed: {}", redact::redact(&format!("{e:#}"))))?;
        let j: Value = serde_json::from_slice(&r.body).map_err(|_| anyhow!("oauth2 token endpoint returned HTTP {} with a non-JSON body", r.status))?;
        if r.status / 100 != 2 { bail!("oauth2 token endpoint returned HTTP {}: {}", r.status, redact::redact(j.get("error").and_then(|e| e.as_str()).unwrap_or("error"))); }
        let tok = j.get("access_token").and_then(|t| t.as_str()).ok_or_else(|| anyhow!("oauth2 token response has no access_token"))?.to_string();
        let ttl = j.get("expires_in").and_then(|t| t.as_u64()).unwrap_or(3600);
        redact::register(&tok);
        // refresh before expiry: the cached token is dropped min(30s, ttl/2) early
        let early = Duration::from_secs(30).min(Duration::from_millis(ttl.saturating_mul(500)));
        *g = Some((tok.clone(), Instant::now() + Duration::from_secs(ttl).saturating_sub(early)));
        Ok(tok)
    }
}

enum Cred { Bearer(String), Header(String, String), Basic(String), Query(String, String), GrpcMeta(String, String), OAuth2(Arc<OAuth2>), Mtls }

/// A resolved credential, scoped to one host.
pub struct Credential { pub kind: &'static str, host: String, cred: Cred, pub mtls: Option<(String, String)> }

fn host_of(h: &str) -> String { h.trim().trim_matches(['[', ']']).to_ascii_lowercase() }

impl Credential {
    /// Resolves the references now (fails fast when a variable is unset) and binds the credential to `host`.
    pub fn resolve(spec: &AuthSpec, host: &str, http: &HttpClient) -> Result<Credential> {
        let host = host_of(host);
        let cred = match spec {
            AuthSpec::Bearer(r) => Cred::Bearer(resolve_ref(r)?),
            AuthSpec::Header(n, r) => Cred::Header(n.clone(), resolve_ref(r)?),
            AuthSpec::Basic(u, p) => { let (u, p) = (resolve_ref(u)?, resolve_ref(p)?); redact::register_basic(&u, &p); Cred::Basic(base64::engine::general_purpose::STANDARD.encode(format!("{u}:{p}"))) }
            AuthSpec::Query(n, r) => Cred::Query(n.clone(), resolve_ref(r)?),
            AuthSpec::GrpcMeta(n, r) => Cred::GrpcMeta(n.clone(), resolve_ref(r)?),
            AuthSpec::OAuth2 { token_url, id, secret, scope } => {
                let (id, secret) = (resolve_ref(id)?, resolve_ref(secret)?);
                let mut h = http.clone(); h.mtls = None;
                Cred::OAuth2(Arc::new(OAuth2 { token_url: token_url.clone(), id, secret, scope: scope.clone(), http: h, cache: Default::default(), fetches: Default::default() }))
            }
            AuthSpec::Mtls { cert, key } => { for f in [cert, key] { if !std::path::Path::new(f).is_file() { bail!("mtls: file {f} not found"); } } Cred::Mtls }
        };
        let mtls = if let AuthSpec::Mtls { cert, key } = spec { Some((cert.clone(), key.clone())) } else { None };
        Ok(Credential { kind: spec.kind(), host, cred, mtls })
    }
    pub fn oauth2(&self) -> Option<&Arc<OAuth2>> { if let Cred::OAuth2(o) = &self.cred { Some(o) } else { None } }

    /// What to add to a request to `target_host`. Refused for any host other than the one this credential belongs to.
    pub async fn inject(&self, target_host: &str) -> Result<Injected> {
        if host_of(target_host) != self.host { bail!("credential is bound to host {} and is not sent to {}", self.host, host_of(target_host)); }
        let mut i = Injected::default();
        match &self.cred {
            Cred::Bearer(t) => i.headers.push(("authorization".into(), format!("Bearer {t}"))),
            Cred::Header(n, v) => i.headers.push((n.clone(), v.clone())),
            Cred::Basic(b) => i.headers.push(("authorization".into(), format!("Basic {b}"))),
            Cred::Query(n, v) => i.query.push((n.clone(), v.clone())),
            Cred::GrpcMeta(n, v) => i.metadata.push((n.clone(), v.clone())),
            Cred::OAuth2(o) => { let t = o.token().await?; i.headers.push(("authorization".into(), format!("Bearer {t}"))); }
            Cred::Mtls => {}
        }
        Ok(i)
    }
}
