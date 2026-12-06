//! Who may open a relay session: --auth-url (the link service decides) or --keys-file (dev and tests).
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper_util::rt::TokioIo;
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::net::TcpStream;

pub enum Auth {
    Keys(HashMap<String, String>),
    Url(UrlAuth),
    /// Tunnel mode: name -> sha256(token) registry file, reloaded when it changes.
    Tokens(Arc<super::tokens::TokenStore>),
}

pub enum Verdict {
    Allow,
    /// Refuse the dial with this status. `body` is the auth service's own body when it sent one.
    Refuse { status: u16, code: &'static str, body: Option<Bytes> },
    /// The auth service could not be asked (network, TLS, timeout): 503, never "allow".
    Unavailable,
}

impl Auth {
    pub fn from_keys_file(path: &str) -> Result<Auth> {
        let t = std::fs::read_to_string(path).with_context(|| format!("cannot read --keys-file {path}"))?;
        let m: HashMap<String, String> = serde_json::from_str(&t).with_context(|| format!("--keys-file {path} must be a JSON object {{name: key}}"))?;
        Ok(Auth::Keys(m.into_iter().map(|(k, v)| (k.to_ascii_lowercase(), v)).collect()))
    }

    pub fn url(url: &str, ca: Option<String>) -> Result<Auth> { Ok(Auth::Url(UrlAuth::parse(url, ca)?)) }

    pub async fn check(&self, name: &str, key: &str) -> Verdict {
        match self {
            Auth::Keys(m) => match m.get(name) {
                None => Verdict::Refuse { status: 404, code: "link_not_found", body: None },
                Some(k) if ct_eq(k.as_bytes(), key.as_bytes()) => Verdict::Allow,
                Some(_) => Verdict::Refuse { status: 401, code: "unauthorized", body: None },
            },
            Auth::Url(u) => u.check(name, key).await,
            // 401 for an unknown name too: the dial must not tell a stranger which names exist
            Auth::Tokens(t) => match t.check(name, key) {
                super::tokens::Check::Ok => Verdict::Allow,
                _ => Verdict::Refuse { status: 401, code: "unauthorized", body: None },
            },
        }
    }
}

/// Constant-time equality (length leaks, content does not).
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub struct UrlAuth {
    uri: http::Uri,
    host: String,
    port: u16,
    tls: Option<tokio_rustls::TlsConnector>,
}

impl UrlAuth {
    fn parse(url: &str, ca: Option<String>) -> Result<UrlAuth> {
        let uri: http::Uri = url.parse().with_context(|| format!("bad --auth-url {url}"))?;
        let https = match uri.scheme_str() { Some("https") => true, Some("http") => false, _ => return Err(anyhow!("--auth-url must be http:// or https://")) };
        let host = uri.host().ok_or_else(|| anyhow!("--auth-url has no host"))?.to_string();
        let port = uri.port_u16().unwrap_or(if https { 443 } else { 80 });
        let tls = if https { Some(tokio_rustls::TlsConnector::from(crate::client_tls(crate::Kx::Prefer, ca.as_deref(), true, &[b"http/1.1"])?)) } else { None };
        Ok(UrlAuth { uri, host, port, tls })
    }

    async fn call(&self, name: &str, key: &str) -> Result<(u16, Bytes)> {
        let tcp = TcpStream::connect((self.host.as_str(), self.port)).await?;
        tcp.set_nodelay(true).ok();
        let body = serde_json::json!({"name": name, "key": key}).to_string();
        let req = http::Request::post(self.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/"))
            .header(http::header::HOST, &self.host)
            .header(http::header::CONTENT_TYPE, "application/json")
            .header(http::header::CONNECTION, "close")
            .body(Full::new(Bytes::from(body)))?;
        macro_rules! go {
            ($io:expr) => {{
                let (mut tx, conn) = hyper::client::conn::http1::handshake(TokioIo::new($io)).await?;
                tokio::spawn(async move { let _ = conn.await; });
                let resp = tx.send_request(req).await?;
                let status = resp.status().as_u16();
                let b = Limited::new(resp.into_body(), 4096).collect().await.map(|c| c.to_bytes()).unwrap_or_default();
                Ok((status, b))
            }};
        }
        match &self.tls {
            None => go!(tcp),
            Some(t) => { let io = t.connect(rustls::pki_types::ServerName::try_from(self.host.clone())?, tcp).await?; go!(io) }
        }
    }

    async fn check(&self, name: &str, key: &str) -> Verdict {
        match tokio::time::timeout(Duration::from_secs(5), self.call(name, key)).await {
            Ok(Ok((200, _))) => Verdict::Allow,
            Ok(Ok((status, body))) => {
                let code = match status { 401 => "unauthorized", 403 => "link_disabled", 404 => "link_not_found", _ => "auth_refused" };
                Verdict::Refuse { status, code, body: (!body.is_empty()).then_some(body) }
            }
            Ok(Err(e)) => { eprintln!("[relay] auth-url failed: {e:#}"); Verdict::Unavailable }
            Err(_) => { eprintln!("[relay] auth-url timed out"); Verdict::Unavailable }
        }
    }
}

pub type SharedAuth = Arc<Auth>;

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn keys_file_verdicts() {
        let a = Auth::Keys([("rosa".to_string(), "k1".to_string())].into());
        assert!(matches!(a.check("rosa", "k1").await, Verdict::Allow));
        assert!(matches!(a.check("rosa", "k2").await, Verdict::Refuse { status: 401, .. }));
        assert!(matches!(a.check("nobody", "k1").await, Verdict::Refuse { status: 404, .. }));
    }
    #[test]
    fn ct_eq_works() { assert!(ct_eq(b"abc", b"abc")); assert!(!ct_eq(b"abc", b"abd")); assert!(!ct_eq(b"abc", b"ab")); }
}
