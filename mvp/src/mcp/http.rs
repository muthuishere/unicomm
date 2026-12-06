//! Upstream HTTP client for the gateway. Built on UniComm's own TLS config (so `--policy` is enforced and the negotiated
//! key exchange is reported), not on toolnexus's reqwest-based `http_tool`. One connection per request, HTTP/1.1, no redirects.
use crate::{client_tls_auth, is_pq, Policy};
use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::{net::TcpStream, io::{AsyncRead, AsyncWrite}};

/// What the TLS handshake with the upstream negotiated.
#[derive(Clone, Debug)]
pub struct KxInfo { pub protocol: &'static str, pub key_exchange: String, pub post_quantum: bool, pub policy: Policy }
impl KxInfo {
    pub fn meta(&self) -> Value { json!({"protocol": self.protocol, "keyExchange": self.key_exchange, "postQuantum": self.post_quantum, "policy": self.policy.name()}) }
    pub fn line(&self) -> String { format!("* {} key_exchange={} post_quantum={} policy={}", self.protocol, self.key_exchange, self.post_quantum, self.policy.name()) }
}

#[derive(Clone)]
pub struct HttpClient { pub policy: Policy, pub cacert: Option<String>, pub mtls: Option<(String, String)>, pub timeout: Duration }

pub struct Resp { pub status: u16, pub headers: Vec<(String, String)>, pub body: Vec<u8>, pub truncated: bool, pub kx: KxInfo }
impl Resp {
    pub fn header(&self, n: &str) -> Option<&str> { self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(n)).map(|(_, v)| v.as_str()) }
    pub fn text(&self) -> String { String::from_utf8_lossy(&self.body).into_owned() }
}

/// (scheme, host, port, path+query)
pub fn split_url(url: &str) -> Result<(String, String, u16, String)> {
    let u: http::Uri = url.parse().map_err(|_| anyhow!("not a valid URL"))?;
    let scheme = u.scheme_str().ok_or_else(|| anyhow!("URL has no scheme"))?.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" { bail!("unsupported URL scheme {scheme:?}"); }
    let host = u.host().ok_or_else(|| anyhow!("URL has no host"))?.trim_matches(['[', ']']).to_string();
    let port = u.port_u16().unwrap_or(if scheme == "https" { 443 } else { 80 });
    let pq = u.path_and_query().map(|p| p.as_str().to_string()).unwrap_or_else(|| "/".into());
    Ok((scheme, host, port, if pq.is_empty() { "/".into() } else { pq }))
}

impl HttpClient {
    pub async fn request(&self, method: &str, url: &str, headers: &[(String, String)], body: Option<Vec<u8>>, max_body: usize) -> Result<Resp> {
        tokio::time::timeout(self.timeout, self.request_inner(method, url, headers, body, max_body)).await
            .map_err(|_| anyhow!("upstream HTTP request timed out after {:?}", self.timeout))?
    }

    async fn request_inner(&self, method: &str, url: &str, headers: &[(String, String)], body: Option<Vec<u8>>, max_body: usize) -> Result<Resp> {
        let (scheme, host, port, target) = split_url(url)?;
        let authority = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
        let tcp = TcpStream::connect((host.as_str(), port)).await.with_context(|| format!("connect {authority}"))?;
        tcp.set_nodelay(true).ok();
        if scheme == "https" {
            let cfg = client_tls_auth(self.policy.kx(), self.cacert.as_deref(), true, &[b"http/1.1"], self.mtls.as_ref().map(|(c, k)| (c.as_str(), k.as_str())))?;
            let name = rustls::pki_types::ServerName::try_from(host.clone()).map_err(|_| anyhow!("bad server name"))?;
            let tls = tokio_rustls::TlsConnector::from(cfg).connect(name, tcp).await.with_context(|| format!("TLS handshake with {authority} (policy {})", self.policy.name()))?;
            let group = tls.get_ref().1.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or_else(|| "none".into());
            let kx = KxInfo { protocol: "https", post_quantum: is_pq(&group), key_exchange: group, policy: self.policy };
            if self.policy.requires_pq() && !kx.post_quantum { bail!("policy {} not met: key exchange {}", self.policy.name(), kx.key_exchange); }
            self.exchange(tls, kx, method, &authority, &target, headers, body, max_body).await
        } else {
            if self.policy.requires_pq() { bail!("plaintext http:// is refused by policy {}", self.policy.name()); }
            let kx = KxInfo { protocol: "http", key_exchange: "none".into(), post_quantum: false, policy: self.policy };
            self.exchange(tcp, kx, method, &authority, &target, headers, body, max_body).await
        }
    }

    async fn exchange<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(&self, io: S, kx: KxInfo, method: &str, authority: &str, target: &str, headers: &[(String, String)], body: Option<Vec<u8>>, max_body: usize) -> Result<Resp> {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await.context("http/1.1 handshake")?;
        tokio::spawn(async move { let _ = conn.await; });
        let mut rb = http::Request::builder().method(method).uri(target).header("host", authority).header("user-agent", "unicomm-mcp").header("accept", "application/json, */*;q=0.5");
        for (k, v) in headers { rb = rb.header(k.as_str(), v.as_str()); }
        let req = rb.body(Full::new(Bytes::from(body.unwrap_or_default()))).map_err(|e| anyhow!("bad request: {e}"))?;
        let resp = sender.send_request(req).await.context("send request")?;
        let status = resp.status().as_u16();
        let hdrs = resp.headers().iter().map(|(k, v)| (k.to_string(), v.to_str().unwrap_or("").to_string())).collect();
        let mut body = resp.into_body();
        let (mut buf, mut truncated) = (Vec::new(), false);
        while let Some(f) = body.frame().await {
            let f = f.context("read response body")?;
            if let Some(d) = f.data_ref() {
                let room = max_body.saturating_sub(buf.len());
                if d.len() > room { buf.extend_from_slice(&d[..room]); truncated = true; break; }
                buf.extend_from_slice(d);
            }
        }
        Ok(Resp { status, headers: hdrs, body: buf, truncated, kx })
    }
}
