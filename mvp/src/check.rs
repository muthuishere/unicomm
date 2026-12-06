//! unicomm check <target>: a post-quantum readiness validator for a live HTTPS/WSS endpoint or a local folder.
//!
//! One target gets several SEPARATE handshakes (hybrid, pq-required, classical-only, MLKEM1024) so the report shows
//! what the server really does, not what one negotiation happened to pick. Output is a list of checks with a
//! status (pass / warn / fail / skip) and a one-line fix; the same code backs GET /api/check on the public demo.
//! Prototype: folder heuristics are string matches, not a code analysis. Not audited.
use crate::{cbom, is_pq, provider, quic_client, quic_conn_group, tls_versions, Kx, Policy};
use anyhow::{anyhow, bail, Result};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::ServerName;
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

// ---------- result model ----------

/// Info and Skip both serialize as "skip" (the JSON contract has four values); the table prints them apart.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status { Pass, Warn, Fail, Info, Skip }
impl Status {
    pub fn json(self) -> &'static str { match self { Status::Pass => "pass", Status::Warn => "warn", Status::Fail => "fail", Status::Info | Status::Skip => "skip" } }
    pub fn label(self) -> &'static str { match self { Status::Pass => "PASS", Status::Warn => "WARN", Status::Fail => "FAIL", Status::Info => "INFO", Status::Skip => "SKIP" } }
}

#[derive(Clone, Debug)]
pub struct Check { pub id: String, pub label: String, pub status: Status, pub detail: String, pub fix: String }
fn ck(id: &str, label: &str, status: Status, detail: impl Into<String>, fix: impl Into<String>) -> Check {
    Check { id: id.into(), label: label.into(), status, detail: detail.into(), fix: fix.into() }
}

#[derive(Clone, Debug)]
pub struct Report { pub target: String, pub checks: Vec<Check>, pub post_quantum: bool, pub protocols: Option<Value> }
impl Report {
    pub fn summary(&self) -> (usize, usize, usize) {
        let n = |s| self.checks.iter().filter(|c| c.status == s).count();
        (n(Status::Pass), n(Status::Warn), n(Status::Fail))
    }
    pub fn json(&self) -> Value {
        let (pass, warn, fail) = self.summary();
        let mut v = json!({
            "target": self.target,
            "checks": self.checks.iter().map(|c| json!({"id": c.id, "label": c.label, "status": c.status.json(), "detail": c.detail, "fix": c.fix})).collect::<Vec<_>>(),
            "summary": {"pass": pass, "warn": warn, "fail": fail},
            "post_quantum": self.post_quantum,
        });
        if let Some(p) = &self.protocols { v["protocols"] = p.clone(); } // endpoint checks only; folder checks keep the original shape
        v
    }
    /// 4 on any fail (same as cbom), else 0.
    pub fn exit_code(&self) -> i32 { if self.checks.iter().any(|c| c.status == Status::Fail) { 4 } else { 0 } }
    pub fn table(&self, policy: Policy) -> String {
        let mut s = format!("unicomm check {}  (policy {})\n\n", self.target, policy.name());
        let w = self.checks.iter().map(|c| c.id.len()).max().unwrap_or(10).min(48);
        for c in &self.checks {
            s += &format!("{:<5} {:<w$}  {}\n", c.status.label(), c.id, c.detail, w = w);
            if !c.fix.is_empty() && c.status != Status::Pass { s += &format!("      {:<w$}  fix: {}\n", "", c.fix, w = w); }
        }
        let (p, w2, f) = self.summary();
        s += &format!("\nsummary: {p} pass, {w2} warn, {f} fail | post-quantum key exchange: {} | exit {}\n", if self.post_quantum { "yes" } else { "no" }, self.exit_code());
        s
    }
}

// ---------- options, target parsing, SSRF guard ----------

/// How far the host may be trusted. Strict is for the public server: only https/wss on a few ports, public IPs only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Guard { None, PrivateIps, Strict }

#[derive(Clone, Debug)]
pub struct Opts { pub policy: Policy, pub ws_path: Option<String>, pub timeout: Duration, pub guard: Guard }
impl Default for Opts {
    fn default() -> Self { Opts { policy: Policy::Hybrid, ws_path: None, timeout: Duration::from_secs(10), guard: Guard::None } }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target { pub scheme: String, pub host: String, pub port: u16, pub path: String }
impl Target {
    pub fn wss(&self) -> bool { self.scheme == "wss" }
    pub fn plain(&self) -> bool { self.scheme == "http" || self.scheme == "ws" }
    pub fn host_header(&self) -> String {
        let h = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == if self.plain() { 80 } else { 443 } { h } else { format!("{h}:{}", self.port) }
    }
    pub fn display(&self) -> String { format!("{}://{}{}", self.scheme, self.host_header(), if self.path == "/" { "" } else { &self.path }) }
}

/// Accepts "https://h[:p]/path", "wss://...", "http://", "ws://", or bare "host[:port]" (= https). Rejects userinfo and any
/// character that could break out of the Host header or the request line.
pub fn parse_target(input: &str) -> Result<Target> {
    let input = input.trim();
    let (scheme, rest) = match input.split_once("://") {
        Some((s, r)) => (s.to_ascii_lowercase(), r),
        None => ("https".to_string(), input),
    };
    if !matches!(scheme.as_str(), "https" | "wss" | "http" | "ws") { bail!("unsupported scheme {scheme}: use https, wss, http or ws"); }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (auth, tail) = rest.split_at(end);
    if auth.contains('@') { bail!("user info (user@host) is not allowed in the target"); }
    let default_port = if scheme == "https" || scheme == "wss" { 443 } else { 80 };
    let (host, port) = if let Some(r) = auth.strip_prefix('[') {
        let (h, after) = r.split_once(']').ok_or_else(|| anyhow!("bad IPv6 literal"))?;
        (h.to_string(), match after.strip_prefix(':') { Some(p) => p.parse::<u16>().map_err(|_| anyhow!("bad port"))?, None if after.is_empty() => default_port, None => bail!("bad authority") })
    } else if auth.matches(':').count() == 1 {
        let (h, p) = auth.split_once(':').unwrap();
        (h.to_string(), p.parse::<u16>().map_err(|_| anyhow!("bad port {p}"))?)
    } else { (auth.to_string(), default_port) };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() { bail!("empty host"); }
    let ok = if host.contains(':') { host.parse::<Ipv6Addr>().is_ok() } else { host.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_') };
    if !ok { bail!("invalid host name"); }
    if port == 0 { bail!("bad port 0"); }
    let mut path = if tail.is_empty() || tail.starts_with('#') { "/".to_string() } else if tail.starts_with('/') { tail.to_string() } else { format!("/{tail}") };
    if let Some(i) = path.find('#') { path.truncate(i); }
    if !path.bytes().all(|b| (0x21..=0x7e).contains(&b)) { bail!("invalid characters in the path"); }
    if path.len() > 512 { bail!("path too long"); }
    Ok(Target { scheme, host, port, path })
}

pub fn allowed_port(p: u16) -> bool { p == 443 || (8443..=8446).contains(&p) }

fn v4_public(a: Ipv4Addr) -> bool {
    let [a0, a1, a2, _] = a.octets();
    !(a0 == 0 || a0 == 10 || a0 == 127 || a0 >= 224                       // this-net, private, loopback, multicast + reserved + broadcast
        || (a0 == 100 && (64..=127).contains(&a1))                         // CGNAT 100.64/10 (also Alibaba metadata 100.100.100.200)
        || (a0 == 169 && a1 == 254)                                        // link-local, cloud metadata 169.254.169.254
        || (a0 == 172 && (16..=31).contains(&a1)) || (a0 == 192 && a1 == 168)
        || (a0 == 192 && a1 == 0 && (a2 == 0 || a2 == 2)) || (a0 == 192 && a1 == 88 && a2 == 99)   // IETF protocol, TEST-NET-1, 6to4 relay
        || (a0 == 198 && (a1 == 18 || a1 == 19)) || (a0 == 198 && a1 == 51 && a2 == 100) || (a0 == 203 && a1 == 0 && a2 == 113))  // benchmarking, TEST-NET-2/3
}

/// True only for globally routable unicast addresses. Everything private, loopback, link-local, CGNAT, multicast,
/// reserved, documentation or transition-embedded-private is refused (IPv4 and IPv6).
pub fn is_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(a) => v4_public(a),
        IpAddr::V6(a) => {
            let s = a.segments();
            if (s[0] & 0xe000) != 0x2000 { return false; }                 // only 2000::/3 is global unicast (rejects ::, ::1, fe80, fc00, ff00, 64:ff9b::/96, 100::/64)
            if s[0] == 0x2001 && (s[1] == 0 || s[1] == 0x0db8 || (s[1] & 0xfff0) == 0x0010 || (s[1] & 0xfff0) == 0x0020) { return false; } // teredo, documentation, ORCHID
            if s[0] == 0x2002 { return v4_public(Ipv4Addr::new((s[1] >> 8) as u8, s[1] as u8, (s[2] >> 8) as u8, s[2] as u8)); } // 6to4: judge the embedded v4
            if s[0] == 0x3fff && s[1] < 0x1000 { return false; }           // documentation 3fff::/20
            true
        }
    }
}

/// Resolve once, validate every address, return the one to dial. The caller connects to this exact IP (no re-resolve).
pub async fn resolve(t: &Target, guard: Guard, to: Duration) -> Result<SocketAddr> {
    if guard == Guard::Strict {
        if !matches!(t.scheme.as_str(), "https" | "wss") { bail!("only https:// and wss:// targets are allowed"); }
        if !allowed_port(t.port) { bail!("port {} is not allowed (443, 8443-8446 only)", t.port); }
    }
    let mut ips: Vec<IpAddr> = match t.host.parse::<IpAddr>() {
        Ok(ip) => vec![ip],
        Err(_) => tokio::time::timeout(to, tokio::net::lookup_host((t.host.as_str(), t.port))).await
            .map_err(|_| anyhow!("DNS lookup timed out"))?.map_err(|e| anyhow!("cannot resolve {}: {e}", t.host))?.map(|a| a.ip()).collect(),
    };
    if ips.is_empty() { bail!("{} has no address", t.host); }
    if guard != Guard::None && let Some(bad) = ips.iter().find(|ip| !is_public_ip(**ip)) {
        bail!("refused: {} resolves to a non-public address ({bad}); private, loopback, link-local, CGNAT and metadata ranges are blocked", t.host);
    }
    ips.sort_by_key(|ip| ip.is_ipv6()); // prefer IPv4: many hosts have no IPv6 route
    Ok(SocketAddr::new(ips[0], t.port))
}

// ---------- probes ----------

#[derive(Clone, Copy)]
enum Offer { Hybrid, PqOnly, Classical, Mlkem1024 }

fn offer_cfg(o: Offer, alpn: &[&[u8]]) -> Result<Arc<rustls::ClientConfig>> {
    let (p, v): (Arc<CryptoProvider>, &'static [&'static rustls::SupportedProtocolVersion]) = match o {
        Offer::Hybrid => (provider(Kx::Prefer), tls_versions(Kx::Prefer)),
        Offer::PqOnly => (provider(Kx::Require), tls_versions(Kx::Require)),
        Offer::Classical => (provider(Kx::Classical), tls_versions(Kx::Classical)),
        Offer::Mlkem1024 => { let mut p = aws_lc_rs::default_provider(); p.kx_groups = vec![aws_lc_rs::kx_group::MLKEM1024]; (Arc::new(p), tls_versions(Kx::Cnsa2)) }
    };
    // Detector: accept any certificate so the key exchange can be judged on its own; trust is a separate check.
    let mut cfg = rustls::ClientConfig::builder_with_provider(p.clone()).with_protocol_versions(v)?
        .dangerous().with_custom_certificate_verifier(Arc::new(cbom::Record(p))).with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(Arc::new(cfg))
}

struct Hs { version: String, group: String, cipher: String, leaf: Option<Vec<u8>>, ms: u128 }

async fn connect_tls(addr: SocketAddr, host: &str, cfg: Arc<rustls::ClientConfig>, to: Duration) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let sni = ServerName::try_from(host.to_string()).map_err(|_| anyhow!("invalid server name"))?;
    let tcp = tokio::time::timeout(to, TcpStream::connect(addr)).await.map_err(|_| anyhow!("connect timed out"))?.map_err(|e| anyhow!("connect failed: {e}"))?;
    tokio::time::timeout(to, tokio_rustls::TlsConnector::from(cfg).connect(sni, tcp)).await.map_err(|_| anyhow!("handshake timed out"))?.map_err(|e| anyhow!("{}", clean_err(&e)))
}
fn clean_err(e: &std::io::Error) -> String {
    e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()).map(|r| format!("{r:?}")).unwrap_or_else(|| e.to_string())
}

fn hs_of(s: &tokio_rustls::client::TlsStream<TcpStream>, t0: Instant) -> Hs {
    let c = s.get_ref().1;
    Hs { version: c.protocol_version().map(|v| format!("{v:?}")).unwrap_or("?".into()),
        group: c.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or("none".into()),
        cipher: c.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or("?".into()),
        leaf: c.peer_certificates().and_then(|v| v.first()).map(|d| d.as_ref().to_vec()), ms: t0.elapsed().as_millis() }
}

async fn handshake(addr: SocketAddr, host: &str, o: Offer, to: Duration) -> Result<Hs> {
    let t0 = Instant::now();
    let s = connect_tls(addr, host, offer_cfg(o, &[b"h2", b"http/1.1"])?, to).await?; // h2 too, so a gRPC-only (h2-only) server is judged on its key exchange
    Ok(hs_of(&s, t0))
}

struct Http { status: String, headers: Vec<(String, String)> }
impl Http { fn header(&self, n: &str) -> Option<&str> { self.headers.iter().find(|(k, _)| k == n).map(|(_, v)| v.as_str()) } }

async fn http_head<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, req: String) -> Result<Http> {
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") && buf.len() < 16 * 1024 {
        let n = s.read(&mut chunk).await?;
        if n == 0 { break; }
        buf.extend_from_slice(&chunk[..n]);
    }
    let text = String::from_utf8_lossy(&buf).into_owned();
    let mut lines = text.split("\r\n");
    let status = lines.next().unwrap_or("").to_string();
    if !status.starts_with("HTTP/") { bail!("not an HTTP response"); }
    let headers = lines.take_while(|l| !l.is_empty()).filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string())).collect();
    Ok(Http { status, headers })
}

fn get_req(t: &Target) -> String {
    format!("GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: unicomm-check/{}\r\nAccept: */*\r\nConnection: close\r\n\r\n", t.path, t.host_header(), env!("CARGO_PKG_VERSION"))
}

const WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ=="; // RFC 6455 section 1.3 example key
const WS_ACCEPT: &str = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

/// wss://: handshake + HTTP upgrade. Returns (group, detail).
async fn wss_probe(addr: SocketAddr, t: &Target, path: &str, to: Duration) -> Result<(String, String)> {
    let t0 = Instant::now();
    let mut s = connect_tls(addr, &t.host, offer_cfg(Offer::Hybrid, &[b"http/1.1"])?, to).await?;
    let hs = hs_of(&s, t0);
    let req = format!("GET {path} HTTP/1.1\r\nHost: {}\r\nUser-Agent: unicomm-check/{}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {WS_KEY}\r\n\r\n", t.host_header(), env!("CARGO_PKG_VERSION"));
    let r = tokio::time::timeout(to, http_head(&mut s, req)).await.map_err(|_| anyhow!("upgrade timed out"))??;
    if !r.status.contains(" 101") { bail!("no WebSocket upgrade: {}", r.status); }
    if let Some(a) = r.header("sec-websocket-accept") && a != WS_ACCEPT { bail!("101 with a wrong Sec-WebSocket-Accept"); }
    Ok((hs.group, format!("upgrade 101 on {path}")))
}

/// What the server's HTTP/3 control stream SETTINGS say (RFC 9114 7.2.4 / draft-ietf-webtrans-http3). Advertisement only:
/// no WebTransport session is opened, so "offered" means "the server announces support", not "a session was accepted".
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct H3Settings { read: bool, webtransport: bool, connect_protocol: bool, datagram: bool }

fn varint(b: &[u8]) -> Option<(u64, usize)> {
    let n = 1usize << (b.first()? >> 6);
    if b.len() < n { return None; }
    Some((b[..n].iter().enumerate().fold(0u64, |a, (i, x)| (a << 8) | if i == 0 { (x & 0x3f) as u64 } else { *x as u64 }), n))
}

/// Parse a control-stream prefix: stream type 0, then a SETTINGS (0x04) frame. None = need more bytes or not a control stream.
fn parse_h3_settings(b: &[u8]) -> Option<H3Settings> {
    let (ty, a) = varint(b)?;
    if ty != 0 { return None; }
    let (ft, c) = varint(&b[a..])?;
    let (len, d) = varint(&b[a + c..])?;
    if ft != 4 { return None; }
    let start = a + c + d;
    let mut p = b.get(start..start.checked_add(len as usize)?)?;
    let mut s = H3Settings { read: true, ..Default::default() };
    while !p.is_empty() {
        let (id, i) = varint(p)?;
        let (val, j) = varint(&p[i..])?;
        p = &p[i + j..];
        match id { 0x08 => s.connect_protocol = val != 0, 0x33 => s.datagram = val != 0,
            0x2b60_3742 | 0x14e9_cd29 | 0xc671_706a => s.webtransport |= val != 0, _ => {} }
    }
    Some(s)
}

async fn read_h3_settings(conn: &quinn::Connection, to: Duration) -> H3Settings {
    let fut = async {
        for _ in 0..6 {
            let mut rx = conn.accept_uni().await.ok()?;
            let (mut buf, mut tmp) = (Vec::new(), [0u8; 256]);
            while buf.len() < 1024 {
                let n = rx.read(&mut tmp).await.ok()??;
                buf.extend_from_slice(&tmp[..n]);
                if let Some(s) = parse_h3_settings(&buf) { return Some(s); }
                if matches!(varint(&buf), Some((t, _)) if t != 0) { break; } // QPACK or grease stream: next one
            }
        }
        None
    };
    tokio::time::timeout(to, fut).await.ok().flatten().unwrap_or_default()
}

async fn quic_probe(addr: SocketAddr, host: &str, to: Duration) -> Result<(String, H3Settings)> {
    let cfg = offer_cfg(Offer::Hybrid, &[b"h3"])?;
    let mut ep = quinn::Endpoint::client(if addr.is_ipv6() { "[::]:0".parse()? } else { "0.0.0.0:0".parse()? })?;
    ep.set_default_client_config(quic_client(cfg)?);
    let conn = tokio::time::timeout(to, ep.connect(addr, host).map_err(|e| anyhow!("{e}"))?).await.map_err(|_| anyhow!("QUIC handshake timed out (UDP blocked, or no HTTP/3 here)"))?.map_err(|e| anyhow!("{e}"))?;
    let g = quic_conn_group(&conn, Kx::Prefer);
    let st = read_h3_settings(&conn, to.min(Duration::from_secs(2))).await;
    conn.close(0u32.into(), b"done");
    Ok((g, st))
}

async fn trust_probe(addr: SocketAddr, host: &str, to: Duration) -> Result<()> {
    let cfg = crate::client_tls(Kx::Prefer, None, true, &[b"http/1.1"])?;
    connect_tls(addr, host, cfg, to).await.map(|_| ())
}

fn alt_svc_h3_port(v: &str) -> Option<u16> {
    v.split(',').map(str::trim).find(|e| e.starts_with("h3=") || e.starts_with("h3-"))
        .and_then(|e| e.split_once('"')).and_then(|(_, r)| r.split_once('"')).and_then(|(a, _)| a.rsplit_once(':')).and_then(|(_, p)| p.parse().ok())
}
fn hsts_max_age(v: &str) -> Option<u64> {
    v.split(';').map(str::trim).find_map(|d| d.to_ascii_lowercase().strip_prefix("max-age=").map(|x| x.trim_matches('"').to_string())).and_then(|x| x.parse().ok())
}

// ---------- gRPC probe ----------

#[derive(Clone, Debug, Default)]
struct GrpcProbe {
    alpn: Option<String>, group: String,
    detected: bool, grpc_status: Option<i32>,
    /// Some(Some(code)) = answered, Some(None) unreachable by this probe; health: grpc-status of Health/Check (+ serving status).
    health_status: Option<i32>, health_serving: Option<i32>,
    reflection_status: Option<i32>, reflection_version: &'static str, services: Vec<String>,
}

struct Rpc { content_type: Option<String>, grpc_status: Option<i32>, msg: Vec<u8> }

/// One unary-shaped gRPC request on an open h2 connection; the response body is capped at 64 KiB.
async fn grpc_rpc(tx: &mut hyper::client::conn::http2::SendRequest<http_body_util::Full<bytes::Bytes>>, authority: &str, path: &str, msg: &[u8]) -> Result<Rpc> {
    use http_body_util::BodyExt;
    let mut body = Vec::with_capacity(5 + msg.len());
    body.push(0); body.extend_from_slice(&(msg.len() as u32).to_be_bytes()); body.extend_from_slice(msg);
    let req = hyper::Request::post(format!("https://{authority}{path}")).header("content-type", "application/grpc").header("te", "trailers")
        .header("user-agent", concat!("unicomm-check/", env!("CARGO_PKG_VERSION"))).body(http_body_util::Full::new(bytes::Bytes::from(body)))?;
    let res = tx.send_request(req).await?;
    let hv = |h: &hyper::HeaderMap, n: &str| h.get(n).and_then(|v| v.to_str().ok()).map(str::to_string);
    let content_type = hv(res.headers(), "content-type");
    let mut grpc_status = hv(res.headers(), "grpc-status").and_then(|s| s.parse().ok());
    let mut data = Vec::new();
    let mut b = res.into_body();
    while let Some(f) = b.frame().await {
        let f = f?;
        if let Some(d) = f.data_ref() { if data.len() + d.len() > 64 * 1024 { break } data.extend_from_slice(d); }
        else if let Ok(t) = f.into_trailers() { grpc_status = grpc_status.or_else(|| hv(&t, "grpc-status").and_then(|s| s.parse().ok())); }
    }
    let msg = if data.len() >= 5 { let n = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize; data.get(5..5 + n).map(<[u8]>::to_vec).unwrap_or_default() } else { Vec::new() };
    Ok(Rpc { content_type, grpc_status, msg })
}

/// Offer h2 (+ http/1.1), and when the server picks h2 send two read-only gRPC probes: grpc.health.v1 Check with an empty
/// message, and reflection ListServices. Detected = a response with content-type application/grpc* or a grpc-status.
/// Sends nothing else; the dialed address is the already guarded one.
async fn grpc_probe(addr: SocketAddr, host: &str, authority: &str, to: Duration) -> Result<GrpcProbe> {
    use prost::Message;
    use crate::grpc_server::pb::*;
    let s = connect_tls(addr, host, offer_cfg(Offer::Hybrid, &[b"h2", b"http/1.1"])?, to).await?;
    let (alpn, group) = { let c = s.get_ref().1;
        (c.alpn_protocol().map(|a| String::from_utf8_lossy(a).into_owned()), c.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or("none".into())) };
    let mut p = GrpcProbe { alpn: alpn.clone(), group, ..Default::default() };
    if alpn.as_deref() != Some("h2") { return Ok(p); }
    let (mut tx, conn) = hyper::client::conn::http2::Builder::new(hyper_util::rt::TokioExecutor::new()).handshake(hyper_util::rt::TokioIo::new(s)).await?;
    let conn_task = tokio::spawn(async move { let _ = conn.await; });
    let work = async {
        let seen = |r: &Rpc| r.grpc_status.is_some() || r.content_type.as_deref().is_some_and(|c| c.starts_with("application/grpc"));
        let h = grpc_rpc(&mut tx, authority, "/grpc.health.v1.Health/Check", &[]).await?;
        p.detected = seen(&h);
        p.grpc_status = h.grpc_status;
        if p.detected {
            p.health_status = h.grpc_status;
            if h.grpc_status == Some(0) { p.health_serving = HealthCheckResponse::decode(h.msg.as_slice()).ok().map(|r| r.status); }
            let req = ServerReflectionRequest { host: String::new(), message_request: Some(reflection_request::MessageRequest::ListServices("*".into())) }.encode_to_vec();
            for (ver, path) in [("v1", "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"), ("v1alpha", "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo")] {
                let r = grpc_rpc(&mut tx, authority, path, &req).await?;
                p.reflection_status = r.grpc_status;
                if r.grpc_status == Some(0) {
                    p.reflection_version = ver;
                    if let Ok(ServerReflectionResponse { message_response: Some(reflection_response::MessageResponse::ListServicesResponse(l)), .. }) = ServerReflectionResponse::decode(r.msg.as_slice()) {
                        p.services = l.service.into_iter().map(|s| s.name).take(50).collect();
                    }
                    break;
                }
                if r.grpc_status != Some(12) { break; } // only UNIMPLEMENTED means "try the older service name"
            }
        }
        Ok::<_, anyhow::Error>(())
    };
    let r = tokio::time::timeout(to, work).await;
    conn_task.abort();
    match r { Ok(Ok(())) => {}, Ok(Err(e)) if !p.detected => return Err(e), _ => {} } // keep what was learned before a later failure
    Ok(p)
}

fn grpc_code_name(c: i32) -> String { format!("{} ({})", c, crate::grpc::frame::Code::from_i32(c).name()) }

// ---------- the endpoint check ----------

const FIX_PQ: &str = "enable X25519MLKEM768 on the server/TLS terminator (OpenSSL 3.5+, Go 1.24+, rustls prefer-post-quantum, current nginx/Caddy/Cloudflare)";

/// Parse, resolve (guarded), probe. Err means the target was refused or malformed (a server should answer 400).
/// The whole call is bounded by opts.timeout.
pub async fn check_url(input: &str, o: &Opts) -> Result<Report> {
    let t = parse_target(input)?;
    if let Some(p) = &o.ws_path && (!p.starts_with('/') || !p.bytes().all(|b| (0x21..=0x7e).contains(&b)) || p.len() > 512) {
        bail!("--ws path must start with / and contain no spaces");
    }
    if t.plain() {
        if o.guard == Guard::Strict { bail!("only https:// and wss:// targets are allowed"); }
        let st = if o.policy.requires_pq() { Status::Fail } else { Status::Warn };
        return Ok(Report { target: t.display(), post_quantum: false, protocols: None, checks: vec![ck("plain-transport", "Transport encryption", st,
            format!("{} is plaintext: no TLS, so no key exchange to check", t.display()), format!("serve it over {} (TLS 1.3 with X25519MLKEM768)", if t.scheme == "ws" { "wss://" } else { "https://" }))] });
    }
    let inner = async {
        let addr = resolve(&t, o.guard, o.timeout / 4).await?;
        Ok::<_, anyhow::Error>(probe_endpoint(&t, addr, o).await)
    };
    match tokio::time::timeout(o.timeout, inner).await {
        Ok(r) => r,
        Err(_) => Ok(Report { target: t.display(), post_quantum: false, protocols: None, checks: vec![ck("timeout", "Completed in time", Status::Fail, format!("no answer within {}s", o.timeout.as_secs()), "check reachability, firewall and that the host speaks TLS on this port")] }),
    }
}

async fn probe_endpoint(t: &Target, addr: SocketAddr, o: &Opts) -> Report {
    let to = (o.timeout * 3 / 10).max(Duration::from_millis(500));
    let host = t.host.as_str();
    let ws_path = o.ws_path.clone().or_else(|| t.wss().then(|| t.path.clone()));
    let main = async {
        let t0 = Instant::now();
        let mut s = match connect_tls(addr, host, offer_cfg(Offer::Hybrid, &[b"http/1.1"])?, to).await {
            Ok(s) => s,
            Err(e) => { // an h2-only server (gRPC) refuses http/1.1 ALPN: still judge its TLS, just without HTTP headers
                let t1 = Instant::now();
                let s = connect_tls(addr, host, offer_cfg(Offer::Hybrid, &[b"h2"])?, to).await.map_err(|_| e)?;
                return Ok::<_, anyhow::Error>((hs_of(&s, t1), Err(anyhow!("server speaks h2 only (no HTTP/1.1)"))));
            }
        };
        let hs = hs_of(&s, t0);
        let http = match tokio::time::timeout(to, http_head(&mut s, get_req(t))).await { Ok(r) => r, Err(_) => Err(anyhow!("no HTTP response within {}s", to.as_secs())) };
        Ok::<_, anyhow::Error>((hs, http))
    };
    let wss_fut = async { match &ws_path { Some(p) => Some(wss_probe(addr, t, p, to).await), None => None } };
    let authority = t.host_header();
    let (main, pq, classical, m1024, quic, trust, wss, grpc) = tokio::join!(
        main, handshake(addr, host, Offer::PqOnly, to), handshake(addr, host, Offer::Classical, to), handshake(addr, host, Offer::Mlkem1024, to),
        quic_probe(addr, host, to), trust_probe(addr, host, to), wss_fut, grpc_probe(addr, host, &authority, to));
    let tgt = t.display();
    let mut checks = Vec::new();
    let (hs, http) = match main {
        Ok(x) => x,
        Err(e) => {
            checks.push(ck("reachable", "TLS handshake", Status::Fail, format!("handshake with {addr} failed: {e}"), "check the host, port, firewall and that the port serves TLS; a PQ-only server must still accept a client that offers X25519MLKEM768"));
            return Report { target: tgt, checks, post_quantum: false, protocols: None };
        }
    };
    let pq_ok = is_pq(&hs.group);
    checks.push(ck("reachable", "TLS handshake", Status::Pass, format!("{addr} answered in {} ms", hs.ms), ""));
    checks.push(if hs.version.contains("1_3") { ck("tls-version", "TLS version", Status::Pass, "TLS 1.3", "") }
        else { ck("tls-version", "TLS version", Status::Warn, format!("{}: TLS 1.3 not negotiated (PQ key exchange needs 1.3)", hs.version), "enable TLS 1.3 and drop TLS 1.2 where clients allow") });
    checks.push(if pq_ok { ck("kx-hybrid", "Hybrid key exchange", Status::Pass, format!("client offered X25519MLKEM768 first; server picked {}", hs.group), "") }
        else { ck("kx-hybrid", "Hybrid key exchange", Status::Fail, format!("server picked {} although X25519MLKEM768 was offered: not post-quantum (harvest-now-decrypt-later exposure)", hs.group), FIX_PQ) });
    checks.push(match &pq {
        Ok(h) => ck("kx-pq-required", "PQ-only client accepted", Status::Pass, format!("a client that offers only X25519MLKEM768 connected ({})", h.group), ""),
        Err(e) if !pq_ok => ck("kx-pq-required", "PQ-only client accepted", Status::Skip, format!("refused, same cause as kx-hybrid: {e}"), ""),
        Err(e) => ck("kx-pq-required", "PQ-only client accepted", Status::Fail, format!("a PQ-only client was refused although the hybrid one got PQ: {e}"), "make sure X25519MLKEM768 is enabled for every listener and TLS version"),
    });
    checks.push(match &classical {
        Ok(h) => {
            let st = if o.policy.requires_pq() { Status::Fail } else { Status::Warn };
            ck("classical-downgrade", "Classical-only client", st, format!("accepts classical-only clients ({} {}): downgrade exposure, an active attacker can strip the PQ offer", h.version, h.group),
                "to forbid downgrade serve a pq-required listener (X25519MLKEM768 only) for clients that support it; hybrid keeps legacy interop by design")
        }
        Err(e) => ck("classical-downgrade", "Classical-only client", Status::Pass, format!("refused a client without PQ ({e})"), ""),
    });
    checks.push(match &m1024 {
        Ok(h) => ck("kx-mlkem1024", "MLKEM1024 (CNSA 2.0)", Status::Info, format!("accepts MLKEM1024 ({})", h.group), ""),
        Err(_) => ck("kx-mlkem1024", "MLKEM1024 (CNSA 2.0)", Status::Info, "MLKEM1024 not accepted (only needed for US national-security systems; browsers do not offer it)", "enable MLKEM1024 only if you must meet CNSA 2.0 (policy cnsa2)"),
    });
    checks.push(ck("tls-cipher", "Cipher suite", Status::Info, hs.cipher.clone(), if hs.cipher.contains("AES_256") { "" } else { "TLS13_AES_256_GCM_SHA384 is the CNSA choice; AES-128 / ChaCha20 are fine for general use" }));
    match hs.leaf.as_deref().and_then(|d| cbom::parse_cert(d).ok()) {
        Some(c) => {
            let key = if c.key_detail.is_empty() { c.key_alg.clone() } else { format!("{} {}", c.key_alg, c.key_detail) };
            let pq_sig = c.sig_alg.starts_with("ML-DSA") || c.key_alg.starts_with("ML-DSA");
            checks.push(if pq_sig { ck("cert-signature", "Certificate signature", Status::Pass, format!("{} signature, {key} key (post-quantum)", c.sig_alg), "") }
                else if c.sig_alg.to_ascii_lowercase().contains("sha1") { ck("cert-signature", "Certificate signature", Status::Warn, format!("{} signature, {key} key: SHA-1 is broken", c.sig_alg), "reissue with SHA-256 or better") }
                else { ck("cert-signature", "Certificate signature", Status::Info, format!("{} signature, {key} key: classical, not quantum-resistant. Expected today: PQ certificates (ML-DSA) are not yet trusted by browsers or public CAs", c.sig_alg), "no action yet; reissue on ML-DSA when your CA and clients support it (key exchange protects recorded traffic now, signatures only matter against a live attacker)") });
            checks.push(if c.days_left < 0 { ck("cert-expiry", "Certificate expiry", Status::Fail, format!("expired on {}", c.not_after), "renew the certificate now") }
                else if c.days_left < 30 { ck("cert-expiry", "Certificate expiry", Status::Warn, format!("expires in {} days ({})", c.days_left, c.not_after), "renew soon and check auto-renewal") }
                else { ck("cert-expiry", "Certificate expiry", Status::Pass, format!("{} days left ({})", c.days_left, c.not_after), "") });
        }
        None => { checks.push(ck("cert-signature", "Certificate signature", Status::Skip, "certificate not readable", "")); checks.push(ck("cert-expiry", "Certificate expiry", Status::Skip, "certificate not readable", "")); }
    }
    checks.push(match &trust {
        Ok(()) => ck("cert-trust", "Certificate trusted", Status::Pass, "chain and host name verify against the system roots", ""),
        Err(e) => ck("cert-trust", "Certificate trusted", Status::Warn, format!("not verified: {e}"), "serve a certificate from a public CA for this name (or run this check where your CA is trusted)"),
    });
    let alt = http.as_ref().ok().and_then(|h| h.header("alt-svc")).map(str::to_string);
    let h3_port = alt.as_deref().and_then(alt_svc_h3_port);
    checks.push(match (&http, &alt, h3_port) {
        (Err(e), _, _) => ck("alt-svc", "HTTP/3 advertised (Alt-Svc)", Status::Skip, format!("no HTTP response to read headers from: {e:#}"), ""),
        (_, Some(a), Some(p)) => ck("alt-svc", "HTTP/3 advertised (Alt-Svc)", Status::Pass, format!("Alt-Svc: {a}{}", if p != t.port { format!(" (h3 port {p} differs from {}; the QUIC check below probes udp/{})", t.port, t.port) } else { String::new() }), ""),
        _ => ck("alt-svc", "HTTP/3 advertised (Alt-Svc)", Status::Info, "no Alt-Svc h3 entry: browsers will not upgrade to HTTP/3", "add an Alt-Svc: h3=\":443\" header if the server speaks HTTP/3"),
    });
    checks.push(match &quic {
        Ok((g, _)) if is_pq(g) => ck("http3", "HTTP/3 (QUIC) handshake", Status::Pass, format!("QUIC handshake ok, group {g}"), ""),
        Ok((g, _)) => ck("http3", "HTTP/3 (QUIC) handshake", if o.policy.requires_pq() { Status::Fail } else { Status::Warn }, format!("QUIC handshake ok but group {g}: not post-quantum on HTTP/3"), "enable X25519MLKEM768 in the QUIC/HTTP/3 stack as well"),
        Err(e) if alt.is_some() => ck("http3", "HTTP/3 (QUIC) handshake", Status::Warn, format!("Alt-Svc advertises h3 but QUIC failed: {e:#}"), "open udp/443 (or the advertised port) or drop the Alt-Svc header"),
        Err(e) => ck("http3", "HTTP/3 (QUIC) handshake", Status::Info, format!("no HTTP/3 on udp/{}: {e:#}", t.port), ""),
    });
    checks.push(match &http {
        Err(e) => ck("hsts", "HSTS", Status::Skip, format!("no HTTP response: {e:#}"), ""),
        Ok(h) => match h.header("strict-transport-security").map(|v| (v, hsts_max_age(v))) {
            Some((v, Some(a))) if a >= 15_552_000 => ck("hsts", "HSTS", Status::Pass, format!("Strict-Transport-Security: {v}"), ""),
            Some((v, a)) => ck("hsts", "HSTS", Status::Warn, format!("Strict-Transport-Security: {v} ({})", if a == Some(0) { "disabled, max-age=0" } else { "max-age under 180 days" }), "send Strict-Transport-Security: max-age=31536000; includeSubDomains"),
            None => ck("hsts", "HSTS", Status::Warn, format!("no Strict-Transport-Security header ({})", h.status), "send Strict-Transport-Security: max-age=31536000; includeSubDomains so a plaintext first request cannot be stripped"),
        },
    });
    checks.push(match (&ws_path, wss) {
        (None, _) | (_, None) => ck("wss", "WSS upgrade", Status::Skip, "not checked: pass a wss:// URL or --ws /path", ""),
        (Some(_), Some(Ok((g, d)))) if is_pq(&g) => ck("wss", "WSS upgrade", Status::Pass, format!("{d}, group {g}"), ""),
        (Some(_), Some(Ok((g, d)))) => ck("wss", "WSS upgrade", Status::Fail, format!("{d}, but group {g} is not post-quantum"), FIX_PQ),
        (Some(p), Some(Err(e))) => ck("wss", "WSS upgrade", Status::Fail, format!("{p}: {e:#}"), "check the path, that the server upgrades WebSocket on it, and any proxy Upgrade headers"),
    });
    // ---- gRPC / QUIC / WebTransport rows (read-only probes on the same guarded address; never raw TCP/UDP to other hosts) ----
    let pq_fail = if o.policy.requires_pq() { Status::Fail } else { Status::Warn };
    let grpc_json: Value = match &grpc {
        Err(e) => {
            checks.push(ck("alpn-h2", "HTTP/2 offered (ALPN h2)", Status::Skip, format!("unknown: probe failed: {e:#}"), ""));
            checks.push(ck("grpc", "gRPC", Status::Skip, "unknown: the HTTP/2 probe did not complete", ""));
            json!({"detected": null, "state": "unknown"})
        }
        Ok(g) => {
            let h2 = g.alpn.as_deref() == Some("h2");
            checks.push(if h2 { ck("alpn-h2", "HTTP/2 offered (ALPN h2)", Status::Pass, "server selected h2 via ALPN", "") }
                else { ck("alpn-h2", "HTTP/2 offered (ALPN h2)", Status::Info, format!("ALPN selected {}: no HTTP/2, so no gRPC", g.alpn.as_deref().unwrap_or("nothing")), "enable h2 in the TLS terminator if you serve gRPC") });
            if !g.detected {
                checks.push(ck("grpc", "gRPC", Status::Info, if h2 { "not detected: no application/grpc answer to a Health/Check probe" } else { "not detected: h2 not offered" }, ""));
            } else {
                checks.push(ck("grpc", "gRPC", Status::Pass, format!("detected: application/grpc answered, grpc-status {}", g.grpc_status.map(grpc_code_name).unwrap_or("none".into())), ""));
                checks.push(match (g.health_status, g.health_serving) {
                    (Some(0), s) => ck("grpc-health", "gRPC health service", Status::Pass, format!("grpc.health.v1.Health/Check answered, {}", match s { Some(1) => "SERVING".to_string(), Some(2) => "NOT_SERVING".into(), Some(n) => format!("status {n}"), None => "status unreadable".into() }), ""),
                    (Some(c), _) => ck("grpc-health", "gRPC health service", Status::Info, format!("grpc.health.v1.Health/Check returned {}", grpc_code_name(c)), "implement grpc.health.v1.Health so load balancers and probes can check it"),
                    _ => ck("grpc-health", "gRPC health service", Status::Skip, "unknown", ""),
                });
                checks.push(match g.reflection_status {
                    Some(0) => ck("grpc-reflection", "gRPC reflection", Status::Info, format!("enabled ({}): {} service(s) listed{}", g.reflection_version, g.services.len(), if g.services.is_empty() { String::new() } else { format!(": {}", g.services.join(", ")) }),
                        "reflection publishes your API schema to anyone who can connect; fine for dev, disable it in production unless intended"),
                    Some(12) => ck("grpc-reflection", "gRPC reflection", Status::Pass, "not enabled (UNIMPLEMENTED)", ""),
                    Some(c) => ck("grpc-reflection", "gRPC reflection", Status::Info, format!("not readable: {}", grpc_code_name(c)), ""),
                    None => ck("grpc-reflection", "gRPC reflection", Status::Skip, "unknown", ""),
                });
                checks.push(if is_pq(&g.group) { ck("grpc-kx", "gRPC key exchange", Status::Pass, format!("h2 connection negotiated {}", g.group), "") }
                    else { ck("grpc-kx", "gRPC key exchange", pq_fail, format!("h2 connection negotiated {}: not post-quantum", g.group), FIX_PQ) });
            }
            json!({"detected": g.detected, "state": if g.detected { "detected" } else { "not detected" }, "alpn_h2": h2, "alpn": g.alpn,
                "grpc_status": g.grpc_status, "health": g.detected.then(|| json!({"grpc_status": g.health_status, "serving_status": g.health_serving})),
                "reflection": g.detected.then(|| json!({"enabled": g.reflection_status.map(|c| c == 0), "grpc_status": g.reflection_status, "version": g.reflection_version, "services": g.services})),
                "key_exchange": g.group, "post_quantum": is_pq(&g.group)})
        }
    };
    let (wt_row, wt_json) = match &quic {
        Err(_) => (ck("webtransport", "WebTransport", Status::Skip, "unknown: no HTTP/3 handshake, so no SETTINGS to read", ""), json!({"state": "unknown"})),
        Ok((_, s)) if !s.read => (ck("webtransport", "WebTransport", Status::Skip, "unknown: HTTP/3 answered but its SETTINGS were not read in time", ""), json!({"state": "unknown"})),
        Ok((_, s)) if s.webtransport => (ck("webtransport", "WebTransport", Status::Pass, format!("offered: SETTINGS announce WebTransport (extended CONNECT {}, datagrams {}); no session was opened", if s.connect_protocol { "on" } else { "off" }, if s.datagram { "on" } else { "off" }), ""),
            json!({"state": "offered", "settings_read": true, "connect_protocol": s.connect_protocol, "h3_datagram": s.datagram})),
        Ok((_, s)) => (ck("webtransport", "WebTransport", Status::Info, "not detected: HTTP/3 SETTINGS do not announce WebTransport", ""), json!({"state": "not detected", "settings_read": true, "connect_protocol": s.connect_protocol, "h3_datagram": s.datagram})),
    };
    checks.push(wt_row);
    let quic_json = match &quic {
        Ok((g, _)) => json!({"http3": "detected", "alt_svc": alt, "key_exchange": g, "post_quantum": is_pq(g)}),
        Err(_) if alt.is_some() => json!({"http3": "advertised but unreachable", "alt_svc": alt}),
        // UDP/443 silence cannot tell "no QUIC" from "UDP filtered", so it is not claimed as absence.
        Err(_) => json!({"http3": "not detected", "alt_svc": alt, "note": "no QUIC answer on this udp port; a filtered path looks the same"}),
    };
    let protocols = json!({"grpc": grpc_json, "quic": quic_json, "webtransport": wt_json,
        "raw_quic": {"state": "unknown", "note": "raw QUIC uses private ALPNs, so a generic probe cannot tell; test it with unicomm quic"}});
    Report { target: tgt, checks, post_quantum: pq_ok, protocols: Some(protocols) }
}

// ---------- rate limit (used by the public /api routes) ----------

pub struct RateLimiter { max: usize, window: Duration, hits: Mutex<HashMap<IpAddr, VecDeque<Instant>>> }
impl RateLimiter {
    pub fn new(max: usize, window: Duration) -> Self { RateLimiter { max, window, hits: Mutex::new(HashMap::new()) } }
    pub fn allow(&self, ip: IpAddr) -> bool {
        let key = match ip.to_canonical() { IpAddr::V6(a) => { let mut s = a.segments(); for x in &mut s[4..] { *x = 0; } IpAddr::V6(Ipv6Addr::from(s)) } v4 => v4 }; // one budget per IPv6 /64
        let now = Instant::now();
        let Ok(mut m) = self.hits.lock() else { return false };
        if m.len() > 10_000 { m.retain(|_, q| q.back().is_some_and(|t| now.duration_since(*t) < self.window)); if m.len() > 10_000 { return false; } }
        let q = m.entry(key).or_default();
        while q.front().is_some_and(|t| now.duration_since(*t) >= self.window) { q.pop_front(); }
        if q.len() >= self.max { return false; }
        q.push_back(now);
        true
    }
}

// ---------- folder mode ----------

const SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", "vendor", ".venv", "venv", "__pycache__", "dist", "build", ".next", ".idea", ".gradle", ".cache"];
const SKIP_FILES: &[&str] = &["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "cargo.lock", "go.sum", "poetry.lock", "composer.lock", "gemfile.lock"];
const NAMESPACE_HOSTS: &[&str] = &["w3.org", "schemas.microsoft.com", "schemas.xmlsoap.org", "schemas.openxmlformats.org", "purl.org", "json-schema.org", "xmlns.com", "ietf.org", "apache.org", "gnu.org", "creativecommons.org", "opensource.org", "spdx.org", "semver.org", "shields.io"];

/// URLs in a line of text: the candidate runs to whitespace, a quote, a bracket or a template marker, minus trailing punctuation.
pub fn extract_urls(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let lower = line.to_ascii_lowercase();
    for scheme in ["https://", "http://", "wss://", "ws://"] {
        let mut from = 0;
        while let Some(i) = lower[from..].find(scheme) {
            let start = from + i;
            from = start + scheme.len();
            if start > 0 && lower.as_bytes()[start - 1].is_ascii_alphanumeric() { continue; } // "ws://" inside "wss://" etc.
            let rest = &line[start..];
            let end = rest.find(|c: char| c.is_whitespace() || "\"'<>)]}\\|^{$,;".contains(c) || c == '\u{60}').unwrap_or(rest.len());
            let u = rest[..end].trim_end_matches(['.', ':', '!', '?', '*']);
            if u.len() > scheme.len() { out.push(u.to_string()); }
        }
    }
    out
}

fn ignorable_host(h: &str) -> bool {
    let local = h == "localhost" || h.ends_with(".localhost") || h.ends_with(".local") || h.ends_with(".internal") || h.ends_with(".test") || h.ends_with(".invalid") || h.ends_with(".example")
        || h == "0.0.0.0" || h == "::1" || h == "::" || h.starts_with("127.") || !h.contains(['.', ':']);
    let placeholder = matches!(h.rsplit('.').nth(1), Some("example")) || h.starts_with("example.") || h.contains("your-") || h.contains("yourdomain") || h.contains("my-domain");
    let ns = NAMESPACE_HOSTS.iter().any(|n| h == *n || h.ends_with(&format!(".{n}")));
    local || placeholder || ns
}

#[derive(Default)]
struct Finds { files: usize, urls: usize, endpoints: BTreeMap<String, String>, http: Vec<String>, ws: Vec<String>, keygen: Vec<String>, curves: Vec<String>, gotls: Vec<String> }

const RSA_PATS: &[&str] = &["rsa.generatekey", "rsa.generate_private_key", "rsa.generate(", "generate_private_key(public_exponent", "keypairgenerator.getinstance(\"rsa\")", "genrsa", "-algorithm rsa", "ssh-keygen -t rsa", "rsa_generate_key", "rsa::generate", "generatekeypair('rsa'", "generatekeypairsync('rsa'", "generatekeypair(\"rsa\"", "generatekeypairsync(\"rsa\"", "rsacryptoserviceprovider", "rsa.create("];
const EC_PATS: &[&str] = &["ecdsa.generatekey", "ec.generate_private_key", "ecdsa.generate(", "keypairgenerator.getinstance(\"ec\")", "-algorithm ec", "ecparam -genkey", "generatekeypair('ec'", "generatekeypairsync('ec'", "generatekeypair(\"ec\"", "generatekeypairsync(\"ec\"", "pkcs_ecdsa", "ecdsa.create(", "p256::ecdsa", "ecdsasigningkey"];
const CURVE_KEYS: &[&str] = &["curvepreferences", "ecdh_curve", "set_groups_list", "set_groups(", "kx_groups", "supported_groups", "groups_list", "--curves", "ssl_ecdh_curve", "curveid{"];
const CURVE_VALS: &[&str] = &["x25519", "prime256v1", "secp256r1", "p256", "curvep256", "secp384r1"];

fn scan_text(path: &str, text: &str, f: &mut Finds) {
    let mut gotls_seen = false;
    let has_mlkem_file = text.to_ascii_lowercase().contains("mlkem");
    for (n, line) in text.lines().enumerate() {
        if line.len() > 2000 { continue; }
        let loc = format!("{path}:{}", n + 1);
        let l = line.to_ascii_lowercase();
        if l.contains("://") {
            for u in extract_urls(line) {
                let Ok(t) = parse_target(&u) else { continue };
                if ignorable_host(&t.host) { continue; }
                f.urls += 1;
                match t.scheme.as_str() {
                    "http" => f.http.push(format!("{loc} {}", t.display())),
                    "ws" => f.ws.push(format!("{loc} {}", t.display())),
                    _ => { f.endpoints.entry(format!("{}:{}", if t.host.contains(':') { format!("[{}]", t.host) } else { t.host.clone() }, t.port)).or_insert(loc.clone()); }
                }
            }
        }
        if RSA_PATS.iter().any(|p| l.contains(p)) { f.keygen.push(format!("{loc} RSA key generation")); }
        else if EC_PATS.iter().any(|p| l.contains(p)) { f.keygen.push(format!("{loc} ECDSA key generation")); }
        if CURVE_KEYS.iter().any(|k| l.contains(k)) && CURVE_VALS.iter().any(|v| l.contains(v)) && !l.contains("mlkem") && !l.contains("kyber") { f.curves.push(format!("{loc} classical-only curve/group config")); }
        if !gotls_seen && !has_mlkem_file && line.contains("tls.Config{") { gotls_seen = true; f.gotls.push(format!("{loc} tls.Config without X25519MLKEM768")); }
    }
}

fn walk(dir: &Path, f: &mut Finds, base: &Path) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut es: Vec<_> = rd.flatten().collect();
    es.sort_by_key(|e| e.file_name());
    for e in es {
        if f.files >= 20_000 { return; }
        let Ok(ft) = e.file_type() else { continue };
        if ft.is_symlink() { continue; }
        let name = e.file_name().to_string_lossy().to_string();
        let p = e.path();
        if ft.is_dir() { if !SKIP_DIRS.contains(&name.as_str()) { walk(&p, f, base); } continue; }
        let lname = name.to_ascii_lowercase();
        if SKIP_FILES.contains(&lname.as_str()) || lname.ends_with(".min.js") || lname.ends_with(".map") || lname.ends_with(".svg") { continue; }
        if e.metadata().map(|m| m.len() > 512 * 1024).unwrap_or(true) { continue; }
        let Ok(bytes) = std::fs::read(&p) else { continue };
        if bytes[..bytes.len().min(1024)].contains(&0) { continue; } // binary
        f.files += 1;
        let rel = p.strip_prefix(base).unwrap_or(&p).display().to_string();
        scan_text(&rel, &String::from_utf8_lossy(&bytes), f);
    }
}

fn listing(v: &[String]) -> String {
    let mut s = v.iter().take(5).cloned().collect::<Vec<_>>().join("; ");
    if v.len() > 5 { s += &format!("; +{} more", v.len() - 5); }
    s
}

/// Folder (repo, agent skill, MCP server): URLs and hosts, plain http/ws, classical-crypto patterns (heuristic), the cbom
/// certificate inventory, then a live check of each distinct https/wss endpoint (at most max).
pub async fn check_dir(dir: &Path, o: &Opts, max: usize) -> Result<Report> {
    if !dir.is_dir() { bail!("{} is not a directory", dir.display()); }
    let mut f = Finds::default();
    walk(dir, &mut f, dir);
    let strict = o.policy.requires_pq();
    let transport = if strict { Status::Fail } else { Status::Warn };
    let mut checks = vec![ck("files-scanned", "Files scanned", Status::Info, format!("{} text files, {} distinct-host URLs, {} https/wss endpoints", f.files, f.urls, f.endpoints.len()), "")];
    let mut heur = |id: &str, label: &str, hits: &Vec<String>, st: Status, fix: &str| {
        checks.push(if hits.is_empty() { ck(id, label, Status::Pass, "none found", "") }
            else { ck(id, label, st, format!("{} match(es): {}", hits.len(), listing(hits)), fix) });
    };
    heur("plain-http", "Plain http:// URLs", &f.http, transport, "use https:// (and a server that negotiates X25519MLKEM768); keep http:// only for loopback");
    heur("plain-ws", "Plain ws:// URLs", &f.ws, transport, "use wss://");
    heur("classical-keygen", "RSA / ECDSA key generation (heuristic)", &f.keygen, Status::Warn, "classical keys are fine for signatures today; plan ML-DSA, and never use RSA/ECDH for key exchange of long-lived secrets");
    heur("classical-curves", "Classical-only curve/group config (heuristic)", &f.curves, Status::Warn, "add X25519MLKEM768 first in the group list (Go: tls.X25519MLKEM768; OpenSSL 3.5+: X25519MLKEM768:X25519)");
    heur("go-tls-config", "tls.Config without X25519MLKEM768 (heuristic)", &f.gotls, Status::Warn, "Go 1.24+ enables X25519MLKEM768 by default when CurvePreferences is unset; set go.mod go >= 1.24 and do not pin CurvePreferences to classical curves");
    let assets = cbom::collect(&[dir.to_path_buf()], &[], false).unwrap_or_default();
    let worst = assets.iter().filter_map(|a| a.worst()).max();
    let first_fix = assets.iter().flat_map(|a| &a.findings).find(|x| Some(x.severity) == worst).map(|x| format!("{}: {}", x.issue, x.fix)).unwrap_or_default();
    checks.push(match worst {
        _ if assets.is_empty() => ck("cbom-inventory", "Certificate inventory (cbom)", Status::Pass, "no certificates in the folder", ""),
        Some(cbom::Severity::High) => ck("cbom-inventory", "Certificate inventory (cbom)", transport, format!("{} certificate(s), HIGH finding: {first_fix}", assets.len()), "run unicomm cbom --dir <folder> for the full list and reissue"),
        Some(cbom::Severity::Medium) => ck("cbom-inventory", "Certificate inventory (cbom)", Status::Warn, format!("{} certificate(s), MEDIUM finding: {first_fix}", assets.len()), "run unicomm cbom --dir <folder>"),
        _ => ck("cbom-inventory", "Certificate inventory (cbom)", Status::Pass, format!("{} certificate(s), no HIGH/MEDIUM findings (classical certificates are LOW until PQ certificates are trusted)", assets.len()), ""),
    });
    let eps: Vec<(String, String)> = f.endpoints.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    let skipped = eps.len().saturating_sub(max);
    let ep_opts = Opts { guard: if o.guard == Guard::None { Guard::PrivateIps } else { o.guard }, ws_path: None, ..o.clone() };
    use futures_util::StreamExt;
    let mut results: Vec<(String, String, Result<Report>)> = futures_util::stream::iter(eps.into_iter().take(max))
        .map(|(hp, loc)| { let eo = ep_opts.clone(); async move { let r = check_url(&format!("https://{hp}"), &eo).await; (hp, loc, r) } })
        .buffer_unordered(4).collect().await;
    results.sort_by(|a, b| a.0.cmp(&b.0));
    let mut all_pq = !results.is_empty();
    for (hp, loc, r) in results {
        let id = format!("endpoint:{hp}");
        let label = format!("Endpoint {hp} (from {loc})");
        match r {
            Err(e) => { all_pq = false; checks.push(ck(&id, &label, Status::Skip, format!("not probed: {e:#}"), "")) }
            Ok(rep) => {
                all_pq &= rep.post_quantum;
                let bad: Vec<&Check> = rep.checks.iter().filter(|c| matches!(c.status, Status::Fail | Status::Warn)).collect();
                let unreachable = rep.checks.iter().any(|c| c.id == "reachable" && c.status == Status::Fail);
                let st = if unreachable { Status::Warn } else if bad.iter().any(|c| c.status == Status::Fail) { Status::Fail } else if bad.is_empty() { Status::Pass } else { Status::Warn };
                let kx = rep.checks.iter().find(|c| c.id == "kx-hybrid" || c.id == "reachable").map(|c| c.detail.clone()).unwrap_or_default();
                let ids = bad.iter().map(|c| c.id.as_str()).collect::<Vec<_>>().join(", ");
                let fix = bad.iter().find(|c| c.status == Status::Fail).or(bad.first()).map(|c| c.fix.clone()).unwrap_or_default();
                checks.push(ck(&id, &label, st, if ids.is_empty() { kx } else { format!("{kx} | issues: {ids}") }, fix));
            }
        }
    }
    if skipped > 0 { checks.push(ck("endpoint-limit", "Endpoint limit", Status::Info, format!("{skipped} more endpoint(s) not probed (--max {max})"), "raise --max to check them")); }
    Ok(Report { target: dir.display().to_string(), checks, post_quantum: all_pq, protocols: None })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn ip(s: &str) -> IpAddr { s.parse().unwrap() }

    #[test]
    fn ip_filter_blocks_non_public() {
        for s in ["127.0.0.1", "127.255.0.9", "10.0.0.1", "172.16.0.1", "172.31.255.255", "192.168.1.1", "169.254.169.254", "169.254.0.1", "100.64.0.1", "100.127.255.255", "100.100.100.200",
            "0.0.0.0", "0.1.2.3", "224.0.0.1", "240.0.0.1", "255.255.255.255", "192.0.2.1", "198.18.0.1", "198.51.100.7", "203.0.113.9", "192.0.0.8",
            "::", "::1", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:10.1.2.3", "::ffff:169.254.169.254", "64:ff9b::7f00:1", "2001:db8::1", "2001::1", "2002:7f00:1::1", "2002:a9fe:a9fe::1", "fec0::1", "fd00:ec2::254", "3fff::1"] {
            assert!(!is_public_ip(ip(s)), "{s} must be refused");
        }
    }
    #[test]
    fn ip_filter_allows_public() {
        for s in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "172.32.0.1", "172.15.255.255", "100.63.255.255", "100.128.0.1", "192.169.0.1", "2606:4700:4700::1111", "2a00:1450:4001::1", "::ffff:8.8.8.8", "2002:0808:0808::1"] {
            assert!(is_public_ip(ip(s)), "{s} must be allowed");
        }
    }
    #[test]
    fn ports_and_schemes() {
        for p in [443, 8443, 8444, 8445, 8446] { assert!(allowed_port(p)); }
        for p in [80, 22, 8080, 8447, 8442, 6379, 9200] { assert!(!allowed_port(p)); }
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        for u in ["http://example.com/", "ws://example.com/", "https://example.com:22/", "https://127.0.0.1/", "https://[::1]/", "https://169.254.169.254/latest/meta-data/", "https://10.0.0.5:8443/", "https://user@example.com/", "https://exa mple.com/", "ftp://example.com/"] {
            let r = rt.block_on(check_url(u, &Opts { guard: Guard::Strict, timeout: Duration::from_secs(3), ..Opts::default() }));
            assert!(r.is_err(), "{u} must be refused, got {:?}", r.map(|r| r.target));
        }
    }
    #[test]
    fn h3_settings_parse() {
        // control stream type 0, SETTINGS frame: ENABLE_CONNECT_PROTOCOL=1, H3_DATAGRAM=1, ENABLE_WEBTRANSPORT=1 (4-byte id 0x2b603742)
        let wt = [0u8, 4, 10, 0x08, 1, 0x40, 0x33, 1, 0xab, 0x60, 0x37, 0x42, 1];
        let mut b = wt.to_vec(); b[2] = (b.len() - 3) as u8;
        assert_eq!(parse_h3_settings(&b), Some(H3Settings { read: true, webtransport: true, connect_protocol: true, datagram: true }));
        let plain = [0u8, 4, 2, 0x06, 0x40]; // MAX_FIELD_SECTION_SIZE-ish, truncated varint value -> not parsed
        assert!(parse_h3_settings(&plain).is_none());
        let none = [0u8, 4, 2, 0x08, 1];
        assert_eq!(parse_h3_settings(&none), Some(H3Settings { read: true, connect_protocol: true, ..Default::default() }));
        assert!(parse_h3_settings(&[2u8, 4, 0]).is_none(), "QPACK stream is not the control stream");
        assert!(parse_h3_settings(&[0u8, 4, 9, 1]).is_none(), "incomplete frame waits for more bytes");
    }
    #[test]
    fn target_parsing() {
        let t = parse_target("https://Example.com:8443/a/b?x=1#f").unwrap();
        assert_eq!((t.scheme.as_str(), t.host.as_str(), t.port, t.path.as_str()), ("https", "example.com", 8443, "/a/b?x=1"));
        assert_eq!(parse_target("example.com").unwrap().port, 443);
        assert_eq!(parse_target("example.com:8444").unwrap().port, 8444);
        assert_eq!(parse_target("wss://[2001:db8::1]:8443/ws").unwrap().host, "2001:db8::1");
        assert!(parse_target("https://a.com\r\nX: y/").is_err());
        assert!(parse_target("https://a.com:99999/").is_err());
    }
    #[test]
    fn json_shape() {
        let r = Report { target: "https://x".into(), post_quantum: true, protocols: None, checks: vec![
            ck("a", "A", Status::Pass, "d", ""), ck("b", "B", Status::Warn, "d", "f"), ck("c", "C", Status::Fail, "d", "f"), ck("d", "D", Status::Info, "d", ""), ck("e", "E", Status::Skip, "d", "")] };
        let j = r.json();
        let mut keys: Vec<&str> = j.as_object().unwrap().keys().map(|s| s.as_str()).collect(); keys.sort();
        assert_eq!(keys, ["checks", "post_quantum", "summary", "target"]);
        assert_eq!(j["summary"], json!({"pass": 1, "warn": 1, "fail": 1}));
        assert_eq!(j["post_quantum"], json!(true));
        let mut ck_keys: Vec<&str> = j["checks"][0].as_object().unwrap().keys().map(|s| s.as_str()).collect(); ck_keys.sort();
        assert_eq!(ck_keys, ["detail", "fix", "id", "label", "status"]);
        let statuses: Vec<&str> = j["checks"].as_array().unwrap().iter().map(|c| c["status"].as_str().unwrap()).collect();
        assert_eq!(statuses, ["pass", "warn", "fail", "skip", "skip"]);
        assert_eq!(r.exit_code(), 4);
    }
    #[test]
    fn rate_limiter() {
        let l = RateLimiter::new(3, Duration::from_secs(60));
        let a = ip("203.0.113.1");
        assert!(l.allow(a) && l.allow(a) && l.allow(a));
        assert!(!l.allow(a));
        assert!(l.allow(ip("203.0.113.2")));
        assert!(l.allow(ip("2606:4700::1")) && l.allow(ip("2606:4700::2")) && l.allow(ip("2606:4700::3")) && !l.allow(ip("2606:4700::4"))); // same /64
    }
    #[test]
    fn url_extraction_and_scan() {
        assert_eq!(extract_urls("curl 'https://api.foo.dev/v1/x?y=1'. and (http://bar.io/a), wss://s.io:8443/ws"), ["https://api.foo.dev/v1/x?y=1", "http://bar.io/a", "wss://s.io:8443/ws"]);
        let mut f = Finds::default();
        scan_text("a.go", "c := &tls.Config{}\nu := \"http://plain.dev/x\"\nv := \"ws://plain.dev/s\"\nw := \"https://good.dev/\"\nkey, _ := rsa.GenerateKey(rand.Reader, 2048)\nCurvePreferences: []tls.CurveID{tls.X25519}\n<svg xmlns=\"http://www.w3.org/2000/svg\"> http://localhost:3000", &mut f);
        assert_eq!((f.http.len(), f.ws.len(), f.keygen.len(), f.curves.len(), f.gotls.len()), (1, 1, 1, 1, 1));
        assert!(f.endpoints.contains_key("good.dev:443"));
        assert!(!f.endpoints.contains_key("www.w3.org:443"));
    }
    #[test]
    fn header_parsing() {
        assert_eq!(alt_svc_h3_port("h3=\":8446\"; ma=86400, h3-29=\":8446\""), Some(8446));
        assert_eq!(alt_svc_h3_port("clear"), None);
        assert_eq!(hsts_max_age("max-age=31536000; includeSubDomains"), Some(31536000));
        assert_eq!(hsts_max_age("includeSubDomains"), None);
    }
}
