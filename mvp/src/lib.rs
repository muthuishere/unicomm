//! Shared TLS setup for the UniComm Phase-1 post-quantum MVP.
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use std::sync::Arc;

pub const HTTP_PORT: u16 = 8088;       // plain HTTP (demo only, --demo-insecure)
pub const PQ_PORT: u16 = 8443;         // HTTPS + HTTP/3, post-quantum
pub const CLASSIC_PORT: u16 = 8444;    // HTTPS + HTTP/3, classical only (demo only, --demo-insecure)
pub const CNSA2_PORT: u16 = 8445;      // HTTPS + HTTP/3, CNSA 2.0 profile (server flag --profile cnsa2)

/// Internal key-exchange policy. Classical and Prefer exist ONLY for the --demo-insecure comparison
/// listener and the must-refuse probes; no public API (C ABI, pqcurl) can select them.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kx { Classical, Prefer, Require, Cnsa2 }

/// Public security profile. Post-quantum is mandatory in both.
///   default: TLS 1.3, X25519MLKEM768 only, AES-256-GCM preferred (AES-128-GCM / ChaCha20 kept for browsers).
///   cnsa2:   TLS 1.3, MLKEM1024 only, TLS13_AES_256_GCM_SHA384 only, ML-DSA-87 / P-384 certificate signatures only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile { Default, Cnsa2 }

impl Profile {
    pub const ALL: [Profile; 2] = [Profile::Default, Profile::Cnsa2];
    pub fn parse(s: &str) -> Option<Profile> {
        match s { "default" => Some(Profile::Default), "cnsa2" => Some(Profile::Cnsa2), _ => None }
    }
    pub fn name(self) -> &'static str { match self { Profile::Default => "default", Profile::Cnsa2 => "cnsa2" } }
    pub fn group(self) -> &'static str { match self { Profile::Default => "X25519MLKEM768", Profile::Cnsa2 => "MLKEM1024" } }
    pub fn kx(self) -> Kx { match self { Profile::Default => Kx::Require, Profile::Cnsa2 => Kx::Cnsa2 } }
}

/// Classical = X25519/P-256/P-384 only (demo). Prefer = X25519MLKEM768 first, classical fallback (demo/diagnostics).
/// Require = profile default. Cnsa2 = profile cnsa2.
pub fn provider(kx: Kx) -> Arc<CryptoProvider> {
    use aws_lc_rs::cipher_suite as cs;
    let mut p = aws_lc_rs::default_provider();
    match kx {
        Kx::Require => {
            p.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
            p.cipher_suites = vec![cs::TLS13_AES_256_GCM_SHA384, cs::TLS13_AES_128_GCM_SHA256, cs::TLS13_CHACHA20_POLY1305_SHA256];
        }
        Kx::Cnsa2 => {
            p.kx_groups = vec![aws_lc_rs::kx_group::MLKEM1024];
            p.cipher_suites = vec![cs::TLS13_AES_256_GCM_SHA384];
            p.signature_verification_algorithms = cnsa2_sig_algs();
        }
        Kx::Classical => p.kx_groups = vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1, aws_lc_rs::kx_group::SECP384R1],
        Kx::Prefer => {}
    }
    Arc::new(p)
}

/// CNSA 2.0 signature policy: ML-DSA-87 (leaf / CertificateVerify) and ECDSA P-384 + SHA-384 (CA chain) only.
fn cnsa2_sig_algs() -> rustls::crypto::WebPkiSupportedAlgorithms {
    use rustls::pki_types::alg_id;
    use rustls::SignatureScheme as S;
    static ALGS: std::sync::OnceLock<rustls::crypto::WebPkiSupportedAlgorithms> = std::sync::OnceLock::new();
    *ALGS.get_or_init(|| {
        let d = aws_lc_rs::default_provider().signature_verification_algorithms;
        let ok = |a: &&'static dyn rustls::pki_types::SignatureVerificationAlgorithm| {
            (a.public_key_alg_id() == alg_id::ML_DSA_87 && a.signature_alg_id() == alg_id::ML_DSA_87)
                || (a.public_key_alg_id() == alg_id::ECDSA_P384 && a.signature_alg_id() == alg_id::ECDSA_SHA384)
        };
        let all: Vec<_> = d.all.iter().filter(|a| ok(a)).copied().collect();
        let mapping: Vec<_> = d.mapping.iter().filter(|(s, _)| *s == S::ML_DSA_87 || *s == S::ECDSA_NISTP384_SHA384)
            .map(|(s, v)| (*s, &*Box::leak(v.iter().filter(|a| ok(a)).copied().collect::<Vec<_>>().into_boxed_slice())))
            .collect();
        rustls::crypto::WebPkiSupportedAlgorithms { all: Box::leak(all.into_boxed_slice()), mapping: Box::leak(mapping.into_boxed_slice()) }
    })
}

/// QUIC Initial packets always use AES-128-GCM keys derived from public values (RFC 9001 s5.2); this is
/// packet obfuscation, not the negotiated cipher. Passing it explicitly lets the cnsa2 profile negotiate AES-256 only.
pub fn quic_initial_suite() -> rustls::quic::Suite {
    aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256.tls13().and_then(|s| s.quic_suite()).expect("aws-lc-rs has TLS13_AES_128_GCM_SHA256")
}

/// One client TLS config for every client in this crate (probe, ffi, pqcurl). TLS 1.3 only.
/// native_roots: also trust the OS roots. ca: extra trusted CA PEM file.
pub fn client_tls(kx: Kx, ca: Option<&str>, native_roots: bool, alpn: &[&[u8]]) -> anyhow::Result<Arc<rustls::ClientConfig>> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let mut roots = rustls::RootCertStore::empty();
    if native_roots { for c in rustls_native_certs::load_native_certs().certs { let _ = roots.add(c); } }
    if let Some(f) = ca {
        for c in CertificateDer::pem_file_iter(f).map_err(|e| anyhow::anyhow!("cannot read CA file {f}: {e}"))? { roots.add(c?)?; }
    }
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider(kx))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_root_certificates(roots).with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    Ok(Arc::new(cfg))
}

/// quinn client config from a rustls config (AES-128 Initial keys passed explicitly, see quic_initial_suite).
pub fn quic_client(cfg: Arc<rustls::ClientConfig>) -> anyhow::Result<quinn::ClientConfig> {
    Ok(quinn::ClientConfig::new(Arc::new(quinn::crypto::rustls::QuicClientConfig::with_initial(cfg, quic_initial_suite())?)))
}

/// Key-exchange group of a QUIC connection. quinn 0.11 only exposes the negotiated group behind a test-only
/// feature, so it is deduced: every PQ profile offers exactly one group, so a completed handshake proves it.
pub fn quic_group(kx: Kx) -> String {
    let p = provider(kx);
    if p.kx_groups.len() == 1 { format!("{:?}", p.kx_groups[0].name()) } else { "unknown(quic: not exposed by quinn)".into() }
}

/// Cipher of a QUIC connection: quinn does not expose it, so it is only known when the profile allows exactly one suite.
pub fn quic_cipher(kx: Kx) -> String {
    let p = provider(kx);
    if p.cipher_suites.len() == 1 { format!("{:?}", p.cipher_suites[0].suite()) } else { "unknown(quic: not exposed by quinn)".into() }
}

pub fn group_names(p: &CryptoProvider) -> Vec<String> {
    p.kx_groups.iter().map(|g| format!("{:?}", g.name())).collect()
}

pub fn is_pq(name: &str) -> bool { name.to_ascii_uppercase().contains("MLKEM") }

pub mod server;
pub mod ffi;
pub mod cbom;
pub mod signing;

pub mod probe {
    use super::*;
    use anyhow::{anyhow, Result};
    use bytes::Buf;
    use futures_util::{SinkExt, StreamExt};
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
    use tokio::net::TcpStream;

    #[derive(Debug, Clone)]
    pub struct Outcome { pub ok: bool, pub group: String, pub detail: String, pub ms: u128 }

    pub fn client_config(kx: Kx, alpn: &[&[u8]]) -> Result<Arc<rustls::ClientConfig>> {
        client_tls(kx, Some(&format!("{}/ca.pem", crate::server::cert_dir())), false, alpn)
    }
    async fn tls(port: u16, kx: Kx) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, String)> {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
        let s = tokio_rustls::TlsConnector::from(client_config(kx, &[b"http/1.1"])?).connect(ServerName::try_from("localhost")?, tcp).await?;
        let g = s.get_ref().1.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or("none".into());
        Ok((s, g))
    }
    async fn get<S: AsyncRead + AsyncWrite + Unpin>(mut s: S) -> Result<String> {
        s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await?;
        let mut buf = Vec::new(); let _ = s.read_to_end(&mut buf).await;
        let t = String::from_utf8_lossy(&buf).into_owned();
        Ok(format!("{} | {}", t.lines().next().unwrap_or(""), t.split("\r\n\r\n").nth(1).unwrap_or("").trim()))
    }
    async fn ws<S: AsyncRead + AsyncWrite + Unpin>(s: S, url: &str) -> Result<String> {
        let (mut ws, _) = tokio_tungstenite::client_async(url, s).await?;
        let hello = ws.next().await.ok_or(anyhow!("no hello"))??;
        ws.send(tokio_tungstenite::tungstenite::Message::Text("ping".into())).await?;
        let echo = ws.next().await.ok_or(anyhow!("no echo"))??;
        Ok(format!("{hello} | {echo}"))
    }
    async fn h3(port: u16, kx: Kx) -> Result<String> {
        let cfg = client_config(kx, &[b"h3"])?;
        let qc = quic_client(cfg)?;
        let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
        ep.set_default_client_config(qc);
        let conn = tokio::time::timeout(std::time::Duration::from_secs(3), ep.connect(([127, 0, 0, 1], port).into(), "localhost")?).await??;
        let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
        tokio::spawn(async move { let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await; });
        let mut req = send.send_request(http::Request::get(format!("https://localhost:{port}/")).body(())?).await?;
        req.finish().await?;
        let resp = req.recv_response().await?;
        let mut body = Vec::new();
        while let Some(mut c) = req.recv_data().await? { while c.has_remaining() { let b = c.chunk().to_vec(); c.advance(b.len()); body.extend(b); } }
        Ok(format!("HTTP/3 {} | {}", resp.status(), String::from_utf8_lossy(&body).trim()))
    }

    async fn get_path<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, path: &str, body: &str) -> Result<String> {
        let req = if body.is_empty() { format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n") }
            else { format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len()) };
        s.write_all(req.as_bytes()).await?;
        let mut buf = Vec::new(); let _ = s.read_to_end(&mut buf).await;
        let t = String::from_utf8_lossy(&buf).into_owned();
        if !t.starts_with("HTTP/") { return Err(anyhow!("not an HTTP response: this port speaks TLS (use https/wss/h3)")); }
        Ok(format!("{} | {}", t.lines().next().unwrap_or(""), t.split("\r\n\r\n").nth(1).unwrap_or("").trim()))
    }
    async fn ws_msg<S: AsyncRead + AsyncWrite + Unpin>(s: S, url: &str, msg: &str) -> Result<String> {
        let (mut ws, _) = tokio_tungstenite::client_async(url, s).await?;
        let hello = ws.next().await.ok_or(anyhow!("no hello"))??;
        ws.send(tokio_tungstenite::tungstenite::Message::Text(msg.to_string().into())).await?;
        let echo = ws.next().await.ok_or(anyhow!("no echo"))??;
        Ok(format!("{hello} | {echo}"))
    }

    /// Any combination: proto = http | ws | https | wss | h3; kx = client groups offered.
    pub async fn custom(proto: &str, port: u16, kx: Kx, path: &str, msg: &str) -> Outcome {
        let t = std::time::Instant::now();
        let path = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
        let to = std::time::Duration::from_secs(4);
        let r: Result<(String, String)> = tokio::time::timeout(to, async {
            match proto {
                "http" => Ok(("none".into(), get_path(TcpStream::connect(("127.0.0.1", port)).await?, &path, msg).await?)),
                "ws" => Ok(("none".into(), ws_msg(TcpStream::connect(("127.0.0.1", port)).await?, &format!("ws://localhost:{port}{path}"), msg).await?)),
                "https" => { let (s, g) = tls(port, kx).await?; Ok((g, get_path(s, &path, msg).await?)) }
                "wss" => { let (s, g) = tls(port, kx).await?; Ok((g, ws_msg(s, &format!("wss://localhost:{port}{path}"), msg).await?)) }
                "h3" => {
                    let d = h3(port, kx).await?;
                    let g = d.split("\"key_exchange\":\"").nth(1).and_then(|x| x.split('"').next()).unwrap_or("?").to_string();
                    Ok((g, d))
                }
                p => Err(anyhow!("unknown protocol {p}")),
            }
        }).await.unwrap_or_else(|_| Err(anyhow!("timed out after 4s (wrong port/protocol, or nothing listening)")));
        let ms = t.elapsed().as_millis();
        match r { Ok((group, detail)) => Outcome { ok: true, group, detail, ms }, Err(e) => Outcome { ok: false, group: "-".into(), detail: format!("{e:#}"), ms } }
    }

    /// (id, label, expect_ok)
    pub const CASES: &[(&str, &str, bool)] = &[
        ("plain-http", "Plain HTTP GET :8088", true),
        ("plain-ws", "Plain ws:// echo :8088", true),
        ("classic-https", "HTTPS classical :8444", true),
        ("classic-wss", "WSS classical :8444", true),
        ("classic-h3", "HTTP/3 classical udp/8444", true),
        ("pq-https", "HTTPS post-quantum :8443", true),
        ("pq-wss", "WSS post-quantum :8443", true),
        ("pq-h3", "HTTP/3 post-quantum udp/8443", true),
        ("pq-https-classic-client", "HTTPS :8443 with classical client (must refuse)", false),
        ("pq-h3-classic-client", "HTTP/3 :8443 with classical client (must refuse)", false),
        ("cnsa2-https", "HTTPS CNSA 2.0 :8445 (MLKEM1024, AES-256, ML-DSA-87)", true),
        ("cnsa2-wss", "WSS CNSA 2.0 :8445", true),
        ("cnsa2-https-classic-client", "HTTPS :8445 with classical client (must refuse)", false),
        ("cnsa2-https-default-client", "HTTPS :8445 with X25519MLKEM768-only client (must refuse)", false),
    ];

    pub async fn run(id: &str) -> Outcome {
        let t = std::time::Instant::now();
        let r: Result<(String, String)> = match id {
            "plain-http" => async { Ok(("none".into(), get(TcpStream::connect(("127.0.0.1", HTTP_PORT)).await?).await?)) }.await,
            "plain-ws" => async { Ok(("none".into(), ws(TcpStream::connect(("127.0.0.1", HTTP_PORT)).await?, "ws://localhost:8088/ws").await?)) }.await,
            "classic-https" => async { let (s, g) = tls(CLASSIC_PORT, Kx::Classical).await?; Ok((g, get(s).await?)) }.await,
            "classic-wss" => async { let (s, g) = tls(CLASSIC_PORT, Kx::Classical).await?; Ok((g, ws(s, "wss://localhost:8444/ws").await?)) }.await,
            "classic-h3" => async { Ok(("X25519".into(), h3(CLASSIC_PORT, Kx::Classical).await?)) }.await,
            "pq-https" => async { let (s, g) = tls(PQ_PORT, Kx::Require).await?; Ok((g, get(s).await?)) }.await,
            "pq-wss" => async { let (s, g) = tls(PQ_PORT, Kx::Require).await?; Ok((g, ws(s, "wss://localhost:8443/ws").await?)) }.await,
            "pq-h3" => async { Ok(("X25519MLKEM768".into(), h3(PQ_PORT, Kx::Require).await?)) }.await,
            "pq-https-classic-client" => async { let (s, g) = tls(PQ_PORT, Kx::Classical).await?; Ok((g, get(s).await?)) }.await,
            "pq-h3-classic-client" => async { Ok(("X25519".into(), h3(PQ_PORT, Kx::Classical).await?)) }.await,
            "cnsa2-https" => async { let (s, g) = tls(CNSA2_PORT, Kx::Cnsa2).await?; Ok((g, get(s).await?)) }.await,
            "cnsa2-wss" => async { let (s, g) = tls(CNSA2_PORT, Kx::Cnsa2).await?; Ok((g, ws(s, "wss://localhost:8445/ws").await?)) }.await,
            "cnsa2-https-classic-client" => async { let (s, g) = tls(CNSA2_PORT, Kx::Classical).await?; Ok((g, get(s).await?)) }.await,
            "cnsa2-https-default-client" => async { let (s, g) = tls(CNSA2_PORT, Kx::Require).await?; Ok((g, get(s).await?)) }.await,
            _ => Err(anyhow!("unknown case")),
        };
        let ms = t.elapsed().as_millis();
        match r { Ok((group, detail)) => Outcome { ok: true, group, detail, ms }, Err(e) => Outcome { ok: false, group: "-".into(), detail: format!("{e:#}"), ms } }
    }
}
