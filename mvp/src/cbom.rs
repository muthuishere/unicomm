//! Cryptographic inventory (CBOM): local certificates + live TLS endpoints, judged against CNSA 2.0 / 1.0.
//! Output: CycloneDX 1.6 CBOM JSON (--json) or a readable table. Never reads or prints private keys:
//! only CERTIFICATE PEM blocks (and raw DER .der/.cer files) are parsed.
use anyhow::{anyhow, Context, Result};
use rustls::pki_types::{pem::PemObject, CertificateDer, ServerName, UnixTime};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Severity { Info, Low, Medium, High }
impl Severity {
    pub fn as_str(&self) -> &'static str { match self { Severity::Info => "INFO", Severity::Low => "LOW", Severity::Medium => "MEDIUM", Severity::High => "HIGH" } }
}

#[derive(Clone, Debug)]
pub struct Finding { pub severity: Severity, pub issue: String, pub fix: String }
fn f(severity: Severity, issue: impl Into<String>, fix: impl Into<String>) -> Finding { Finding { severity, issue: issue.into(), fix: fix.into() } }

#[derive(Clone, Debug, Default)]
pub struct CertInfo {
    pub subject: String, pub issuer: String, pub is_ca: bool,
    pub key_alg: String, pub key_detail: String, pub key_oid: String,
    pub sig_alg: String, pub sig_oid: String,
    pub not_before: String, pub not_after: String, pub days_left: i64,
}

#[derive(Clone, Debug, Default)]
pub struct TlsInfo { pub version: String, pub group: String, pub cipher: String }

#[derive(Clone, Debug)]
pub struct Asset {
    pub kind: &'static str,           // "certificate" | "endpoint"
    pub location: String,             // file path or host:port
    pub cert: Option<CertInfo>,
    pub tls: Option<TlsInfo>,
    pub error: Option<String>,
    pub findings: Vec<Finding>,
}
impl Asset {
    pub fn worst(&self) -> Option<Severity> { self.findings.iter().map(|f| f.severity).max() }
}

fn home() -> PathBuf {
    std::env::var_os("UNICOMM_HOME").map(PathBuf::from).unwrap_or_else(|| {
        let h = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).unwrap_or_default();
        PathBuf::from(h).join(".unicomm")
    })
}

// ---------- certificate analysis ----------

fn sig_name(oid: &str) -> &'static str {
    match oid {
        "1.2.840.113549.1.1.5" => "sha1WithRSA",
        "1.2.840.113549.1.1.11" => "sha256WithRSA",
        "1.2.840.113549.1.1.12" => "sha384WithRSA",
        "1.2.840.113549.1.1.13" => "sha512WithRSA",
        "1.2.840.113549.1.1.10" => "RSASSA-PSS",
        "1.2.840.10045.4.1" => "ecdsa-with-SHA1",
        "1.2.840.10045.4.3.2" => "ecdsa-with-SHA256",
        "1.2.840.10045.4.3.3" => "ecdsa-with-SHA384",
        "1.2.840.10045.4.3.4" => "ecdsa-with-SHA512",
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        _ => "unknown",
    }
}
fn curve_name(oid: &str) -> &'static str {
    match oid { "1.2.840.10045.3.1.7" => "P-256", "1.3.132.0.34" => "P-384", "1.3.132.0.35" => "P-521", _ => "unknown-curve" }
}

pub fn parse_cert(der: &[u8]) -> Result<CertInfo> {
    use x509_parser::prelude::*;
    let (_, c) = X509Certificate::from_der(der).map_err(|e| anyhow!("not an X.509 certificate: {e}"))?;
    let spki = c.public_key();
    let key_oid = spki.algorithm.algorithm.to_id_string();
    let (key_alg, key_detail) = match key_oid.as_str() {
        "1.2.840.10045.2.1" => {
            let curve = spki.algorithm.parameters.as_ref().and_then(|p| p.as_oid().ok()).map(|o| o.to_id_string()).unwrap_or_default();
            ("EC".to_string(), curve_name(&curve).to_string())
        }
        "1.2.840.113549.1.1.1" | "1.2.840.113549.1.1.10" => {
            let bits = match spki.parsed() { Ok(x509_parser::public_key::PublicKey::RSA(r)) => r.key_size(), _ => 0 };
            ("RSA".to_string(), format!("{bits}"))
        }
        "1.3.101.112" => ("Ed25519".into(), "".into()),
        "1.3.101.113" => ("Ed448".into(), "".into()),
        o if o.starts_with("2.16.840.1.101.3.4.3.") => (sig_name(o).to_string(), "".into()),
        o => (format!("oid:{o}"), "".into()),
    };
    let sig_oid = c.signature_algorithm.algorithm.to_id_string();
    let v = c.validity();
    let now = ::time::OffsetDateTime::now_utc().unix_timestamp();
    Ok(CertInfo {
        subject: c.subject().to_string(), issuer: c.issuer().to_string(), is_ca: c.is_ca(),
        key_alg, key_detail, key_oid, sig_alg: sig_name(&sig_oid).to_string(), sig_oid,
        not_before: iso(v.not_before.timestamp()), not_after: iso(v.not_after.timestamp()),
        days_left: (v.not_after.timestamp() - now) / 86400,
    })
}

fn iso(ts: i64) -> String {
    ::time::OffsetDateTime::from_unix_timestamp(ts).ok().and_then(|t| t.format(&::time::format_description::well_known::Rfc3339).ok()).unwrap_or_else(|| ts.to_string())
}

pub fn judge_cert(c: &CertInfo) -> Vec<Finding> {
    use Severity::*;
    let mut out = Vec::new();
    let reissue = if c.is_ca { "re-create the CA on ML-DSA-87 (or RSA-3072+/P-384 as a transition root) and reissue every leaf" } else { "reissue on ML-DSA-87 (transition: P-384 / RSA-3072+ with SHA-384)" };
    match c.key_alg.as_str() {
        "EC" => match c.key_detail.as_str() {
            "P-384" | "P-521" => out.push(f(Low, format!("EC {} key: CNSA 1.0 only, not quantum-resistant", c.key_detail), "plan migration to ML-DSA-87 (CNSA 2.0)")),
            d => out.push(f(High, format!("EC {d} key: not CNSA approved"), reissue)),
        },
        "RSA" => {
            let bits: usize = c.key_detail.parse().unwrap_or(0);
            if bits < 3072 { out.push(f(High, format!("RSA-{bits} key: below CNSA minimum 3072"), reissue)); }
            else { out.push(f(Low, format!("RSA-{bits} key: CNSA 1.0 only, not quantum-resistant"), "plan migration to ML-DSA-87 (CNSA 2.0)")); }
        }
        "Ed25519" | "Ed448" => out.push(f(High, format!("{} key: not CNSA approved", c.key_alg), reissue)),
        "ML-DSA-87" => {}
        "ML-DSA-44" | "ML-DSA-65" => out.push(f(Medium, format!("{} key: post-quantum but below CNSA 2.0 level", c.key_alg), "use ML-DSA-87")),
        k => out.push(f(Medium, format!("unrecognised key type {k}"), "verify against CNSA 2.0 manually")),
    }
    match c.sig_alg.as_str() {
        "sha1WithRSA" | "ecdsa-with-SHA1" => out.push(f(High, format!("{} signature: SHA-1 is broken", c.sig_alg), reissue)),
        "sha256WithRSA" | "ecdsa-with-SHA256" => out.push(f(Medium, format!("{} signature: CNSA requires SHA-384/512", c.sig_alg), "re-sign with SHA-384+ (ML-DSA-87 for CNSA 2.0)")),
        "Ed25519" | "Ed448" => out.push(f(High, format!("{} signature: not CNSA approved", c.sig_alg), reissue)),
        "ML-DSA-44" | "ML-DSA-65" => out.push(f(Medium, format!("{} signature below CNSA 2.0 level", c.sig_alg), "sign with ML-DSA-87")),
        "unknown" => out.push(f(Medium, format!("unrecognised signature algorithm {}", c.sig_oid), "verify manually")),
        _ => {}
    }
    if c.days_left < 0 { out.push(f(High, "certificate expired", "reissue now")); }
    else if c.days_left < 30 { out.push(f(Medium, format!("expires in {} days", c.days_left), "renew")); }
    out
}

fn cert_asset(location: String, der: &[u8]) -> Asset {
    match parse_cert(der) {
        Ok(c) => { let findings = judge_cert(&c); Asset { kind: "certificate", location, cert: Some(c), tls: None, error: None, findings } }
        Err(e) => Asset { kind: "certificate", location, cert: None, tls: None, error: Some(format!("{e:#}")), findings: vec![] },
    }
}

/// Inventory every certificate under dir (recursive). Only CERTIFICATE PEM blocks / raw DER certs are read.
pub fn inventory_dir(dir: &Path, out: &mut Vec<Asset>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let mut entries: Vec<_> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for p in entries {
        if p.is_dir() { inventory_dir(&p, out); continue; }
        let ext = p.extension().map(|e| e.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        let name = p.file_name().map(|n| n.to_string_lossy().to_ascii_lowercase()).unwrap_or_default();
        if name.contains("key") && ext == "pem" { continue; } // private key files: never open
        let Ok(bytes) = std::fs::read(&p) else { continue };
        match ext.as_str() {
            "pem" | "crt" | "cer" if bytes.starts_with(b"-----") || bytes.windows(11).any(|w| w == b"-----BEGIN ") => {
                for (i, c) in CertificateDer::pem_slice_iter(&bytes).flatten().enumerate() {
                    let loc = if i == 0 { p.display().to_string() } else { format!("{}#{}", p.display(), i) };
                    out.push(cert_asset(loc, c.as_ref()));
                }
            }
            "der" | "cer" | "crt" => out.push(cert_asset(p.display().to_string(), &bytes)),
            _ => {}
        }
    }
}

// ---------- live endpoint scan ----------

#[derive(Debug)]
pub struct Record(pub Arc<rustls::crypto::CryptoProvider>);
impl rustls::client::danger::ServerCertVerifier for Record {
    // Inventory only: we record what the server presents and send no application data.
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime)
        -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> { Ok(rustls::client::danger::ServerCertVerified::assertion()) }
    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &rustls::DigitallySignedStruct)
        -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> { Ok(rustls::client::danger::HandshakeSignatureValid::assertion()) }
    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer<'_>, _: &rustls::DigitallySignedStruct)
        -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> { Ok(rustls::client::danger::HandshakeSignatureValid::assertion()) }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> { self.0.signature_verification_algorithms.supported_schemes() }
}

fn split_target(t: &str) -> Result<(String, u16)> {
    Ok(match t.rsplit_once(':') {
        Some((h, _)) if !h.ends_with(']') && h.contains(':') => (t.to_string(), 443), // bare IPv6
        Some((h, p)) => (h.trim_matches(|c| c == '[' || c == ']').to_string(), p.parse().with_context(|| format!("bad port in {t}"))?),
        None => (t.to_string(), 443),
    })
}

/// One TLS handshake offering everything (PQ first, then classical, TLS 1.3 and 1.2) so the server's real choice shows.
/// This is a detector, not a data connection.
pub async fn scan(target: &str) -> Asset { scan_at(target, None).await }

/// Same, but dials the given (already validated) address instead of resolving the host again.
pub async fn scan_at(target: &str, pin: Option<std::net::SocketAddr>) -> Asset {
    let loc = target.to_string();
    let r: Result<(TlsInfo, Option<Vec<u8>>)> = async {
        let (host, port) = split_target(target)?;
        let mut p = rustls::crypto::aws_lc_rs::default_provider();
        p.kx_groups = rustls::crypto::aws_lc_rs::ALL_KX_GROUPS.to_vec();
        // MLKEM1024 is last in ALL_KX_GROUPS; offer it first so a CNSA 2.0 server can pick it.
        p.kx_groups.sort_by_key(|g| match format!("{:?}", g.name()).as_str() { "MLKEM1024" => 0, n if n.contains("MLKEM") => 1, _ => 2 });
        let p = Arc::new(p);
        let mut cfg = rustls::ClientConfig::builder_with_provider(p.clone())
            .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])?
            .dangerous().with_custom_certificate_verifier(Arc::new(Record(p))).with_no_client_auth();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        let sni = ServerName::try_from(host.clone())?;
        let to = std::time::Duration::from_secs(6);
        let tcp = tokio::time::timeout(to, async { match pin { Some(a) => tokio::net::TcpStream::connect(a).await, None => tokio::net::TcpStream::connect((host.as_str(), port)).await } }).await.map_err(|_| anyhow!("connect timed out"))??;
        let s = tokio::time::timeout(to, tokio_rustls::TlsConnector::from(Arc::new(cfg)).connect(sni, tcp)).await.map_err(|_| anyhow!("handshake timed out"))??;
        let c = s.get_ref().1;
        let info = TlsInfo {
            version: c.protocol_version().map(|v| format!("{v:?}")).unwrap_or("?".into()),
            group: c.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or("none".into()),
            cipher: c.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or("?".into()),
        };
        let leaf = c.peer_certificates().and_then(|v| v.first()).map(|d| d.as_ref().to_vec());
        Ok((info, leaf))
    }.await;
    match r {
        Err(e) => Asset { kind: "endpoint", location: loc, cert: None, tls: None, error: Some(format!("{e:#}")),
            findings: vec![f(Severity::Medium, "handshake failed: endpoint could not be inventoried", "check reachability; a TLS-1.3+PQ-only server that rejects our offer would still have answered")] },
        Ok((tls, leaf)) => {
            let mut findings = judge_tls(&tls);
            let cert = leaf.and_then(|d| parse_cert(&d).ok());
            if let Some(c) = &cert { findings.extend(judge_cert(c).into_iter().map(|mut x| { x.issue = format!("leaf: {}", x.issue); x })); }
            Asset { kind: "endpoint", location: loc, cert, tls: Some(tls), error: None, findings }
        }
    }
}

pub fn judge_tls(t: &TlsInfo) -> Vec<Finding> {
    use Severity::*;
    let mut out = Vec::new();
    if !t.version.contains("1_3") { out.push(f(High, format!("{}: TLS 1.3 required", t.version), "disable TLS 1.2 and below")); }
    let g = t.group.to_ascii_uppercase();
    if g == "MLKEM1024" { }
    else if g.contains("MLKEM1024") { }
    else if g.contains("MLKEM") { out.push(f(Medium, format!("{}: post-quantum hybrid, but CNSA 2.0 requires ML-KEM-1024", t.group), "enable MLKEM1024 (or a ML-KEM-1024 hybrid) on the server")); }
    else { out.push(f(High, format!("{}: classical key exchange only (harvest-now-decrypt-later exposure)", t.group), "enable post-quantum key exchange (ML-KEM-1024; X25519MLKEM768 minimum) and remove classical-only groups")); }
    let c = t.cipher.to_ascii_uppercase();
    if c.contains("AES_256") || c.contains("AES256") { }
    else if c.contains("AES_128") || c.contains("CHACHA20") { out.push(f(Medium, format!("{}: CNSA requires AES-256", t.cipher), "prefer TLS13_AES_256_GCM_SHA384")); }
    else { out.push(f(High, format!("{}: unapproved cipher", t.cipher), "use TLS13_AES_256_GCM_SHA384")); }
    out
}

// ---------- report ----------

pub fn collect(dirs: &[PathBuf], scans: &[String], include_home: bool) -> Result<Vec<Asset>> {
    let mut assets = Vec::new();
    if include_home { inventory_dir(&home(), &mut assets); }
    for d in dirs { if !d.exists() { return Err(anyhow!("--dir {} does not exist", d.display())); } inventory_dir(d, &mut assets); }
    if !scans.is_empty() {
        let rt = tokio::runtime::Runtime::new()?;
        let results = rt.block_on(futures_util::future::join_all(scans.iter().map(|s| scan(s))));
        assets.extend(results);
    }
    Ok(assets)
}

fn alg_component(name: &str, primitive: &str, extra: Value, oid: &str) -> Value {
    let mut props = json!({ "primitive": primitive, "cryptoFunctions": [] });
    if let (Some(m), Some(e)) = (props.as_object_mut(), extra.as_object()) { for (k, v) in e { m.insert(k.clone(), v.clone()); } }
    let mut c = json!({ "type": "cryptographic-asset", "bom-ref": format!("alg:{name}"), "name": name,
        "cryptoProperties": { "assetType": "algorithm", "algorithmProperties": props } });
    if !oid.is_empty() { c["cryptoProperties"]["oid"] = json!(oid); }
    c
}

fn qlevel(name: &str) -> u8 {
    let n = name.to_ascii_uppercase();
    if n.contains("MLKEM1024") || n.contains("ML-DSA-87") { 5 } else if n.contains("ML-DSA-65") { 3 } else if n.contains("MLKEM768") || n.contains("ML-DSA-44") { if n.contains("ML-DSA-44") { 2 } else { 3 } } else { 0 }
}

pub fn cyclonedx(assets: &[Asset]) -> Value {
    let mut comps: Vec<Value> = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut add_alg = |comps: &mut Vec<Value>, v: Value| { let r = v["bom-ref"].as_str().unwrap_or("").to_string(); if seen.insert(r) { comps.push(v); } };
    for (i, a) in assets.iter().enumerate() {
        let props: Vec<Value> = a.findings.iter().map(|x| json!({ "name": format!("unicomm:finding:{}", x.severity.as_str()), "value": format!("{} | fix: {}", x.issue, x.fix) }))
            .chain(a.error.iter().map(|e| json!({ "name": "unicomm:error", "value": e }))).collect();
        let mut cert_ref = None;
        if let Some(c) = &a.cert {
            let key_name = if c.key_detail.is_empty() { c.key_alg.clone() } else { format!("{}-{}", c.key_alg, c.key_detail) };
            let prim = if c.key_alg == "RSA" { "pke" } else { "signature" };
            let mut extra = json!({ "nistQuantumSecurityLevel": qlevel(&key_name), "cryptoFunctions": ["sign", "verify"] });
            if c.key_alg == "EC" { extra["curve"] = json!(c.key_detail); }
            add_alg(&mut comps, alg_component(&key_name, prim, extra, &c.key_oid));
            add_alg(&mut comps, alg_component(&c.sig_alg, "signature", json!({ "nistQuantumSecurityLevel": qlevel(&c.sig_alg), "cryptoFunctions": ["sign", "verify"] }), &c.sig_oid));
            let r = format!("cert:{i}");
            comps.push(json!({ "type": "cryptographic-asset", "bom-ref": r, "name": c.subject,
                "evidence": { "occurrences": [{ "location": a.location }] },
                "cryptoProperties": { "assetType": "certificate", "certificateProperties": {
                    "subjectName": c.subject, "issuerName": c.issuer, "notValidBefore": c.not_before, "notValidAfter": c.not_after,
                    "signatureAlgorithmRef": format!("alg:{}", c.sig_alg), "subjectPublicKeyRef": format!("alg:{key_name}"), "certificateFormat": "X.509" } },
                "properties": if a.tls.is_none() { props.clone() } else { vec![] } }));
            cert_ref = Some(r);
        }
        if let Some(t) = &a.tls {
            add_alg(&mut comps, alg_component(&t.group, "kem", json!({ "nistQuantumSecurityLevel": qlevel(&t.group), "cryptoFunctions": ["keygen", "encapsulate", "decapsulate"] }), ""));
            add_alg(&mut comps, alg_component(&t.cipher, "ae", json!({ "cryptoFunctions": ["encrypt", "decrypt"] }), ""));
            let mut p = json!({ "type": "cryptographic-asset", "bom-ref": format!("proto:{i}"), "name": format!("TLS {}", a.location),
                "evidence": { "occurrences": [{ "location": a.location }] },
                "cryptoProperties": { "assetType": "protocol", "protocolProperties": {
                    "type": "tls", "version": t.version.replace("TLSv", "").replace('_', "."),
                    "cipherSuites": [{ "name": t.cipher, "algorithms": [format!("alg:{}", t.cipher), format!("alg:{}", t.group)] }] } },
                "properties": props });
            if let Some(r) = cert_ref { p["cryptoProperties"]["relatedCryptoMaterialProperties"] = json!({ "certificateRef": r }); }
            comps.push(p);
        } else if a.cert.is_none() {
            comps.push(json!({ "type": "cryptographic-asset", "bom-ref": format!("err:{i}"), "name": a.location,
                "cryptoProperties": { "assetType": if a.kind == "endpoint" { "protocol" } else { "certificate" } }, "properties": props }));
        }
    }
    json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": format!("urn:uuid:{}", pseudo_uuid()),
        "metadata": { "timestamp": time::OffsetDateTime::now_utc().format(&time::format_description::well_known::Rfc3339).unwrap_or_default(),
            "tools": { "components": [{ "type": "application", "name": "unicomm", "version": env!("CARGO_PKG_VERSION") }] },
            "properties": [{ "name": "unicomm:policy", "value": "CNSA 2.0 (ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512); CNSA 1.0 transition noted as LOW" }] },
        "components": comps,
    })
}

fn pseudo_uuid() -> String {
    let mut b = [0u8; 16];
    let _ = aws_lc_rs::rand::fill(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40; b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &h[0..8], &h[8..12], &h[12..16], &h[16..20], &h[20..32])
}

pub fn table(assets: &[Asset]) -> String {
    let mut s = String::new();
    if assets.is_empty() { return "no cryptographic assets found (no certs in the given dirs, no --scan targets)\n".into(); }
    for a in assets {
        let sev = a.worst().map(|x| x.as_str()).unwrap_or("OK");
        s += &format!("{sev:<7} {:<11} {}\n", a.kind, a.location);
        if let Some(t) = &a.tls { s += &format!("          tls: {}  group {}  cipher {}\n", t.version, t.group, t.cipher); }
        if let Some(c) = &a.cert {
            let k = if c.key_detail.is_empty() { c.key_alg.clone() } else { format!("{} {}", c.key_alg, c.key_detail) };
            s += &format!("          cert: {}{}  key {k}  sig {}  expires {} ({}d)\n", c.subject, if c.is_ca { " [CA]" } else { "" }, c.sig_alg, c.not_after, c.days_left);
        }
        if let Some(e) = &a.error { s += &format!("          error: {e}\n"); }
        for x in &a.findings { s += &format!("          - {:<6} {}\n                   fix: {}\n", x.severity.as_str(), x.issue, x.fix); }
    }
    let count = |sv| assets.iter().flat_map(|a| &a.findings).filter(|x| x.severity == sv).count();
    s += &format!("\nsummary: {} assets, {} HIGH, {} MEDIUM, {} LOW (policy: CNSA 2.0; exit 4 if any HIGH)\n", assets.len(), count(Severity::High), count(Severity::Medium), count(Severity::Low));
    s
}

/// CLI entry: prints the report and returns the process exit code (4 if any HIGH finding).
pub fn run(json_out: bool, scans: &[String], dirs: &[PathBuf]) -> Result<i32> {
    let include_home = true;
    let assets = collect(dirs, scans, include_home)?;
    if json_out { println!("{}", serde_json::to_string_pretty(&cyclonedx(&assets))?); } else { print!("{}", table(&assets)); }
    Ok(if assets.iter().any(|a| a.worst() == Some(Severity::High)) { 4 } else { 0 })
}
