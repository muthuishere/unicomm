//! The PQ test server (also started through the C ABI: uni_server_start).
use anyhow::Result;
use axum::{
    extract::{ws::{Message, WebSocket, WebSocketUpgrade}, Extension},
    http::{header, HeaderValue},
    response::IntoResponse,
    routing::get,
    Router,
};
use bytes::Bytes;
use hyper_util::{rt::{TokioExecutor, TokioIo}, server::conn::auto, service::TowerToHyperService};
use crate::*;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use std::{net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

static CERT_DIR: std::sync::OnceLock<String> = std::sync::OnceLock::new();
/// Directory holding cert.pem / key.pem / ca.pem (default ./certs). Set once, before starting.
pub fn set_cert_dir(d: &str) { let _ = CERT_DIR.set(d.to_string()); }
pub fn cert_dir() -> String { CERT_DIR.get().cloned().unwrap_or_else(|| "certs".into()) }
fn cert_path(f: &str) -> String { format!("{}/{f}", cert_dir()) }

#[derive(Clone)]
struct ConnInfo { proto: String, group: String, pq: bool, alpn: String, port: u16, cipher: String, profile: String }

#[cfg(unix)]
fn private(p: &str) -> Result<()> { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?; Ok(()) }
#[cfg(not(unix))]
fn private(_p: &str) -> Result<()> { Ok(()) }

/// Local dev PKI (mkcert-style), CNSA 2.0 / NSA PP-26-4956 shape:
///   ca.pem + ca-key.pem (0600): ECDSA P-384 / SHA-384 root
///   cert.pem + key.pem:         ECDSA P-384 leaf for localhost/127.0.0.1/::1   (profile default)
///   cnsa2-cert.pem + cnsa2-key.pem: ML-DSA-87 leaf signed by the P-384 root    (profile cnsa2)
/// An older set (no ca-key.pem, P-256) is moved to certs/backup-<unix ts>/ and reissued.
pub fn ensure_certs() -> Result<()> {
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose, ExtendedKeyUsagePurpose, PKCS_ECDSA_P384_SHA384, PKCS_ML_DSA_87};
    std::fs::create_dir_all(cert_dir())?;
    let exists = |f: &str| std::path::Path::new(&cert_path(f)).exists();
    if !exists("ca-key.pem") || !exists("ca.pem") || !exists("cert.pem") {
        let old: Vec<&str> = ["ca.pem", "cert.pem", "key.pem", "cnsa2-cert.pem", "cnsa2-key.pem"].into_iter().filter(|f| exists(f)).collect();
        if !old.is_empty() {
            let b = cert_path(&format!("backup-{}", std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs()));
            std::fs::create_dir_all(&b)?;
            for f in old { std::fs::rename(cert_path(f), format!("{b}/{f}"))?; }
            eprintln!("[certs] old certificate set moved to {b} (reissuing P-384 CA + leaves)");
        }
        let ca_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let ca = ca_params()?;
        let ca_cert = ca.self_signed(&ca_key)?;
        std::fs::write(cert_path("ca.pem"), ca_cert.pem())?;
        std::fs::write(cert_path("ca-key.pem"), ca_key.serialize_pem())?; private(&cert_path("ca-key.pem"))?;
        let leaf_key = KeyPair::generate_for(&PKCS_ECDSA_P384_SHA384)?;
        let issuer = Issuer::new(ca, ca_key);
        let leaf_cert = leaf_params()?.signed_by(&leaf_key, &issuer)?;
        std::fs::write(cert_path("cert.pem"), format!("{}{}", leaf_cert.pem(), ca_cert.pem()))?;
        std::fs::write(cert_path("key.pem"), leaf_key.serialize_pem())?; private(&cert_path("key.pem"))?;
        let _ = std::fs::remove_file(cert_path("cnsa2-cert.pem"));
    }
    if !exists("cnsa2-cert.pem") || !exists("cnsa2-key.pem") {
        let ca_pem = std::fs::read_to_string(cert_path("ca.pem"))?;
        let issuer = Issuer::new(ca_params()?, KeyPair::from_pem(&std::fs::read_to_string(cert_path("ca-key.pem"))?)?);
        let key = KeyPair::generate_for(&PKCS_ML_DSA_87)?;
        let leaf = leaf_params()?.signed_by(&key, &issuer)?;
        std::fs::write(cert_path("cnsa2-cert.pem"), format!("{}{}", leaf.pem(), ca_pem))?;
        std::fs::write(cert_path("cnsa2-key.pem"), key.serialize_pem())?; private(&cert_path("cnsa2-key.pem"))?;
    }
    fn ca_params() -> Result<rcgen::CertificateParams> {
        let mut ca = CertificateParams::new(Vec::<String>::new())?;
        ca.distinguished_name.push(DnType::CommonName, "UniComm PQ MVP Local CA (P-384)");
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        Ok(ca)
    }
    fn leaf_params() -> Result<rcgen::CertificateParams> {
        let mut leaf = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into(), "::1".into()])?;
        leaf.distinguished_name.push(DnType::CommonName, "localhost");
        leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        Ok(leaf)
    }
    Ok(())
}

/// Server chain + key: P-384 leaf for default/classical listeners, ML-DSA-87 leaf for cnsa2.
pub fn load_or_create_cert() -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> { load_cert(Kx::Require) }

fn load_cert(kx: Kx) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)> {
    ensure_certs()?;
    let (c, k) = if kx == Kx::Cnsa2 { ("cnsa2-cert.pem", "cnsa2-key.pem") } else { ("cert.pem", "key.pem") };
    let certs = CertificateDer::pem_file_iter(cert_path(c))?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(cert_path(k))?;
    Ok((certs, key))
}

fn profile_label(kx: Kx) -> &'static str { Policy::from_kx(kx).name() }

// ---- handshake telemetry: one JSON line per handshake on stdout + Prometheus counters on GET /metrics ----
static METRICS: std::sync::Mutex<std::collections::BTreeMap<String, u64>> = std::sync::Mutex::new(std::collections::BTreeMap::new());

fn bump(key: String) { if let Ok(mut m) = METRICS.lock() { *m.entry(key).or_insert(0) += 1; } }

fn log_handshake(peer: SocketAddr, proto: &str, group: &str, cipher: &str, kx: Kx) {
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    println!("{}", serde_json::json!({"ts": ts as u64, "event": "handshake", "peer": peer.to_string(), "proto": proto, "group": group, "cipher": cipher, "policy": profile_label(kx), "profile": profile_label(kx), "post_quantum": is_pq(group)}));
    bump(format!("unicomm_handshakes_total{{group=\"{}\",cipher=\"{}\",proto=\"{}\",policy=\"{}\",pq=\"{}\"}}", esc(group), esc(cipher), esc(proto), profile_label(kx), is_pq(group)));
}

fn log_refused(peer: SocketAddr, proto: &str, kx: Kx, err: &str) {
    let reason = if err.contains("NoKxGroupsInCommon") || err.contains("no_pq_group") { "no_shared_group" }
        else if err.contains("NoCipherSuitesInCommon") { "no_shared_cipher" }
        else if err.contains("NoSignatureSchemesInCommon") || err.contains("UnsupportedSignatureAlgorithm") { "no_shared_signature" }
        else if err.contains("ProtocolVersion") || err.contains("Tls12NotOffered") || err.contains("SupportedVersionsExtensionRequired") { "protocol_version" }
        else if err.contains("eof") || err.contains("reset") || err.contains("timed out") { "connection_closed" }
        else { "other" };
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    println!("{}", serde_json::json!({"ts": ts as u64, "event": "handshake_refused", "peer": peer.to_string(), "proto": proto, "policy": profile_label(kx), "profile": profile_label(kx), "reason": reason, "error": err}));
    bump(format!("unicomm_handshake_refused_total{{reason=\"{reason}\",policy=\"{}\"}}", profile_label(kx)));
}

async fn metrics() -> impl IntoResponse {
    let m = METRICS.lock().map(|m| m.clone()).unwrap_or_default();
    let mut out = String::from("# HELP unicomm_handshakes_total Completed TLS handshakes by key-exchange group, cipher and protocol.\n# TYPE unicomm_handshakes_total counter\n");
    for (k, v) in m.iter().filter(|(k, _)| k.starts_with("unicomm_handshakes_total")) { out.push_str(&format!("{k} {v}\n")); }
    out.push_str("# HELP unicomm_handshake_refused_total Refused or failed TLS handshakes by reason.\n# TYPE unicomm_handshake_refused_total counter\n");
    for (k, v) in m.iter().filter(|(k, _)| k.starts_with("unicomm_handshake_refused_total")) { out.push_str(&format!("{k} {v}\n")); }
    ([(header::CONTENT_TYPE, "text/plain; version=0.0.4")], out)
}

fn server_config(kx: Kx, alpn: &[&[u8]]) -> Result<rustls::ServerConfig> { server_config_with(kx, alpn, None) }

/// The one TLS server policy (provider, versions, server cipher order) for every listener in this crate, with an
/// optional explicit (cert chain PEM, key PEM) instead of the local dev PKI. The relay uses it for its shop leg.
pub fn server_config_with(kx: Kx, alpn: &[&[u8]], cert_key: Option<(&str, &str)>) -> Result<rustls::ServerConfig> {
    let (certs, key) = match cert_key {
        Some((c, k)) => (CertificateDer::pem_file_iter(c)?.collect::<Result<Vec<_>, _>>()?, PrivateKeyDer::from_pem_file(k)?),
        None => load_cert(kx)?,
    };
    let mut cfg = rustls::ServerConfig::builder_with_provider(provider(kx))
        .with_protocol_versions(tls_versions(kx))?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    cfg.ignore_client_order = true; // server order wins: AES-256-GCM first
    Ok(cfg)
}

async fn index(Extension(c): Extension<ConnInfo>) -> impl IntoResponse {
    let body = format!("{{\"service\":\"unicomm-pq-mvp\",\"protocol\":\"{}\",\"alpn\":\"{}\",\"key_exchange\":\"{}\",\"cipher\":\"{}\",\"policy\":\"{}\",\"profile\":\"{}\",\"post_quantum\":{}}}\n",
        c.proto, c.alpn, c.group, c.cipher, c.profile, c.profile, c.pq);
    ([(header::CONTENT_TYPE, "application/json".to_string()),
      (header::ALT_SVC, if c.port == 0 { String::new() } else { format!("h3=\":{}\"; ma=86400", c.port) }),
      (header::STRICT_TRANSPORT_SECURITY, if c.port == 0 { "max-age=0".to_string() } else { "max-age=300".to_string() }),
      (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*".to_string())], body)
}

async fn ws(up: WebSocketUpgrade, Extension(c): Extension<ConnInfo>) -> impl IntoResponse {
    up.on_upgrade(move |mut s: WebSocket| async move {
        let _ = s.send(Message::Text(format!("hello over wss, key_exchange={} post_quantum={}", c.group, c.pq).into())).await;
        while let Some(Ok(m)) = s.recv().await {
            if let Message::Text(t) = m { if s.send(Message::Text(format!("echo: {t}").into())).await.is_err() { break; } }
        }
    })
}

async fn ui() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8")], include_str!("ui.html"))
}

fn esc(s: &str) -> String { s.chars().filter(|c| !c.is_control() || *c == '\n').collect::<String>().replace('\\', "\\\\").replace('"', "\\\"").replace('\n', " ").replace('\r', "") }

async fn api_cases() -> impl IntoResponse {
    let items: Vec<String> = crate::probe::CASES.iter()
        .map(|(id, l, e)| format!("{{\"id\":\"{id}\",\"label\":\"{}\",\"expect_ok\":{e}}}", esc(l))).collect();
    ([(header::CONTENT_TYPE, "application/json")], format!("[{}]", items.join(",")))
}

async fn api_run(axum::extract::Path(id): axum::extract::Path<String>) -> impl IntoResponse {
    let expect = crate::probe::CASES.iter().find(|c| c.0 == id).map(|c| c.2).unwrap_or(true);
    let o = crate::probe::run(&id).await;
    ([(header::CONTENT_TYPE, "application/json")],
     format!("{{\"id\":\"{}\",\"ok\":{},\"pass\":{},\"group\":\"{}\",\"pq\":{},\"ms\":{},\"detail\":\"{}\"}}",
        esc(&id), o.ok, o.ok == expect, esc(&o.group), is_pq(&o.group), o.ms, esc(&o.detail)))
}

async fn api_custom(axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>) -> impl IntoResponse {
    let g = |k: &str, d: &str| q.get(k).cloned().unwrap_or(d.into());
    let kx = match g("kx", g("policy", "hybrid").as_str()).as_str() { "require" => Kx::Require, "prefer" => Kx::Prefer, p => Policy::parse(p).unwrap_or(Policy::DEFAULT).kx() };
    let port: u16 = g("port", "8443").parse().unwrap_or(8443);
    let o = crate::probe::custom(&g("proto", "https"), port, kx, &g("path", "/"), &g("msg", "")).await;
    ([(header::CONTENT_TYPE, "application/json")],
     format!("{{\"ok\":{},\"group\":\"{}\",\"pq\":{},\"ms\":{},\"detail\":\"{}\"}}", o.ok, esc(&o.group), is_pq(&o.group), o.ms, esc(&o.detail)))
}

async fn serve_tls_tcp(port: u16, kx: Kx) -> Result<()> {
    let acceptor = TlsAcceptor::from(Arc::new(server_config(kx, &[b"h2", b"http/1.1"])?));
    let l4 = TcpListener::bind(("127.0.0.1", port)).await?;
    let l6 = TcpListener::bind(("::1", port)).await.ok();
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(tokio::net::TcpStream, SocketAddr)>(256);
    for l in std::iter::once(l4).chain(l6) {
        let tx = tx.clone();
        tokio::spawn(async move { while let Ok(c) = l.accept().await { if tx.send(c).await.is_err() { break; } } });
    }
    drop(tx);
    let router = Router::new().route("/", get(index)).route("/ws", get(ws))
        .route("/ui", get(ui)).route("/api/cases", get(api_cases)).route("/api/run/{id}", get(api_run)).route("/api/custom", get(api_custom)).route("/metrics", get(metrics));
    loop {
        let Some((tcp, peer)) = rx.recv().await else { return Ok(()) };
        let (acceptor, router) = (acceptor.clone(), router.clone());
        tokio::spawn(async move {
            let tls = match acceptor.accept(tcp).await {
                Ok(t) => t,
                Err(e) => {
                    let detail = e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()).map(|r| format!("{r:?}")).unwrap_or_else(|| e.to_string());
                    log_refused(peer, "tcp", kx, &detail); return;
                }
            };
            let conn = tls.get_ref().1;
            let group = conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or("none".into());
            let cipher = conn.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite())).unwrap_or("none".into());
            let alpn = conn.alpn_protocol().map(|a| String::from_utf8_lossy(a).into_owned()).unwrap_or_default();
            let info = ConnInfo { proto: if alpn == "h2" { "HTTP/2".into() } else { "HTTP/1.1".into() }, pq: is_pq(&group), group: group.clone(), alpn, port, cipher: cipher.clone(), profile: profile_label(kx).into() };
            log_handshake(peer, &info.proto, &group, &cipher, kx);
            if !info.pq { eprintln!("[info] :{port} ({}) {peer} negotiated classical key exchange {group}: not post-quantum", profile_label(kx)); }
            let svc = TowerToHyperService::new(router.layer(Extension(info)));
            let _ = auto::Builder::new(TokioExecutor::new()).serve_connection_with_upgrades(TokioIo::new(tls), svc).await;
        });
    }
}

// ---- local console: plain HTTP on 127.0.0.1 only (random free port 21118-21218, or --ui-port N). UI + an API that makes any request with any policy. ----
fn local_host(h: &axum::http::HeaderMap) -> bool {
    let host = h.get(header::HOST).and_then(|v| v.to_str().ok()).unwrap_or("");
    let name = host.rsplit_once(':').map(|(n, _)| n).unwrap_or(host);
    matches!(name, "localhost" | "127.0.0.1" | "[::1]")
}

async fn api_info() -> impl IntoResponse {
    let ca = std::fs::canonicalize(cert_path("ca.pem")).map(|p| p.display().to_string()).unwrap_or_default();
    ([(header::CONTENT_TYPE, "application/json")], serde_json::json!({"service": "unicomm-console", "protocol": "HTTP/1.1 (local console, plaintext, 127.0.0.1 only)", "key_exchange": "none", "ca_path": ca, "policies": ["hybrid", "pq-required", "cnsa2", "classical"]}).to_string())
}

async fn api_request(h: axum::http::HeaderMap, body: String) -> axum::response::Response {
    // Same options and response as uni_request_json (C ABI v2). Guarded against other websites and DNS rebinding:
    // Host must be localhost and Content-Type must be application/json (forces a CORS preflight, which we never answer).
    let json_ct = h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).map_or(false, |v| v.starts_with("application/json"));
    if !local_host(&h) || !json_ct {
        return (axum::http::StatusCode::FORBIDDEN, "local console only: Host must be localhost and Content-Type application/json").into_response();
    }
    let v = tokio::task::spawn_blocking(move || crate::ffi::request_value(&body)).await
        .unwrap_or_else(|e| serde_json::json!({"ok": false, "error_code": "LIBRARY", "error": e.to_string()}));
    ([(header::CONTENT_TYPE, "application/json")], v.to_string()).into_response()
}

async fn serve_console(l: TcpListener) -> Result<()> {
    let router = Router::new().route("/", get(ui)).route("/ui", get(ui)).route("/api/info", get(api_info))
        .route("/api/cases", get(api_cases)).route("/api/run/{id}", get(api_run)).route("/api/custom", get(api_custom))
        .route("/api/request", axum::routing::post(api_request));
    axum::serve(l, router).await?;
    Ok(())
}

async fn serve_plain_http() -> Result<()> {
    // Plain HTTP + ws:// for comparison only. Never enabled by default (ADR-0010).
    let router = Router::new().route("/", get(index)).route("/ws", get(ws))
        .layer(Extension(ConnInfo { proto: "HTTP/1.1 (plaintext)".into(), group: "none".into(), pq: false, alpn: "".into(), port: 0, cipher: "none".into(), profile: "plaintext-demo".into() }));
    if let Ok(l6) = TcpListener::bind(("::1", HTTP_PORT)).await { let r6 = router.clone(); tokio::spawn(async move { let _ = axum::serve(l6, r6).await; }); }
    axum::serve(TcpListener::bind(("127.0.0.1", HTTP_PORT)).await?, router).await?;
    Ok(())
}

async fn serve_h3(port: u16, kx: Kx) -> Result<()> {
    // The negotiated group is read per connection (quic_conn_group), so hybrid listeners report it too.
    let tls = server_config(kx, &[b"h3"])?;
    let qcfg = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::with_initial(Arc::new(tls), quic_initial_suite())?));
    if let Ok(ep6) = quinn::Endpoint::server(qcfg.clone(), SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port))) {
        tokio::spawn(accept_h3(ep6, port, kx));
    }
    let ep = quinn::Endpoint::server(qcfg, SocketAddr::from(([127, 0, 0, 1], port)))?;
    accept_h3(ep, port, kx).await;
    Ok(())
}

async fn accept_h3(ep: quinn::Endpoint, port: u16, kx: Kx) {
    while let Some(inc) = ep.accept().await {
        tokio::spawn(async move {
            let peer = inc.remote_address();
            let conn = match inc.await { Ok(c) => c, Err(e) => { log_refused(peer, "quic", kx, &format!("{e:?}")); return; } };
            let group = quic_conn_group(&conn, kx);
            let cipher = quic_cipher(kx);
            log_handshake(peer, "HTTP/3", &group, &cipher, kx);
            let kx_name = group.clone();
            let profile = profile_label(kx);
            let mut h3c = match h3::server::Connection::new(h3_quinn::Connection::new(conn)).await { Ok(c) => c, Err(_) => return };
            while let Ok(Some(resolver)) = h3c.accept().await {
                let body = format!("{{\"service\":\"unicomm-pq-mvp\",\"protocol\":\"HTTP/3\",\"key_exchange\":\"{kx_name}\",\"cipher\":\"{cipher}\",\"policy\":\"{profile}\",\"profile\":\"{profile}\",\"post_quantum\":{}}}\n", is_pq(&kx_name));
                tokio::spawn(async move {
                    let Ok((_req, mut stream)) = resolver.resolve_request().await else { return };
                    let resp = http::Response::builder().header("content-type", "application/json")
                        .header("alt-svc", HeaderValue::from_str(&format!("h3=\":{port}\"")).unwrap()).header("access-control-allow-origin", "*").body(()).unwrap();
                    let _ = stream.send_response(resp).await;
                    let _ = stream.send_data(Bytes::from(body)).await;
                    let _ = stream.finish().await;
                });
            }
        });
    }
}

pub async fn run(args: Vec<String>) -> Result<()> {
    // Listeners, one TLS policy each (see lib.rs Policy):
    //   :8443 hybrid by default (--policy <name> overrides), TCP + QUIC; accepts PQ and classical clients and logs which.
    //   :8446 pq-required, TCP + QUIC; classical clients are refused.
    //   :8445 cnsa2, TCP only, started with --profile cnsa2.
    //   :8444 classical (TCP + QUIC) and :8088 plaintext, only with --demo-insecure.
    let flag = |name: &str| args.windows(2).find(|w| w[0] == name).map(|w| w[1].clone())
        .or_else(|| args.iter().find_map(|a| a.strip_prefix(&format!("{name}=")).map(|s| s.to_string())));
    let main_policy = match flag("--policy") {
        Some(p) => Policy::parse(&p).ok_or_else(|| anyhow::anyhow!("unknown --policy {p:?}: valid policies are hybrid, pq-required, cnsa2, classical"))?,
        None => Policy::DEFAULT,
    };
    let main_kx = main_policy.kx();
    let demo = args.iter().any(|a| a == "--demo-insecure");
    let cnsa2 = flag("--profile").as_deref() == Some("cnsa2");
    load_or_create_cert()?; // once, before the listeners start (they ran concurrently and raced)
    println!("UniComm MVP (TLS policy per listener; default policy hybrid)");
    println!("  https+wss :{DEFAULT_PORT}  policy {}  groups {:?}", main_policy.name(), group_names(&provider(main_kx)));
    let mut tasks = vec![tokio::spawn(serve_tls_tcp(DEFAULT_PORT, main_kx))];
    if main_kx == Kx::Cnsa2 {
        println!("  h3   udp/{DEFAULT_PORT}  not offered (policy cnsa2: rustls QUIC requires AES-128-GCM to be negotiable)");
    } else {
        println!("  h3   udp/{DEFAULT_PORT}  policy {}", main_policy.name());
        tasks.push(tokio::spawn(serve_h3(DEFAULT_PORT, main_kx)));
    }
    println!("  https+wss+h3 :{PQ_REQUIRED_PORT}  policy pq-required  groups {:?}", group_names(&provider(Kx::Require)));
    tasks.push(tokio::spawn(serve_tls_tcp(PQ_REQUIRED_PORT, Kx::Require)));
    tasks.push(tokio::spawn(serve_h3(PQ_REQUIRED_PORT, Kx::Require)));
    println!("  metrics   https://localhost:{DEFAULT_PORT}/metrics");
    // Console port: --ui-port N, else a random free port in 21118..=21218. --ui-port 0 disables it.
    let ui_req: Option<u16> = flag("--ui-port").and_then(|p| p.parse().ok());
    if ui_req != Some(0) {
        let l = match ui_req {
            Some(p) => TcpListener::bind(("127.0.0.1", p)).await.map_err(|e| anyhow::anyhow!("--ui-port {p}: {e}"))?,
            None => {
                let start = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.subsec_nanos() % 101) as u16;
                let mut got = None;
                for i in 0..101u16 { if let Ok(l) = TcpListener::bind(("127.0.0.1", 21118 + (start + i) % 101)).await { got = Some(l); break; } }
                got.ok_or_else(|| anyhow::anyhow!("no free console port in 21118-21218; pass --ui-port N"))?
            }
        };
        let p = l.local_addr()?.port();
        println!("  console   http://localhost:{p}/  (plain HTTP, 127.0.0.1 only; --ui-port N to pin, 0 disables)");
        tasks.push(tokio::spawn(serve_console(l)));
    }
    if cnsa2 {
        println!("  [cnsa2] https+wss :{CNSA2_PORT}  groups {:?}  cipher TLS13_AES_256_GCM_SHA384  cert ML-DSA-87 (P-384 root)", group_names(&provider(Kx::Cnsa2)));
        // No udp/8445: rustls refuses to build a QUIC connection unless TLS13_AES_128_GCM_SHA256 is an enabled
        // (negotiable) suite, which CNSA 2.0 (AES-256 only) forbids. HTTP/3 is therefore not offered for cnsa2.
        println!("  [cnsa2] h3: not offered (rustls QUIC requires AES-128-GCM to be negotiable; CNSA 2.0 is AES-256 only)");
        tasks.push(tokio::spawn(serve_tls_tcp(CNSA2_PORT, Kx::Cnsa2)));
    }
    if demo {
        println!("  [demo-insecure] http+ws   :{HTTP_PORT}  plaintext");
        println!("  [demo-insecure] https+wss :{CLASSIC_PORT}  policy classical  groups {:?}", group_names(&provider(Kx::Classical)));
        println!("  [demo-insecure] h3   udp/{CLASSIC_PORT}  policy classical");
        tasks.push(tokio::spawn(serve_plain_http()));
        tasks.push(tokio::spawn(serve_tls_tcp(CLASSIC_PORT, Kx::Classical)));
        tasks.push(tokio::spawn(serve_h3(CLASSIC_PORT, Kx::Classical)));
    }
    for t in tasks { t.await??; }
    Ok(())
}
