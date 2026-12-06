//! TLS interop + downgrade suite, Rust half (readiness issue #3). The Go half (mvp/tools/interop) covers curl, OpenSSL,
//! Go crypto/tls, hand-built ClientHellos and Cloudflare; this half uses STOCK rustls and quinn clients (the library
//! default provider, not UniComm's policy provider), because only rustls exposes whether a HelloRetryRequest happened
//! (handshake_kind) and the QUIC stack is quinn.
//!
//! It starts the UniComm server in-process on the fixed ports 8443-8446 (fails loudly if one is busy) with a fresh
//! temp cert dir. Server-side evidence is the server's own Prometheus counters on GET /metrics (unicomm_handshake_refused_total
//! by reason and policy), read before and after each attempt. One #[test] runs everything in order: ports are shared.
//!
//!   cd mvp && cargo test --release --test downgrade -- --test-threads=1 --nocapture
//!   INTEROP_RUST_REPORT=target/interop-rust.md  also writes the markdown section the Go report embeds.
use rustls::crypto::{aws_lc_rs, CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, HandshakeKind, RootCertStore, ServerConfig, SupportedProtocolVersion};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use unicomm_core::{ffi::request_value, quic_client, quic_conn_group, server, Kx};

struct Row { client: String, target: String, scenario: String, want: String, got: String, pass: bool, evidence: String }

static ONLY12: [&SupportedProtocolVersion; 1] = [&rustls::version::TLS12];

fn roots(dir: &str) -> RootCertStore {
    let mut r = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(format!("{dir}/ca.pem")).unwrap() { r.add(c.unwrap()).unwrap(); }
    r
}

fn provider(groups: Option<Vec<&'static dyn SupportedKxGroup>>) -> Arc<CryptoProvider> {
    let mut p = aws_lc_rs::default_provider(); // stock: X25519MLKEM768 first with the prefer-post-quantum feature
    if let Some(g) = groups { p.kx_groups = g; }
    Arc::new(p)
}

fn client_cfg(dir: &str, groups: Option<Vec<&'static dyn SupportedKxGroup>>, versions: &[&'static SupportedProtocolVersion], alpn: &[&[u8]]) -> Arc<ClientConfig> {
    let mut c = ClientConfig::builder_with_provider(provider(groups)).with_protocol_versions(versions).unwrap()
        .with_root_certificates(roots(dir)).with_no_client_auth();
    c.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    c.resumption = rustls::client::Resumption::disabled();
    Arc::new(c)
}

fn describe(e: &std::io::Error) -> String {
    e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()).map(|r| format!("{r:?}")).unwrap_or_else(|| e.to_string())
}

struct Hs { group: String, kind: Option<HandshakeKind>, version: String }

async fn tls_try(addr: &str, cfg: Arc<ClientConfig>) -> Result<Hs, String> {
    let tcp = TcpStream::connect(addr).await.map_err(|e| e.to_string())?;
    let mut s = tokio::time::timeout(Duration::from_secs(5), TlsConnector::from(cfg).connect(ServerName::try_from("localhost").unwrap(), tcp))
        .await.map_err(|_| "timeout".to_string())?.map_err(|e| describe(&e))?;
    let (group, kind, version) = { let c = s.get_ref().1;
        (c.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or("none".into()), c.handshake_kind(), format!("{:?}", c.protocol_version().unwrap())) };
    let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
    let mut b = Vec::new(); let _ = s.read_to_end(&mut b).await;
    Ok(Hs { group, kind, version })
}

async fn quic_try(port: u16, cfg: Arc<ClientConfig>) -> Result<String, String> {
    let qc = quic_client(cfg).map_err(|e| e.to_string())?;
    let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap()).map_err(|e| e.to_string())?;
    ep.set_default_client_config(qc);
    let conn = tokio::time::timeout(Duration::from_secs(5), ep.connect(([127, 0, 0, 1], port).into(), "localhost").map_err(|e| e.to_string())?)
        .await.map_err(|_| "timeout".to_string())?.map_err(|e| format!("{e:?}"))?;
    Ok(quic_conn_group(&conn, Kx::Prefer))
}

/// Server-side evidence: unicomm_handshake_refused_total{reason,policy} from GET /metrics (hybrid listener).
async fn counters(dir: &str) -> BTreeMap<String, u64> {
    let cfg = client_cfg(dir, None, rustls::ALL_VERSIONS, &[b"http/1.1"]);
    let tcp = TcpStream::connect("127.0.0.1:8443").await.unwrap();
    let mut s = TlsConnector::from(cfg).connect(ServerName::try_from("localhost").unwrap(), tcp).await.unwrap();
    s.write_all(b"GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut b = Vec::new(); let _ = s.read_to_end(&mut b).await;
    String::from_utf8_lossy(&b).lines().filter(|l| l.starts_with("unicomm_handshake_refused_total"))
        .filter_map(|l| l.rsplit_once(' ').map(|(k, v)| (k.to_string(), v.trim().parse().unwrap_or(0)))).collect()
}
fn delta(before: &BTreeMap<String, u64>, after: &BTreeMap<String, u64>) -> String {
    let d: Vec<String> = after.iter().filter_map(|(k, v)| { let b = before.get(k).copied().unwrap_or(0); (*v > b).then(|| format!("{k} +{}", v - b)) }).collect();
    if d.is_empty() { "(no refusal counter moved)".into() } else { d.join("; ") }
}

/// A foreign (non-UniComm) rustls server on an ephemeral port: accepts a few connections, answers 200 to a request.
fn foreign_server(dir: &str, groups: Option<Vec<&'static dyn SupportedKxGroup>>, versions: &[&'static SupportedProtocolVersion]) -> u16 {
    let certs = CertificateDer::pem_file_iter(format!("{dir}/cert.pem")).unwrap().collect::<Result<Vec<_>, _>>().unwrap();
    let key = PrivateKeyDer::from_pem_file(format!("{dir}/key.pem")).unwrap();
    let cfg = Arc::new(ServerConfig::builder_with_provider(provider(groups)).with_protocol_versions(versions).unwrap().with_no_client_auth().with_single_cert(certs, key).unwrap());
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for tcp in l.incoming().take(16) {
            let Ok(mut tcp) = tcp else { continue };
            let cfg = cfg.clone();
            std::thread::spawn(move || {
                tcp.set_read_timeout(Some(Duration::from_secs(3))).ok();
                let Ok(mut conn) = rustls::ServerConnection::new(cfg) else { return };
                let mut s = rustls::Stream::new(&mut conn, &mut tcp);
                let mut buf = [0u8; 1024];
                if s.read(&mut buf).is_ok() { let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"); }
            });
        }
    });
    port
}

fn wait_port(p: u16) { for _ in 0..300 { if std::net::TcpStream::connect(("127.0.0.1", p)).is_ok() { return; } std::thread::sleep(Duration::from_millis(50)); } panic!("server did not open port {p}"); }

#[test]
fn downgrade_suite() {
    for p in [8443u16, 8444, 8445, 8446, 8088] {
        assert!(std::net::TcpListener::bind(("127.0.0.1", p)).is_ok(), "tcp port {p} is busy: stop that server first (this test starts its own, in-process)");
    }
    let dir = std::env::temp_dir().join(format!("unicomm-rust-interop-{}", std::process::id()));
    let dir_s = dir.join("certs").to_string_lossy().to_string();
    server::set_cert_dir(&dir_s);
    std::thread::spawn(|| {
        let rt = tokio::runtime::Runtime::new().unwrap();
        let args = ["pq-mvp", "--demo-insecure", "--profile", "cnsa2", "--ui-port", "0"].iter().map(|s| s.to_string()).collect();
        let r = rt.block_on(server::run(args));
        eprintln!("server exited: {r:?}");
    });
    for p in [8443u16, 8444, 8445, 8446] { wait_port(p); }
    std::thread::sleep(Duration::from_millis(400));
    let dir_s = &dir_s;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let mut rows: Vec<Row> = vec![];
    let x25519: &'static dyn SupportedKxGroup = aws_lc_rs::kx_group::X25519;
    let p256: &'static dyn SupportedKxGroup = aws_lc_rs::kx_group::SECP256R1;
    let mlkem: &'static dyn SupportedKxGroup = aws_lc_rs::kx_group::X25519MLKEM768;
    let tgt = |p: u16| match p { 8443 => "hybrid :8443", 8444 => "classical :8444 (demo)", 8445 => "cnsa2 :8445", _ => "pq-required :8446" }.to_string();

    // ---- stock rustls over TCP ----
    struct T { scenario: &'static str, port: u16, groups: Option<Vec<&'static dyn SupportedKxGroup>>, versions: &'static [&'static SupportedProtocolVersion], want: &'static str, hrr: Option<bool> }
    let tcp_cases = vec![
        T { scenario: "stock default provider (X25519MLKEM768 first)", port: 8443, groups: None, versions: rustls::ALL_VERSIONS, want: "pq", hrr: Some(false) },
        T { scenario: "stock default provider", port: 8446, groups: None, versions: rustls::ALL_VERSIONS, want: "pq", hrr: Some(false) },
        T { scenario: "downgrade: classical-only kx_groups [X25519, P-256]", port: 8446, groups: Some(vec![x25519, p256]), versions: rustls::ALL_VERSIONS, want: "refused:no_shared_group", hrr: None },
        T { scenario: "downgrade: classical-only kx_groups", port: 8443, groups: Some(vec![x25519, p256]), versions: rustls::ALL_VERSIONS, want: "classical", hrr: None },
        T { scenario: "downgrade: classical-only kx_groups", port: 8445, groups: Some(vec![x25519, p256]), versions: rustls::ALL_VERSIONS, want: "refused:no_shared_group", hrr: None },
        T { scenario: "downgrade: TLS 1.2 only", port: 8446, groups: None, versions: &ONLY12, want: "refused:protocol_version", hrr: None },
        T { scenario: "TLS 1.2 only (hybrid allows 1.2 over TCP)", port: 8443, groups: None, versions: &ONLY12, want: "classical", hrr: None },
        T { scenario: "HelloRetryRequest path: kx_groups [X25519, X25519MLKEM768] (rustls sends the first group's share only)", port: 8446, groups: Some(vec![x25519, mlkem]), versions: rustls::ALL_VERSIONS, want: "pq", hrr: Some(true) },
        T { scenario: "same ordering vs hybrid: x25519 share accepted without retry (policy hybrid does not force PQ; finding)", port: 8443, groups: Some(vec![x25519, mlkem]), versions: rustls::ALL_VERSIONS, want: "classical", hrr: Some(false) },
    ];
    for c in tcp_cases {
        let cfg = client_cfg(dir_s, c.groups.clone(), c.versions, &[b"http/1.1"]);
        let before = rt.block_on(counters(dir_s));
        let r = rt.block_on(tls_try(&format!("127.0.0.1:{}", c.port), cfg));
        std::thread::sleep(Duration::from_millis(150));
        let after = rt.block_on(counters(dir_s));
        let server_side = delta(&before, &after);
        let (got, pass) = match (&r, c.want) {
            (Ok(h), w) => {
                let pq = h.group.to_uppercase().contains("MLKEM");
                let hrr = matches!(h.kind, Some(HandshakeKind::FullWithHelloRetryRequest));
                let mut ok = (w == "pq" && pq) || (w == "classical" && !pq);
                if let Some(want_hrr) = c.hrr { ok = ok && hrr == want_hrr; }
                (format!("OK {} group={}{}", h.version, h.group, if hrr { " [via HelloRetryRequest]" } else { "" }), ok)
            }
            (Err(e), w) if w.starts_with("refused") => {
                let reason = w.trim_start_matches("refused:");
                let moved = server_side.contains(&format!("reason=\"{reason}\"")) && !server_side.contains("(no refusal");
                (format!("refused: {e}"), moved)
            }
            (Err(e), _) => (format!("client error: {e}"), false),
        };
        rows.push(Row { client: "stock rustls (aws-lc-rs)".into(), target: tgt(c.port), scenario: c.scenario.into(), want: c.want.into(), got: got.clone(), pass,
            evidence: format!("client: {got}\nserver refusal counters: {server_side}") });
    }

    // ---- stock quinn/rustls over QUIC ----
    for (scenario, port, groups, want) in [
        ("QUIC stock default provider", 8446u16, None::<Vec<&'static dyn SupportedKxGroup>>, "pq"),
        ("QUIC stock default provider", 8443, None, "pq"),
        ("QUIC downgrade: classical-only kx_groups", 8446, Some(vec![x25519, p256]), "refused"),
        ("QUIC classical-only vs hybrid", 8443, Some(vec![x25519, p256]), "classical"),
        ("QUIC HelloRetryRequest path: kx_groups [X25519, X25519MLKEM768]", 8446, Some(vec![x25519, mlkem]), "pq"),
    ] {
        let cfg = client_cfg(dir_s, groups, &[&rustls::version::TLS13], &[b"h3"]);
        let before = rt.block_on(counters(dir_s));
        let r = rt.block_on(quic_try(port, cfg));
        std::thread::sleep(Duration::from_millis(150));
        let server_side = delta(&before, &rt.block_on(counters(dir_s)));
        let (got, pass) = match (&r, want) {
            (Ok(g), "pq") => (format!("OK group={g}"), g.to_uppercase().contains("MLKEM")),
            (Ok(g), "classical") => (format!("OK group={g}"), !g.to_uppercase().contains("MLKEM")),
            (Err(e), "refused") => (format!("refused: {}", e.chars().take(160).collect::<String>()), server_side.contains("reason=\"no_shared_group\"")),
            (Ok(g), _) => (format!("unexpected success group={g}"), false),
            (Err(e), _) => (format!("client error: {e}"), false),
        };
        rows.push(Row { client: "stock quinn + rustls".into(), target: tgt(port) + " QUIC", scenario: scenario.into(), want: want.into(), got: got.clone(), pass,
            evidence: format!("client: {got}\nserver refusal counters: {server_side}") });
    }

    // ---- UniComm client (C ABI path) against foreign rustls servers: stable error codes ----
    let ca = format!("{dir_s}/ca.pem");
    let tls12_only = foreign_server(dir_s, None, &[&rustls::version::TLS12]);
    let classical13 = foreign_server(dir_s, Some(vec![x25519]), &[&rustls::version::TLS13]);
    let pq13 = foreign_server(dir_s, Some(vec![mlkem]), &[&rustls::version::TLS13]);
    for (policy, scenario, port, want) in [
        ("pq-required", "downgrade: rustls server, TLS 1.2 only", tls12_only, "PQ_REQUIRED"),
        ("pq-required", "downgrade: rustls server, TLS 1.3 with X25519 only", classical13, "PQ_REQUIRED"),
        ("pq-required", "rustls server, TLS 1.3 with X25519MLKEM768 only", pq13, "ok:pq"),
        ("hybrid", "classical fallback to a rustls TLS 1.2-only server", tls12_only, "ok:classical"),
        ("classical", "downgrade: client classical-only vs a PQ-only rustls server", pq13, "TLS_HANDSHAKE"),
        ("cnsa2", "downgrade: rustls server without MLKEM1024", pq13, "PQ_REQUIRED"),
    ] {
        let req = serde_json::json!({"url": format!("https://127.0.0.1:{port}/"), "policy": policy, "ca_path": ca, "timeout_ms": 8000}).to_string();
        let v = request_value(&req);
        let ok = v["ok"].as_bool().unwrap_or(false);
        let code = v["error_code"].as_str().unwrap_or("").to_string();
        let pq = v["post_quantum"].as_bool().unwrap_or(false);
        let (got, pass) = if want.starts_with("ok:") { (format!("ok key_exchange={} post_quantum={pq}", v["key_exchange"].as_str().unwrap_or("?")), ok && pq == (want == "ok:pq")) }
            else { (format!("error_code={code}"), !ok && code == want) };
        rows.push(Row { client: format!("UniComm client (ffi request_value), policy {policy}"), target: "foreign rustls server".into(), scenario: scenario.into(), want: want.into(), got: got.clone(), pass,
            evidence: format!("request: {req}\nresponse: {}", v.to_string().chars().take(500).collect::<String>()) });
    }

    // ---- report ----
    let mut md = String::from("## Stock rustls and quinn clients, and the UniComm client against foreign rustls servers (Rust test, mvp/tests/downgrade.rs)\n\n| Client | Target | Scenario | Want | Got | Result |\n|---|---|---|---|---|---|\n");
    for r in &rows { md += &format!("| {} | {} | {} | {} | {} | {} |\n", r.client, r.target, r.scenario, r.want, r.got.replace('|', "/"), if r.pass { "PASS" } else { "**FAIL**" }); }
    md += "\nRaw evidence (server refusal counters come from the server's own GET /metrics):\n\n";
    for r in &rows { md += &format!("<details><summary>{} | {} | {}</summary>\n\n~~~\n{}\n~~~\n\n</details>\n\n", r.client, r.target, r.scenario, r.evidence); }
    println!("{md}");
    if let Ok(p) = std::env::var("INTEROP_RUST_REPORT") { std::fs::write(&p, &md).unwrap(); }
    let _ = std::fs::remove_dir_all(&dir);
    let failed: Vec<String> = rows.iter().filter(|r| !r.pass).map(|r| format!("{} | {} | {}: want {}, got {}", r.client, r.target, r.scenario, r.want, r.got)).collect();
    assert!(failed.is_empty(), "failed rows:\n{}", failed.join("\n"));
}
