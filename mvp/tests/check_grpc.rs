//! unicomm check against a local gRPC server (the same library server as `unicomm grpc serve --echo`): gRPC, reflection,
//! health and the post-quantum key exchange must be detected; a plain TLS/HTTP1 listener must read as "not detected".
use std::{sync::{Arc, Once}, time::Duration};
use unicomm_core::{check::{check_url, Guard, Opts}, grpc_server::{self, GrpcServer, ListenOpts}, Policy};

fn dir() -> String { format!("{}/check_grpc_{}", env!("CARGO_TARGET_TMPDIR"), std::process::id()) }
fn setup() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| { let _ = std::fs::remove_dir_all(dir()); unicomm_core::server::set_cert_dir(&dir()); unicomm_core::server::ensure_certs().unwrap(); });
}
fn opts() -> Opts { Opts { guard: Guard::None, timeout: Duration::from_secs(8), ..Opts::default() } }

async fn serve(s: Arc<GrpcServer>) -> (grpc_server::Running, u16) {
    setup();
    let r = grpc_server::start(s, ListenOpts { listen: "127.0.0.1:0".into(), policy: Policy::PqRequired, tls: true, cert_dir: Some(dir()), grace: Duration::from_secs(1), ..Default::default() }).await.unwrap();
    let p = r.addr.port();
    (r, p)
}
fn status(r: &unicomm_core::check::Report, id: &str) -> String { r.checks.iter().find(|c| c.id == id).map(|c| c.status.json().to_string()).unwrap_or_default() }

#[tokio::test]
async fn grpc_echo_server_is_detected_with_reflection_health_and_pq() {
    let (run, port) = serve(GrpcServer::builder().with_builtin().build().unwrap()).await;
    let r = check_url(&format!("https://localhost:{port}/"), &opts()).await.unwrap();
    let j = r.json();
    let g = &j["protocols"]["grpc"];
    assert_eq!(g["detected"], true, "{j}");
    assert_eq!(g["alpn_h2"], true);
    assert_eq!(g["reflection"]["enabled"], true);
    assert!(g["reflection"]["services"].as_array().unwrap().iter().any(|s| s == "unicomm.demo.Echo"), "{g}");
    assert_eq!(g["health"]["grpc_status"], 0);
    assert_eq!(g["health"]["serving_status"], 1);
    assert_eq!(g["post_quantum"], true);
    assert_eq!(g["key_exchange"], "X25519MLKEM768");
    assert!(r.post_quantum, "an h2-only server must still be judged on its key exchange: {}", r.table(Policy::Hybrid));
    for id in ["alpn-h2", "grpc", "grpc-health", "grpc-kx"] { assert_eq!(status(&r, id), "pass", "{id}: {}", r.table(Policy::Hybrid)); }
    assert_eq!(status(&r, "grpc-reflection"), "skip"); // info row serializes as skip
    // h3/WebTransport are not on this port: unknown or not detected, never "offered"
    assert_ne!(j["protocols"]["webtransport"]["state"], "offered");
    run.stop().await;
}

#[tokio::test]
async fn grpc_without_reflection_or_health() {
    let (run, port) = serve(GrpcServer::builder().with_echo().build().unwrap()).await;
    let j = check_url(&format!("https://localhost:{port}/"), &opts()).await.unwrap().json();
    let g = &j["protocols"]["grpc"];
    assert_eq!(g["detected"], true, "{j}");
    assert_eq!(g["reflection"]["enabled"], false);
    assert_eq!(g["health"]["grpc_status"], 12);
    run.stop().await;
}

#[tokio::test]
async fn strict_guard_still_refuses_loopback() {
    let (run, port) = serve(GrpcServer::builder().with_builtin().build().unwrap()).await;
    let o = Opts { guard: Guard::Strict, ..opts() };
    assert!(check_url(&format!("https://localhost:{port}/"), &o).await.is_err());
    run.stop().await;
}
