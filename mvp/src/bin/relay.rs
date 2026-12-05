//! unicomm-relay: shop relay data plane. See mvp/README.md and docs/adr/0021-relay.md.
use anyhow::{anyhow, Result};
use clap::Parser;
use std::time::Duration;
use unicomm_core::{relay, Policy};

#[derive(Parser, Debug)]
#[command(name = "unicomm-relay", version, about = "OwnShop relay: shop websocket+yamux leg and loopback forward leg, TLS by the UniComm policy")]
struct Args {
    /// Shop leg listen address (GET /v1/relay, TLS unless --plain).
    #[arg(long, default_value = "0.0.0.0:8443")]
    listen: String,
    /// Serve ws:// instead of wss:// on the shop leg. Local tests only (ADR-0010).
    #[arg(long)]
    plain: bool,
    /// TLS policy of the shop leg: hybrid (default) or pq-required.
    #[arg(long, default_value = "hybrid")]
    policy: String,
    /// Certificate chain PEM for the shop leg (with --key).
    #[arg(long, requires = "key")]
    cert: Option<String>,
    /// Private key PEM for the shop leg (with --cert).
    #[arg(long, requires = "cert")]
    key: Option<String>,
    /// Without --cert/--key: directory of the local dev PKI (cert.pem, key.pem), created if missing.
    #[arg(long)]
    cert_dir: Option<String>,
    /// Forward leg: 127.0.0.1:PORT, [::1]:PORT or unix:/path/to.sock (never a public address).
    #[arg(long, default_value = "127.0.0.1:8081")]
    forward_listen: String,
    /// Auth service: POST JSON {"name","key"}; 200 allows, 401/403/404 (any other status) refuse the dial with that status.
    #[arg(long, conflicts_with = "keys_file")]
    auth_url: Option<String>,
    /// Extra CA PEM to trust for an https --auth-url.
    #[arg(long)]
    auth_ca: Option<String>,
    /// Dev/tests: JSON object {"<name>": "<app key>"}.
    #[arg(long)]
    keys_file: Option<String>,
    /// Shops are served as <name>.<zone> (Host and X-Forwarded-Host).
    #[arg(long, default_value = "ownshopai.store")]
    zone: String,
    /// Seconds a request waits for a shop that dropped less than --dropped-window-secs ago to redial.
    #[arg(long, default_value_t = 15)]
    hold_secs: u64,
    #[arg(long, default_value_t = 120)]
    dropped_window_secs: u64,
    /// Per-shop limits.
    #[arg(long, default_value_t = 64)]
    max_streams: usize,
    #[arg(long, default_value_t = 3000)]
    per_minute: u32,
    #[arg(long, default_value_t = 300)]
    ip_per_minute: u32,
    #[arg(long, default_value_t = 30)]
    request_secs: u64,
    #[arg(long, default_value_t = 1 << 20)]
    max_request_body: u64,
    #[arg(long, default_value_t = 10 << 20)]
    max_response_body: u64,
    /// Node-wide cap on requests waiting for a redial.
    #[arg(long, default_value_t = 256)]
    max_held: usize,
    /// Websocket ping interval / read-idle cut-off of a shop link, seconds.
    #[arg(long, default_value_t = 25)]
    ping_secs: u64,
    #[arg(long, default_value_t = 75)]
    idle_secs: u64,
    /// With --auth-url: re-check the key of a live session this often, seconds (Go does it every 5 minutes).
    #[arg(long, default_value_t = 300)]
    recheck_secs: u64,
    /// On SIGTERM/SIGINT: seconds in-flight requests get before the shops are closed.
    #[arg(long, default_value_t = 10)]
    drain_secs: u64,
}

#[tokio::main]
async fn main() -> Result<()> {
    let a = Args::parse();
    let policy = Policy::parse(&a.policy).ok_or_else(|| anyhow!("unknown --policy {:?}: hybrid or pq-required", a.policy))?;
    if let Some(d) = &a.cert_dir { unicomm_core::server::set_cert_dir(d); }
    let auth = match (&a.auth_url, &a.keys_file) {
        (Some(u), None) => relay::auth::Auth::url(u, a.auth_ca.clone())?,
        (None, Some(f)) => relay::auth::Auth::from_keys_file(f)?,
        _ => return Err(anyhow!("pass exactly one of --auth-url or --keys-file")),
    };
    let mut cfg = relay::Config::new(auth);
    cfg.shop_listen = a.listen.clone();
    cfg.plain = a.plain;
    cfg.policy = policy;
    cfg.cert = a.cert.clone().zip(a.key.clone());
    cfg.forward_listen = a.forward_listen.clone();
    cfg.zone = a.zone.clone();
    cfg.limits = relay::session::Limits {
        req_body: a.max_request_body,
        resp_body: a.max_response_body,
        streams: a.max_streams,
        per_minute: a.per_minute,
        ip_per_minute: a.ip_per_minute,
        request_time: Duration::from_secs(a.request_secs),
        max_held: a.max_held,
        hold: Duration::from_secs(a.hold_secs),
        dropped_window: Duration::from_secs(a.dropped_window_secs),
    };
    cfg.ping_every = Duration::from_secs(a.ping_secs);
    cfg.idle_timeout = Duration::from_secs(a.idle_secs);
    cfg.recheck = Duration::from_secs(a.recheck_secs);
    let r = relay::start(cfg).await?;
    // One JSON line, stable: tools read the bound addresses from it (port 0 picks free ports).
    println!("{}", serde_json::json!({
        "event": "ready", "service": "unicomm-relay",
        "shop": r.shop_addr.to_string(), "scheme": if a.plain { "ws" } else { "wss" }, "policy": policy.name(),
        "forward": r.forward_addr, "zone": a.zone,
    }));

    wait_for_signal().await;
    println!("{}", serde_json::json!({"event": "draining", "service": "unicomm-relay", "grace_secs": a.drain_secs}));
    r.shutdown(Duration::from_secs(a.drain_secs)).await;
    Ok(())
}

#[cfg(unix)]
async fn wait_for_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    let (Ok(mut term), Ok(mut int)) = (signal(SignalKind::terminate()), signal(SignalKind::interrupt())) else { return std::future::pending().await };
    tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
}
#[cfg(not(unix))]
async fn wait_for_signal() { let _ = tokio::signal::ctrl_c().await; }
