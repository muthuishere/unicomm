//! unicomm-relay: shop relay data plane. See mvp/README.md and docs/adr/0021-relay.md.
use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::time::Duration;
use unicomm_core::{relay, Policy};

#[derive(Parser, Debug)]
#[command(name = "unicomm-relay", version, about = "OwnShop relay: shop websocket+yamux leg and loopback forward leg, TLS by the UniComm policy")]
struct Args {
    #[command(subcommand)]
    cmd: Option<Cmd>,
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
    /// Shops are served as <name>.<zone> (Host and X-Forwarded-Host). Default ownshopai.store; required in tunnel mode.
    #[arg(long)]
    zone: Option<String>,
    /// Seconds a request waits for a shop that dropped less than --dropped-window-secs ago to redial.
    #[arg(long, default_value_t = 15)]
    hold_secs: u64,
    #[arg(long, default_value_t = 120)]
    dropped_window_secs: u64,
    /// Per-shop limits.
    /// Defaults: 64 / 3000 / 300 (OwnShop), 128 / 6000 / 1200 in tunnel mode.
    #[arg(long)]
    max_streams: Option<usize>,
    #[arg(long)]
    per_minute: Option<u32>,
    #[arg(long)]
    ip_per_minute: Option<u32>,
    #[arg(long, default_value_t = 30)]
    request_secs: u64,
    /// Bytes. Defaults: 1 MiB / 10 MiB (OwnShop), 100 MiB / unlimited in tunnel mode (0 = unlimited).
    #[arg(long)]
    max_request_body: Option<u64>,
    #[arg(long)]
    max_response_body: Option<u64>,
    /// Node-wide cap on requests waiting for a redial.
    #[arg(long, default_value_t = 256)]
    max_held: usize,
    /// Websocket ping interval / read-idle cut-off of a shop link, seconds.
    #[arg(long, default_value_t = 10)]
    ping_secs: u64,
    #[arg(long, default_value_t = 25)]
    idle_secs: u64,
    /// With --auth-url: re-check the key of a live session this often, seconds (Go does it every 5 minutes).
    /// Default 300 (--auth-url), 1 with --tokens-file.
    #[arg(long)]
    recheck_secs: Option<u64>,
    /// On SIGTERM/SIGINT: seconds in-flight requests get before the shops are closed.
    #[arg(long, default_value_t = 10)]
    drain_secs: u64,

    // ---- tunnel mode: --public-listen turns it on (see docs/adr/0022-unitunnel.md) ----
    /// Tunnel mode: name -> sha256(token) registry (manage it with `unicomm-relay tokens ...`). Replaces --auth-url/--keys-file.
    #[arg(long, conflicts_with_all = ["auth_url", "keys_file"])]
    tokens_file: Option<String>,
    /// Tunnel mode: public visitor listener, routed by Host: <name>.<zone>. --listen stays the client leg unitunnel dials.
    #[arg(long, requires = "tokens_file")]
    public_listen: Option<String>,
    /// Visitor leg policy, independent of --policy (client leg): hybrid or pq-required.
    #[arg(long, default_value = "hybrid")]
    public_policy: String,
    /// Certificate chain and key for *.<zone> on the visitor leg (default: --cert/--key).
    #[arg(long, requires = "public_key")]
    public_cert: Option<String>,
    #[arg(long, requires = "public_cert")]
    public_key: Option<String>,
    /// Serve http:// on the visitor leg. Local tests only, loopback only.
    #[arg(long)]
    public_plain: bool,
    /// Tunnel mode: also apply the OwnShop path allowlist (off by default).
    #[arg(long)]
    allowlist: bool,
    /// Tunnel mode: longest a plain response may stream after its head, and longest a WebSocket may live, seconds.
    #[arg(long, default_value_t = 3600)]
    max_stream_secs: u64,
    #[arg(long, default_value_t = 86400)]
    max_upgrade_secs: u64,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    /// Manage the tunnel name registry (no database: one JSON file of name -> sha256(token)).
    Tokens {
        /// Registry file.
        #[arg(long, global = true, default_value = "tokens.json")]
        file: PathBuf,
        #[command(subcommand)]
        op: TokenOp,
    },
}

#[derive(Subcommand, Debug)]
enum TokenOp {
    /// Register a name and print its token ONCE (or write it to --out, mode 0600). Refuses an existing or reserved name.
    Add { name: String, #[arg(long)] out: Option<PathBuf> },
    /// Replace a name's token (the old one stops working within seconds).
    Rotate { name: String, #[arg(long)] out: Option<PathBuf> },
    /// Remove a name: its live session is cut within seconds and it can no longer dial.
    Revoke { name: String },
    /// Names and creation times (never tokens).
    List,
}

fn tokens_cmd(file: PathBuf, op: TokenOp) -> Result<()> {
    use unicomm_core::relay::tokens;
    let emit = |tok: String, out: Option<PathBuf>, what: &str, name: &str| -> Result<()> {
        match out {
            Some(p) => {
                use std::io::Write;
                let mut o = std::fs::OpenOptions::new();
                o.write(true).create(true).truncate(true);
                #[cfg(unix)]
                std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
                o.open(&p)?.write_all(format!("{tok}\n").as_bytes())?;
                eprintln!("{what} {name}: token written to {} (mode 0600)", p.display());
            }
            None => { eprintln!("{what} {name}. The token is shown once:"); println!("{tok}"); }
        }
        Ok(())
    };
    match op {
        TokenOp::Add { name, out } => emit(tokens::add(&file, &name)?, out, "added", &name.to_ascii_lowercase()),
        TokenOp::Rotate { name, out } => emit(tokens::rotate(&file, &name)?, out, "rotated", &name.to_ascii_lowercase()),
        TokenOp::Revoke { name } => { tokens::revoke(&file, &name)?; eprintln!("revoked {}", name.to_ascii_lowercase()); Ok(()) }
        TokenOp::List => {
            for (n, e) in tokens::load(&file)? { println!("{n}\tcreated {}", e.created); }
            Ok(())
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let a = Args::parse();
    if let Some(Cmd::Tokens { file, op }) = a.cmd { return tokens_cmd(file, op); }
    let tunnel = a.public_listen.is_some();
    if tunnel && a.zone.is_none() { return Err(anyhow!("tunnel mode needs --zone (tunnels are served as <name>.<zone>)")); }
    let zone = a.zone.clone().unwrap_or_else(|| "ownshopai.store".into());
    let policy = Policy::parse(&a.policy).ok_or_else(|| anyhow!("unknown --policy {:?}: hybrid or pq-required", a.policy))?;
    if let Some(d) = &a.cert_dir { unicomm_core::server::set_cert_dir(d); }
    let auth = match (&a.auth_url, &a.keys_file, &a.tokens_file) {
        (Some(u), None, None) => relay::auth::Auth::url(u, a.auth_ca.clone())?,
        (None, Some(f), None) => relay::auth::Auth::from_keys_file(f)?,
        (None, None, Some(f)) => relay::auth::Auth::Tokens(std::sync::Arc::new(relay::tokens::TokenStore::open(f)?)),
        _ => return Err(anyhow!("pass exactly one of --auth-url, --keys-file or --tokens-file")),
    };
    if a.public_listen.is_none() && a.tokens_file.is_some() { return Err(anyhow!("--tokens-file is the tunnel registry: add --public-listen <addr>")); }
    let mut cfg = relay::Config::new(auth);
    cfg.shop_listen = a.listen.clone();
    cfg.plain = a.plain;
    cfg.policy = policy;
    cfg.cert = a.cert.clone().zip(a.key.clone());
    cfg.forward_listen = a.forward_listen.clone();
    cfg.zone = zone.clone();
    cfg.limits = relay::session::Limits {
        req_body: a.max_request_body.unwrap_or(1 << 20),
        resp_body: a.max_response_body.unwrap_or(10 << 20),
        streams: a.max_streams.unwrap_or(if tunnel { 128 } else { 64 }),
        per_minute: a.per_minute.unwrap_or(if tunnel { 6000 } else { 3000 }),
        ip_per_minute: a.ip_per_minute.unwrap_or(if tunnel { 1200 } else { 300 }),
        request_time: Duration::from_secs(a.request_secs),
        max_held: a.max_held,
        hold: Duration::from_secs(a.hold_secs),
        dropped_window: Duration::from_secs(a.dropped_window_secs),
    };
    cfg.ping_every = Duration::from_secs(a.ping_secs);
    cfg.idle_timeout = Duration::from_secs(a.idle_secs);
    cfg.recheck = Duration::from_secs(a.recheck_secs.unwrap_or(if tunnel { 1 } else { 300 }));
    if let Some(listen) = &a.public_listen {
        let mut t = relay::tunnel::TunnelConfig::new(listen);
        t.plain = a.public_plain;
        t.policy = Policy::parse(&a.public_policy).ok_or_else(|| anyhow!("unknown --public-policy {:?}: hybrid or pq-required", a.public_policy))?;
        t.cert = a.public_cert.clone().zip(a.public_key.clone());
        t.allowlist = a.allowlist;
        if let Some(n) = a.max_request_body { t.req_body = n; }
        if let Some(n) = a.max_response_body { t.resp_body = n; }
        t.stream_max = Duration::from_secs(a.max_stream_secs);
        t.upgrade_max = Duration::from_secs(a.max_upgrade_secs);
        cfg.tunnel = Some(t);
    }
    let r = relay::start(cfg).await?;
    // One JSON line, stable: tools read the bound addresses from it (port 0 picks free ports).
    relay::shop::log("ready", serde_json::json!({
        "shop": r.shop_addr.to_string(), "scheme": if a.plain { "ws" } else { "wss" }, "policy": policy.name(),
        "forward": r.forward_addr, "zone": zone,
        "public": r.public_addr.map(|x| x.to_string()), "public_scheme": r.public_addr.map(|_| if a.public_plain { "http" } else { "https" }),
        "public_policy": r.public_addr.map(|_| a.public_policy.clone()), "tunnel": tunnel,
    }));

    wait_for_signal().await;
    relay::shop::log("draining", serde_json::json!({"grace_secs": a.drain_secs}));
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
