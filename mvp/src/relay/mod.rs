//! unicomm-relay: the data plane of the OwnShop relay (API.md 3a), in Rust.
//!
//! Two listeners:
//!   * shop leg (public, TLS by the UniComm policy, or plain for tests): GET /v1/relay upgrades to a websocket that carries
//!     a yamux session. The relay is the yamux client, the shop is the server (hashicorp/yamux wire-compatible).
//!   * forward leg (loopback or unix socket only): HTTP requests with X-Relay-Name are written to a new yamux stream.
//! Accounts, Postgres, the offline queue/cache (3b) and multi-node routing stay in the Go link service. See ADR-0021.
pub mod allow;
pub mod auth;
pub mod forward;
pub mod metrics;
pub mod rawws;
pub mod session;
pub mod shop;
pub mod tokens;
pub mod tunnel;
pub mod wsio;

use crate::Policy;
use anyhow::{anyhow, Context, Result};
use auth::Auth;
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use metrics::Metrics;
use session::{Hub, Limits};
use std::{convert::Infallible, net::{IpAddr, Ipv4Addr}, sync::Arc, time::Duration};
use tokio::net::TcpListener;

pub struct Config {
    /// host:port of the shop leg (port 0 picks one).
    pub shop_listen: String,
    /// Serve ws:// instead of wss:// (local tests only; ADR-0010).
    pub plain: bool,
    /// hybrid (default) or pq-required.
    pub policy: Policy,
    /// (cert chain PEM, key PEM). None: the local dev PKI in the cert dir.
    pub cert: Option<(String, String)>,
    /// "127.0.0.1:port" / "[::1]:port" (loopback only) or "unix:/path/to.sock".
    pub forward_listen: String,
    pub auth: Auth,
    /// Shops are served as <name>.<zone>.
    pub zone: String,
    pub limits: Limits,
    /// Websocket ping interval and read-idle cut-off for a shop link.
    pub ping_every: Duration,
    pub idle_timeout: Duration,
    /// Re-check the key of a live session this often (--auth-url only).
    pub recheck: Duration,
    /// Some: tunnel mode, a public visitor listener routed by Host (see tunnel.rs). None: the OwnShop relay, unchanged.
    pub tunnel: Option<tunnel::TunnelConfig>,
}

impl Config {
    pub fn new(auth: Auth) -> Config {
        Config {
            shop_listen: "127.0.0.1:0".into(),
            plain: false,
            policy: Policy::Hybrid,
            cert: None,
            forward_listen: "127.0.0.1:0".into(),
            auth,
            zone: "ownshopai.store".into(),
            limits: Limits::default(),
            ping_every: Duration::from_secs(10),
            idle_timeout: Duration::from_secs(25),
            recheck: Duration::from_secs(300),
            tunnel: None,
        }
    }
}

pub struct State {
    pub hub: Arc<Hub>,
    pub metrics: Arc<Metrics>,
    pub auth: Auth,
    pub zone: String,
    pub ping_every: Duration,
    pub idle_timeout: Duration,
    pub recheck: Duration,
}

impl State {
    pub fn auth_rechecks(&self) -> bool { matches!(self.auth, Auth::Url(_) | Auth::Tokens(_)) }
}

pub struct Relay {
    pub shop_addr: std::net::SocketAddr,
    /// Tunnel mode: the public visitor listener.
    pub public_addr: Option<std::net::SocketAddr>,
    /// "127.0.0.1:port" or "unix:/path".
    pub forward_addr: String,
    pub state: Arc<State>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Relay {
    pub fn metrics(&self) -> &Arc<Metrics> { &self.state.metrics }
    pub fn hub(&self) -> &Arc<Hub> { &self.state.hub }

    /// Stop listening, GoAway every shop after its in-flight requests finish (up to `grace`), then return.
    pub async fn shutdown(self, grace: Duration) {
        for t in &self.tasks { t.abort(); }
        let drains: Vec<_> = self.state.hub.sessions().into_iter().map(|s| tokio::spawn(async move { s.drain(grace).await })).collect();
        for d in drains { let _ = d.await; }
        // let the GoAway frames reach the wire
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

pub async fn start(cfg: Config) -> Result<Relay> {
    if !shop::valid_name(&cfg.zone.replace('.', "-")) && cfg.zone.is_empty() { return Err(anyhow!("bad --zone")); }
    if http::HeaderValue::from_str(&format!("x.{}", cfg.zone)).is_err() { return Err(anyhow!("bad --zone {:?}", cfg.zone)); }
    if !matches!(cfg.policy, Policy::Hybrid | Policy::PqRequired) {
        return Err(anyhow!("the relay supports --policy hybrid (default) or pq-required, not {}", cfg.policy.name()));
    }
    let metrics = Arc::new(Metrics::default());
    let hub = Hub::new(cfg.limits.clone(), metrics.clone());
    let state = Arc::new(State { hub, metrics, auth: cfg.auth, zone: cfg.zone, ping_every: cfg.ping_every, idle_timeout: cfg.idle_timeout, recheck: cfg.recheck });

    // TLS: the same policy code as every other UniComm listener (server.rs server_config_with); http/1.1 only, a websocket
    // upgrade cannot happen over h2.
    let tls = if cfg.plain {
        None
    } else {
        let c = crate::server::server_config_with(cfg.policy.kx(), &[b"http/1.1"], cfg.cert.as_ref().map(|(c, k)| (c.as_str(), k.as_str())))
            .context("TLS setup (pass --cert and --key, or --cert-dir for the local dev PKI, or --plain for tests)")?;
        Some(tokio_rustls::TlsAcceptor::from(Arc::new(c)))
    };
    let (shop_l, shop_addr) = shop::bind(&cfg.shop_listen).await.with_context(|| format!("shop listener {}", cfg.shop_listen))?;
    if cfg.plain && !shop_addr.ip().is_loopback() {
        return Err(anyhow!("--plain (ws://) is for local tests and may only bind loopback, not {shop_addr} (ADR-0010); drop --plain to serve wss://"));
    }
    let mut tasks = vec![tokio::spawn(shop::serve(shop_l, state.clone(), tls))];
    // Tunnel mode: the public visitor listener, with its own policy and certificate (default: the client leg's).
    let mut public_addr = None;
    if let Some(tc) = cfg.tunnel {
        if !matches!(tc.policy, Policy::Hybrid | Policy::PqRequired) {
            return Err(anyhow!("the tunnel visitor leg supports hybrid (default) or pq-required, not {}", tc.policy.name()));
        }
        let vtls = if tc.plain {
            None
        } else {
            let cert = tc.cert.clone().or_else(|| cfg.cert.clone());
            let c = crate::server::server_config_with(tc.policy.kx(), &[b"http/1.1"], cert.as_ref().map(|(c, k)| (c.as_str(), k.as_str())))
                .context("visitor TLS setup (pass --public-cert and --public-key, or --cert and --key, or --public-plain for tests)")?;
            Some(tokio_rustls::TlsAcceptor::from(Arc::new(c)))
        };
        let (l, a) = shop::bind(&tc.listen).await.with_context(|| format!("public listener {}", tc.listen))?;
        if tc.plain && !a.ip().is_loopback() {
            return Err(anyhow!("--public-plain (http://) is for local tests and may only bind loopback, not {a} (ADR-0010)"));
        }
        public_addr = Some(a);
        tasks.push(tokio::spawn(tunnel::serve(l, state.clone(), Arc::new(tc), vtls)));
    }

    let forward_addr = if let Some(path) = cfg.forward_listen.strip_prefix("unix:") {
        #[cfg(unix)]
        {
            let _ = std::fs::remove_file(path);
            let l = tokio::net::UnixListener::bind(path).with_context(|| format!("forward socket {path}"))?;
            let st = state.clone();
            tasks.push(tokio::spawn(async move {
                loop {
                    let Ok((s, _)) = l.accept().await else { tokio::time::sleep(Duration::from_millis(50)).await; continue };
                    tokio::spawn(forward_conn(s, IpAddr::V4(Ipv4Addr::LOCALHOST), st.clone()));
                }
            }));
        }
        #[cfg(not(unix))]
        return Err(anyhow!("unix sockets are not available on this platform"));
        format!("unix:{path}")
    } else {
        let l = TcpListener::bind(&cfg.forward_listen).await.with_context(|| format!("forward listener {}", cfg.forward_listen))?;
        let a = l.local_addr()?;
        if !a.ip().is_loopback() {
            return Err(anyhow!("--forward-listen {a} is not loopback: the forward leg trusts X-Relay-Name and CF-Connecting-IP, so it must stay on 127.0.0.1, ::1 or a unix socket"));
        }
        let st = state.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                let Ok((s, peer)) = l.accept().await else { tokio::time::sleep(Duration::from_millis(50)).await; continue };
                s.set_nodelay(true).ok();
                tokio::spawn(forward_conn(s, peer.ip(), st.clone()));
            }
        }));
        a.to_string()
    };
    Ok(Relay { shop_addr, public_addr, forward_addr, state, tasks })
}

async fn forward_conn<I>(io: I, peer: IpAddr, st: Arc<State>)
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let svc = service_fn(move |req| { let st = st.clone(); async move { Ok::<_, Infallible>(forward::handle(req, peer, st).await) } });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(TokioIo::new(io), svc)
        .await;
}
