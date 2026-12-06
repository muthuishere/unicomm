//! API-to-API post-quantum exposure (docs/api-to-api.md).
//!
//!   serve:   TLS-terminating reverse proxy in front of a plain-HTTP API (HTTP/1.1 + h2, optional HTTP/3, WebSocket
//!            upgrade passthrough, streaming bodies, optional mTLS) or, with tcp, a TLS terminator for any TCP service.
//!   connect: local plain-HTTP forward proxy that reaches a remote https API over the chosen TLS policy, or, with tcp,
//!            a local TCP listener that TLS-wraps the stream.
//!
//! Prototype: the leg between the proxy and the plain side is NOT encrypted (keep it on loopback / a private network);
//! the proxy dials the plain side once per request (no pooling). Reuses server_config_mtls / client_tls_auth / provider.
use crate::server::{bump, log_handshake, log_refused, metrics_snapshot, server_config_mtls, set_cert_dir};
use crate::*;
use anyhow::{anyhow, bail, Context, Result};
use bytes::Bytes;
use http::{header, HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Version};
use http_body_util::{combinators::{BoxBody, UnsyncBoxBody}, BodyExt, Empty, Full};
use hyper::{body::{Body, Incoming}, service::service_fn, upgrade::OnUpgrade};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use std::{convert::Infallible, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{io::{AsyncRead, AsyncWrite}, net::{TcpListener, TcpStream}};
use tokio_rustls::{TlsAcceptor, TlsConnector};

type RespBody = BoxBody<Bytes, hyper::Error>;
type Resp = Response<RespBody>;
const MAX_H3_BODY: usize = 64 << 20; // HTTP/3 request bodies are buffered (responses stream)
const IO_TIMEOUT: Duration = Duration::from_secs(10);

pub struct ServeOpts {
    pub listen: String,
    pub upstream: String,
    pub policy: Policy,
    pub cert: Option<(String, String)>,
    pub cert_dir: Option<String>,
    pub client_ca: Option<String>,
    pub http3: bool,
    pub tcp: bool,
    pub metrics_path: Option<String>,
}

pub struct ConnectOpts {
    pub listen: String,
    pub to: String,
    pub policy: Policy,
    pub cacert: Option<String>,
    pub client: Option<(String, String)>,
    pub server_name: Option<String>,
    pub tcp: bool,
}

/// Parsed --upstream / --to: scheme, host, port, path prefix.
#[derive(Clone, Debug)]
struct Target { tls: bool, host: String, port: u16, prefix: String, h2: bool }
impl Target {
    fn parse(s: &str, tcp: bool) -> Result<Target> {
        let full = if s.contains("://") { s.to_string() } else { format!("http://{s}") };
        let uri: http::Uri = full.parse().with_context(|| format!("bad URL {s:?}"))?;
        let tls = match uri.scheme_str() { Some("https") | Some("tls") => true, Some("http") | Some("tcp") | Some("h2c") => false, o => bail!("unsupported scheme {o:?} in {s:?}") };
        let host = uri.host().ok_or_else(|| anyhow!("no host in {s:?}"))?.trim_matches(|c| c == '[' || c == ']').to_string();
        let port = match uri.port_u16() { Some(p) => p, None if tcp => bail!("{s:?}: tcp mode needs an explicit host:port"), None => if tls { 443 } else { 80 } };
        let prefix = uri.path().trim_end_matches('/').to_string();
        if tcp && !prefix.is_empty() { bail!("{s:?}: tcp mode takes host:port only"); }
        // h2c://host:port = plain HTTP/2 (prior knowledge) to the upstream for every request; gRPC requests use h2c on http:// too
        Ok(Target { tls, host, port, prefix, h2: uri.scheme_str() == Some("h2c") })
    }
    fn addr(&self) -> String { if self.host.contains(':') { format!("[{}]:{}", self.host, self.port) } else { format!("{}:{}", self.host, self.port) } }
    fn authority(&self) -> String {
        let h = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        if self.port == if self.tls { 443 } else { 80 } { h } else { format!("{h}:{}", self.port) }
    }
}

fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }
fn event(v: serde_json::Value) { println!("{v}"); }

fn error_resp(status: StatusCode, code: &str, msg: &str) -> Resp {
    let body = serde_json::json!({"error": code, "message": msg}).to_string();
    Response::builder().status(status).header(header::CONTENT_TYPE, "application/json").header("x-unicomm-error", code)
        .body(Full::new(Bytes::from(body)).map_err(|n| match n {}).boxed()).unwrap()
}

fn tls_err_text(e: &std::io::Error) -> String {
    e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()).map(|r| format!("{r:?}")).unwrap_or_else(|| e.to_string())
}
fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string(); let mut c = e.source();
    while let Some(x) = c { s.push_str(": "); s.push_str(&x.to_string()); c = x.source(); }
    s
}

// ---- headers ----
const HOP: [&str; 7] = ["keep-alive", "proxy-connection", "proxy-authenticate", "proxy-authorization", "te", "trailer", "transfer-encoding"];

fn is_upgrade(h: &HeaderMap) -> bool {
    h.contains_key(header::UPGRADE) && h.get_all(header::CONNECTION).iter().filter_map(|v| v.to_str().ok()).any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")))
}

/// Removes hop-by-hop headers (keeping Upgrade for a WebSocket handshake) and every X-UniComm-* header.
fn strip_hop(h: &mut HeaderMap, keep_upgrade: bool) {
    let listed: Vec<HeaderName> = h.get_all(header::CONNECTION).iter().filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(',')).filter_map(|t| HeaderName::from_bytes(t.trim().as_bytes()).ok()).collect();
    for n in HOP { h.remove(n); }
    h.remove(header::CONNECTION);
    if keep_upgrade { h.insert(header::CONNECTION, HeaderValue::from_static("upgrade")); }
    else { h.remove(header::UPGRADE); for n in listed { h.remove(n); } }
}
fn strip_unicomm(h: &mut HeaderMap) {
    let names: Vec<HeaderName> = h.keys().filter(|k| k.as_str().starts_with("x-unicomm-")).cloned().collect();
    for n in names { h.remove(n); }
}
fn set(h: &mut HeaderMap, name: &'static str, v: &str) { if let Ok(v) = HeaderValue::from_str(v) { h.insert(HeaderName::from_static(name), v); } }

/// One HTTP/1.1 exchange over io; the connection task is spawned (and kept alive for upgrades).
async fn exchange<S, B>(io: S, req: Request<B>) -> Result<Response<Incoming>>
where S: AsyncRead + AsyncWrite + Unpin + Send + 'static, B: Body<Data = Bytes> + Send + 'static, B::Error: Into<Box<dyn std::error::Error + Send + Sync>> {
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
    tokio::spawn(async move { let _ = conn.with_upgrades().await; });
    Ok(sender.send_request(req).await?)
}

type UpBody = UnsyncBoxBody<Bytes, Box<dyn std::error::Error + Send + Sync>>;
type UpSender = hyper::client::conn::http2::SendRequest<UpBody>;
fn up_body<B>(b: B) -> UpBody where B: Body<Data = Bytes> + Send + 'static, B::Error: Into<Box<dyn std::error::Error + Send + Sync>> { b.map_err(|e| e.into()).boxed_unsync() }

fn is_grpc(h: &HeaderMap) -> bool { h.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).is_some_and(|v| v.starts_with("application/grpc")) }

/// gRPC "trailers-only" failure: HTTP 200, grpc-status in the headers, no body (what a gRPC client expects from a dead upstream).
fn grpc_error(code: i32, msg: &str) -> Resp {
    Response::builder().status(StatusCode::OK).header(header::CONTENT_TYPE, "application/grpc").header("grpc-status", code.to_string())
        .header("grpc-message", crate::grpc_server::pct_encode(msg)).header("x-unicomm-error", "UPSTREAM")
        .body(Empty::<Bytes>::new().map_err(|n| match n {}).boxed()).unwrap()
}

/// One cached HTTP/2 connection to the upstream: gRPC calls multiplex over it instead of dialing per request.
struct H2Pool { slot: tokio::sync::Mutex<Option<(UpSender, String)>> }
impl H2Pool {
    fn new() -> H2Pool { H2Pool { slot: tokio::sync::Mutex::new(None) } }
    async fn get<F, Fut>(&self, fresh: bool, dial: &F) -> Result<(UpSender, String), DialError> where F: Fn() -> Fut, Fut: std::future::Future<Output = Result<(UpSender, String), DialError>> {
        let mut g = self.slot.lock().await;
        if !fresh { if let Some((s, k)) = g.as_ref() { if !s.is_closed() { return Ok((s.clone(), k.clone())); } } }
        let v = dial().await?;
        *g = Some(v.clone());
        Ok(v)
    }
}

/// Sends over the pooled h2 connection (one redial if the cached one is gone). Returns the response and the dial's info string.
async fn send_h2<F, Fut>(pool: &H2Pool, dial: F, req: Request<UpBody>) -> Result<(Response<Incoming>, String), DialError>
where F: Fn() -> Fut, Fut: std::future::Future<Output = Result<(UpSender, String), DialError>> {
    let mut fresh = false;
    loop {
        let (mut s, info) = pool.get(fresh, &dial).await?;
        match s.ready().await {
            Ok(()) => return s.send_request(req).await.map(|r| (r, info)).map_err(|e| DialError { code: "UPSTREAM", msg: chain(&e) }),
            Err(e) => { if fresh { return Err(DialError { code: "UPSTREAM", msg: chain(&e) }); } fresh = true; }
        }
    }
}

async fn h2_handshake<S>(io: S) -> Result<UpSender, DialError> where S: AsyncRead + AsyncWrite + Unpin + Send + 'static {
    let (sender, conn) = hyper::client::conn::http2::Builder::new(TokioExecutor::new())
        .initial_stream_window_size(1 << 20).initial_connection_window_size(4 << 20)
        .handshake(TokioIo::new(io)).await.map_err(|e| DialError { code: "UPSTREAM", msg: format!("h2 handshake: {}", chain(&e)) })?;
    tokio::spawn(async move { let _ = conn.await; });
    Ok(sender)
}

fn rewrite_uri(prefix: &str, uri: &http::Uri) -> Result<http::Uri> {
    Ok(format!("{prefix}{}", uri.path_and_query().map(|p| p.as_str()).unwrap_or("/")).parse()?)
}

/// Turns the upstream answer into the downstream response; on 101 splices the two upgraded connections.
fn finish(r: Result<Response<Incoming>>, on_client: Option<OnUpgrade>, grpc: bool) -> Resp {
    match r {
        Err(e) => { bump("unicomm_proxy_errors_total{kind=\"upstream\"}".into()); if grpc { grpc_error(14, &format!("upstream: {e:#}")) } else { error_resp(StatusCode::BAD_GATEWAY, "UPSTREAM", &format!("{e:#}")) } }
        Ok(mut resp) => {
            bump(format!("unicomm_proxy_responses_total{{class=\"{}xx\"}}", resp.status().as_u16() / 100));
            if resp.status() == StatusCode::SWITCHING_PROTOCOLS {
                if let Some(oc) = on_client {
                    let ou = hyper::upgrade::on(&mut resp);
                    tokio::spawn(async move {
                        if let (Ok(c), Ok(u)) = (oc.await, ou.await) { let _ = tokio::io::copy_bidirectional(&mut TokioIo::new(c), &mut TokioIo::new(u)).await; }
                    });
                }
                return resp.map(|b| b.boxed());
            }
            strip_hop(resp.headers_mut(), false);
            resp.map(|b| b.boxed())
        }
    }
}

// =====================================================================================================
// serve
// =====================================================================================================
#[derive(Clone)]
struct Meta { peer: SocketAddr, group: String, proto: &'static str, subject: Option<String> }

struct ServeCtx { target: Target, policy: Policy, metrics_path: Option<String>, pool: H2Pool }

fn cert_subject(certs: Option<&[rustls::pki_types::CertificateDer<'_>]>) -> Option<String> {
    let c = certs?.first()?;
    x509_parser::parse_x509_certificate(c.as_ref()).ok().map(|(_, x)| x.subject().to_string())
}

fn metrics_text() -> String {
    let m = metrics_snapshot();
    let mut out = String::new();
    let mut last = "";
    for (k, v) in &m {
        let name = k.split('{').next().unwrap_or(k);
        if name != last { out.push_str(&format!("# TYPE {name} counter\n")); last = name; }
        out.push_str(&format!("{k} {v}\n"));
    }
    out
}

async fn handle_serve<B>(mut req: Request<B>, ctx: Arc<ServeCtx>, m: Meta) -> Result<Resp, Infallible>
where B: Body<Data = Bytes> + Send + 'static, B::Error: Into<Box<dyn std::error::Error + Send + Sync>> {
    if ctx.metrics_path.as_deref() == Some(req.uri().path()) {
        return Ok(Response::builder().header(header::CONTENT_TYPE, "text/plain; version=0.0.4")
            .body(Full::new(Bytes::from(metrics_text())).map_err(|n| match n {}).boxed()).unwrap());
    }
    bump("unicomm_proxy_requests_total{}".into());
    let upgrade = m.proto == "HTTP/1.1" && is_upgrade(req.headers());
    let on_client = if upgrade { Some(hyper::upgrade::on(&mut req)) } else { None };
    let host = req.headers().get(header::HOST).cloned().or_else(|| req.uri().authority().and_then(|a| HeaderValue::from_str(a.as_str()).ok()));
    let (mut parts, body) = req.into_parts();
    strip_hop(&mut parts.headers, upgrade);
    strip_unicomm(&mut parts.headers);
    for n in ["forwarded", "x-forwarded-for", "x-forwarded-proto", "x-forwarded-host", "x-real-ip"] { parts.headers.remove(n); }
    set(&mut parts.headers, "x-forwarded-for", &m.peer.ip().to_string());
    set(&mut parts.headers, "x-forwarded-proto", "https");
    set(&mut parts.headers, "x-unicomm-key-exchange", &m.group);
    set(&mut parts.headers, "x-unicomm-pq", if is_pq(&m.group) { "true" } else { "false" });
    set(&mut parts.headers, "x-unicomm-policy", ctx.policy.name());
    set(&mut parts.headers, "x-unicomm-protocol", m.proto);
    if let Some(s) = &m.subject { set(&mut parts.headers, "x-unicomm-client-subject", s); }
    if let Some(h) = host { parts.headers.insert(header::HOST, h); }
    parts.uri = match rewrite_uri(&ctx.target.prefix, &parts.uri) { Ok(u) => u, Err(e) => return Ok(error_resp(StatusCode::BAD_REQUEST, "BAD_INPUT", &e.to_string())) };
    let grpc = is_grpc(&parts.headers);
    if ctx.target.h2 || grpc {
        // HTTP/2 to the upstream (h2c prior knowledge): streaming body, trailers pass through, one multiplexed connection.
        if grpc { parts.headers.insert(header::TE, HeaderValue::from_static("trailers")); }
        let auth = parts.headers.remove(header::HOST).and_then(|h| h.to_str().ok().map(str::to_string)).unwrap_or_else(|| ctx.target.authority());
        parts.version = Version::HTTP_2;
        parts.uri = match format!("http://{auth}{}", parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/")).parse() { Ok(u) => u, Err(e) => return Ok(error_resp(StatusCode::BAD_REQUEST, "BAD_INPUT", &format!("{e}"))) };
        let addr = ctx.target.addr();
        let dial = || async {
            let tcp = match tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(&addr)).await {
                Ok(Ok(s)) => s,
                Ok(Err(e)) => return Err(DialError { code: "CONNECT", msg: format!("cannot reach upstream {addr}: {e}") }),
                Err(_) => return Err(DialError { code: "TIMEOUT", msg: "upstream connect timed out".into() }),
            };
            let _ = tcp.set_nodelay(true);
            Ok((h2_handshake(tcp).await?, String::new()))
        };
        return Ok(match send_h2(&ctx.pool, dial, Request::from_parts(parts, up_body(body))).await {
            Ok((r, _)) => finish(Ok(r), None, grpc),
            Err(e) => {
                bump(format!("unicomm_proxy_errors_total{{kind=\"upstream_h2_{}\"}}", e.code.to_ascii_lowercase()));
                if grpc { grpc_error(14, &e.msg) } else { error_resp(if e.code == "TIMEOUT" { StatusCode::GATEWAY_TIMEOUT } else { StatusCode::BAD_GATEWAY }, "UPSTREAM", &e.msg) }
            }
        });
    }
    parts.version = Version::HTTP_11;
    let up = match tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(ctx.target.addr())).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => { bump("unicomm_proxy_errors_total{kind=\"connect_upstream\"}".into()); return Ok(error_resp(StatusCode::BAD_GATEWAY, "UPSTREAM", &format!("cannot reach upstream {}: {e}", ctx.target.addr()))) }
        Err(_) => return Ok(error_resp(StatusCode::GATEWAY_TIMEOUT, "UPSTREAM", "upstream connect timed out")),
    };
    Ok(finish(exchange(up, Request::from_parts(parts, body)).await, on_client, false))
}

pub async fn serve(o: ServeOpts) -> Result<()> {
    let kx = o.policy.kx();
    if let Some(d) = &o.cert_dir { set_cert_dir(d); }
    if o.http3 && (o.tcp || kx == Kx::Cnsa2) { bail!("--http3 is not available with {}", if o.tcp { "--tcp" } else { "policy cnsa2 (rustls QUIC needs AES-128-GCM negotiable)" }); }
    let target = Target::parse(&o.upstream, o.tcp)?;
    if target.tls { bail!("--upstream must be plain http (this proxy terminates TLS); got {}", o.upstream); }
    let ck = o.cert.as_ref().map(|(c, k)| (c.as_str(), k.as_str()));
    let alpn: &[&[u8]] = if o.tcp { &[] } else { &[b"h2", b"http/1.1"] };
    let cfg = server_config_mtls(kx, alpn, ck, o.client_ca.as_deref())?;
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind(&o.listen).await.map_err(|e| anyhow!("bind {}: {e}", o.listen))?;
    let addr = l.local_addr()?;
    let ctx = Arc::new(ServeCtx { target: target.clone(), policy: o.policy, metrics_path: o.metrics_path.clone(), pool: H2Pool::new() });
    let ca = if o.cert.is_none() { Some(format!("{}/ca.pem", server::cert_dir())) } else { None };
    if o.http3 {
        let tls = server_config_mtls(kx, &[b"h3"], ck, o.client_ca.as_deref())?;
        let qcfg = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::with_initial(Arc::new(tls), quic_initial_suite())?));
        let ep = quinn::Endpoint::server(qcfg, addr).map_err(|e| anyhow!("bind udp {addr}: {e}"))?;
        tokio::spawn(accept_h3(ep, ctx.clone(), o.policy));
    }
    event(serde_json::json!({"ts": now_ms(), "event": "ready", "service": "unicomm-serve", "listen": addr.to_string(), "port": addr.port(),
        "upstream": target.addr(), "policy": o.policy.name(), "mtls": o.client_ca.is_some(), "http3": o.http3, "mode": if o.tcp { "tcp" } else { "http" },
        "metrics": o.metrics_path, "ca": ca}));
    loop {
        let (tcp, peer) = match l.accept().await { Ok(x) => x, Err(_) => { tokio::time::sleep(Duration::from_millis(50)).await; continue } };
        let (acceptor, ctx, tcp_mode, policy) = (acceptor.clone(), ctx.clone(), o.tcp, o.policy);
        tokio::spawn(async move {
            let tls = match tokio::time::timeout(IO_TIMEOUT, acceptor.accept(tcp)).await {
                Ok(Ok(t)) => t,
                Ok(Err(e)) => { log_refused(peer, if tcp_mode { "tcp" } else { "tcp-tls" }, policy.kx(), &tls_err_text(&e)); return; }
                Err(_) => { log_refused(peer, "tcp-tls", policy.kx(), "handshake timed out"); return; }
            };
            let c = tls.get_ref().1;
            let group = c.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or("none".into());
            let cipher = c.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or("none".into());
            let h2 = c.alpn_protocol() == Some(b"h2".as_slice());
            let proto: &'static str = if tcp_mode { "tcp" } else if h2 { "HTTP/2" } else { "HTTP/1.1" };
            let subject = cert_subject(c.peer_certificates());
            log_handshake(peer, proto, &group, &cipher, policy.kx());
            if tcp_mode {
                if let Ok(mut up) = TcpStream::connect(ctx.target.addr()).await { let mut t = tls; let _ = tokio::io::copy_bidirectional(&mut t, &mut up).await; }
                return;
            }
            let meta = Meta { peer, group, proto, subject };
            let svc = service_fn(move |req: Request<Incoming>| handle_serve(req, ctx.clone(), meta.clone()));
            let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new()).serve_connection_with_upgrades(TokioIo::new(tls), svc).await;
        });
    }
}

async fn accept_h3(ep: quinn::Endpoint, ctx: Arc<ServeCtx>, policy: Policy) {
    let kx = policy.kx();
    while let Some(inc) = ep.accept().await {
        let ctx = ctx.clone();
        tokio::spawn(async move {
            let peer = inc.remote_address();
            let conn = match inc.await { Ok(c) => c, Err(e) => { log_refused(peer, "quic", kx, &format!("{e:?}")); return; } };
            let group = quic_conn_group(&conn, kx);
            log_handshake(peer, "HTTP/3", &group, &quic_cipher(kx), kx);
            let subject = conn.peer_identity().and_then(|a| a.downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>().ok()).and_then(|v| cert_subject(Some(&v)));
            let meta = Meta { peer, group, proto: "HTTP/3", subject };
            let mut h3c = match h3::server::Connection::new(h3_quinn::Connection::new(conn)).await { Ok(c) => c, Err(_) => return };
            while let Ok(Some(resolver)) = h3c.accept().await {
                let (ctx, meta) = (ctx.clone(), meta.clone());
                tokio::spawn(async move {
                    use bytes::Buf;
                    let Ok((req, mut stream)) = resolver.resolve_request().await else { return };
                    let mut body = Vec::new();
                    while let Ok(Some(mut chunk)) = stream.recv_data().await {
                        while chunk.has_remaining() { let c = chunk.chunk(); body.extend_from_slice(c); let n = c.len(); chunk.advance(n); }
                        if body.len() > MAX_H3_BODY { let _ = stream.send_response(Response::builder().status(413).body(()).unwrap()).await; let _ = stream.finish().await; return; }
                    }
                    let (parts, ()) = req.into_parts();
                    let Ok(resp) = handle_serve(Request::from_parts(parts, Full::new(Bytes::from(body))), ctx, meta).await;
                    let (parts, mut b) = resp.into_parts();
                    if stream.send_response(Response::from_parts(parts, ())).await.is_err() { return; }
                    while let Some(Ok(f)) = b.frame().await {
                        if let Ok(d) = f.into_data() { if !d.is_empty() && stream.send_data(d).await.is_err() { return; } }
                    }
                    let _ = stream.finish().await;
                });
            }
        });
    }
}

// =====================================================================================================
// connect
// =====================================================================================================
struct ConnectCtx { target: Target, connector: TlsConnector, h2_connector: TlsConnector, name: ServerName<'static>, policy: Policy, pool: H2Pool }

struct DialError { code: &'static str, msg: String }

/// PQ_REQUIRED only for the failures a classical-only server causes; certificate problems keep their own code.
fn classify(policy: Policy, text: &str) -> &'static str {
    if text.contains("UnknownIssuer") || text.contains("InvalidCertificate") || text.contains("BadCertificate") { "CERT_UNTRUSTED" }
    else if policy.requires_pq() && ["HandshakeFailure", "NoKxGroupsInCommon", "PeerIncompatible", "ProtocolVersion", "InsufficientSecurity"].iter().any(|k| text.contains(k)) { "PQ_REQUIRED" }
    else { "TLS_HANDSHAKE" }
}

async fn dial_tls(ctx: &ConnectCtx) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, String), DialError> { dial_tls_with(ctx, &ctx.connector).await }

async fn dial_tls_with(ctx: &ConnectCtx, connector: &TlsConnector) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, String), DialError> {
    let to = ctx.target.addr();
    let tcp = match tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(&to)).await {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => return Err(DialError { code: "CONNECT", msg: format!("cannot reach {to}: {e}") }),
        Err(_) => return Err(DialError { code: "TIMEOUT", msg: format!("connect to {to} timed out") }),
    };
    let peer = tcp.peer_addr().ok();
    let tls = match tokio::time::timeout(IO_TIMEOUT, connector.connect(ctx.name.clone(), tcp)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => { let text = tls_err_text(&e); return Err(DialError { code: classify(ctx.policy, &text), msg: text }); }
        Err(_) => return Err(DialError { code: "TIMEOUT", msg: "TLS handshake timed out".into() }),
    };
    let c = tls.get_ref().1;
    let group = c.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or("none".into());
    let cipher = c.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or("none".into());
    if ctx.policy.requires_pq() && !is_pq(&group) {
        return Err(DialError { code: "PQ_REQUIRED", msg: format!("server negotiated {group}, policy {} requires post-quantum key exchange", ctx.policy.name()) });
    }
    if let Some(p) = peer { log_handshake(p, "tls-client", &group, &cipher, ctx.policy.kx()); }
    Ok((tls, group))
}

fn refuse(ctx: &ConnectCtx, e: &DialError) {
    bump(format!("unicomm_connect_refused_total{{code=\"{}\",policy=\"{}\"}}", e.code, ctx.policy.name()));
    event(serde_json::json!({"ts": now_ms(), "event": "connect_refused", "code": e.code, "to": ctx.target.addr(), "policy": ctx.policy.name(), "error": e.msg}));
}

async fn handle_connect(mut req: Request<Incoming>, ctx: Arc<ConnectCtx>) -> Result<Resp, Infallible> {
    bump("unicomm_connect_requests_total{}".into());
    let upgrade = is_upgrade(req.headers());
    let on_client = if upgrade { Some(hyper::upgrade::on(&mut req)) } else { None };
    let (mut parts, body) = req.into_parts();
    strip_hop(&mut parts.headers, upgrade);
    strip_unicomm(&mut parts.headers);
    set(&mut parts.headers, "host", &ctx.target.authority());
    parts.uri = match rewrite_uri(&ctx.target.prefix, &parts.uri) { Ok(u) => u, Err(e) => return Ok(error_resp(StatusCode::BAD_REQUEST, "BAD_INPUT", &e.to_string())) };
    if is_grpc(&parts.headers) {
        // gRPC: h2 (ALPN) to the remote over the PQ policy, trailers and streaming preserved, one pooled connection.
        parts.headers.insert(header::TE, HeaderValue::from_static("trailers"));
        let auth = parts.headers.remove(header::HOST).and_then(|h| h.to_str().ok().map(str::to_string)).unwrap_or_else(|| ctx.target.authority());
        parts.version = Version::HTTP_2;
        parts.uri = match format!("https://{auth}{}", parts.uri.path_and_query().map(|p| p.as_str()).unwrap_or("/")).parse() { Ok(u) => u, Err(e) => return Ok(error_resp(StatusCode::BAD_REQUEST, "BAD_INPUT", &format!("{e}"))) };
        let cx = ctx.clone();
        let dial = || { let cx = cx.clone(); async move {
            let (tls, group) = dial_tls_with(&cx, &cx.h2_connector).await?;
            if tls.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) { return Err(DialError { code: "UPSTREAM", msg: "remote did not negotiate h2 (gRPC needs HTTP/2)".into() }); }
            Ok((h2_handshake(tls).await?, group))
        } };
        return Ok(match send_h2(&ctx.pool, dial, Request::from_parts(parts, up_body(body))).await {
            Ok((r, group)) => {
                let mut resp = finish(Ok(r), None, true);
                set(resp.headers_mut(), "x-unicomm-key-exchange", &group);
                set(resp.headers_mut(), "x-unicomm-pq", if is_pq(&group) { "true" } else { "false" });
                set(resp.headers_mut(), "x-unicomm-policy", ctx.policy.name());
                resp
            }
            Err(e) => { refuse(&ctx, &e); grpc_error(14, &e.msg) }
        });
    }
    parts.version = Version::HTTP_11;
    let (tls, group) = match dial_tls(&ctx).await {
        Ok(x) => x,
        Err(e) => { refuse(&ctx, &e); return Ok(error_resp(StatusCode::BAD_GATEWAY, e.code, &e.msg)); }
    };
    let r = exchange(tls, Request::from_parts(parts, body)).await;
    let mut resp = match r {
        // TLS 1.3: a server that rejects our (missing) client certificate only says so after the handshake, on first read.
        Err(e) => { let t = chain(&*e); let code = if t.contains("CertificateRequired") || t.contains("alert") || t.contains("Alert") { "TLS_HANDSHAKE" } else { "UPSTREAM" };
            let de = DialError { code, msg: t }; refuse(&ctx, &de); return Ok(error_resp(StatusCode::BAD_GATEWAY, code, &de.msg)); }
        Ok(r) => finish(Ok(r), on_client, false),
    };
    set(resp.headers_mut(), "x-unicomm-key-exchange", &group);
    set(resp.headers_mut(), "x-unicomm-pq", if is_pq(&group) { "true" } else { "false" });
    set(resp.headers_mut(), "x-unicomm-policy", ctx.policy.name());
    Ok(resp)
}

pub async fn connect(o: ConnectOpts) -> Result<()> {
    let kx = o.policy.kx();
    let target = Target::parse(&o.to, o.tcp)?;
    if !target.tls && !o.tcp { bail!("--to must be https://… (a plain http target would not be post-quantum); got {}", o.to); }
    let mut target = target; target.tls = true; // tcp mode: host:port, tls://host:port or https://host:port all mean TLS
    let alpn: &[&[u8]] = if o.tcp { &[] } else { &[b"http/1.1"] };
    let cfg = client_tls_auth(kx, o.cacert.as_deref(), o.cacert.is_none(), alpn, o.client.as_ref().map(|(c, k)| (c.as_str(), k.as_str())))?;
    let name = ServerName::try_from(o.server_name.clone().unwrap_or_else(|| target.host.clone())).map_err(|e| anyhow!("bad server name: {e}"))?;
    let h2_cfg = client_tls_auth(kx, o.cacert.as_deref(), o.cacert.is_none(), &[b"h2"], o.client.as_ref().map(|(c, k)| (c.as_str(), k.as_str())))?;
    let ctx = Arc::new(ConnectCtx { target: target.clone(), connector: TlsConnector::from(cfg), h2_connector: TlsConnector::from(h2_cfg), name, policy: o.policy, pool: H2Pool::new() });
    let l = TcpListener::bind(&o.listen).await.map_err(|e| anyhow!("bind {}: {e}", o.listen))?;
    let addr = l.local_addr()?;
    if !addr.ip().is_loopback() { eprintln!("[warn] {addr} is not loopback: anything that can reach this port can call the remote API with this client's identity"); }
    event(serde_json::json!({"ts": now_ms(), "event": "ready", "service": "unicomm-connect", "listen": addr.to_string(), "port": addr.port(),
        "to": target.addr(), "policy": o.policy.name(), "mtls": o.client.is_some(), "mode": if o.tcp { "tcp" } else { "http" }}));
    loop {
        let (tcp, _) = match l.accept().await { Ok(x) => x, Err(_) => { tokio::time::sleep(Duration::from_millis(50)).await; continue } };
        let (ctx, tcp_mode) = (ctx.clone(), o.tcp);
        tokio::spawn(async move {
            if tcp_mode {
                let mut tcp = tcp;
                match dial_tls(&ctx).await {
                    Ok((mut t, _)) => { let _ = tokio::io::copy_bidirectional(&mut tcp, &mut t).await; }
                    Err(e) => refuse(&ctx, &e),
                }
                return;
            }
            let svc = service_fn(move |req| handle_connect(req, ctx.clone()));
            // h1 plus h2c prior knowledge (a local gRPC client talks plain h2 to this listener)
            let _ = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new()).serve_connection_with_upgrades(TokioIo::new(tcp), svc).await;
        });
    }
}
