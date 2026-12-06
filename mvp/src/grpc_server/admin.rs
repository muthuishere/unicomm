//! Read-only admin endpoint (plain loopback, or PQ TLS): /health /methods /calls /config /connections, POST /reset.
use super::sim::Engine;
use super::*;
use http_body_util::{BodyExt, Full};
use serde_json::json;

/// Plain HTTP is allowed only on loopback; any other bind address (or --admin-tls) is served over TLS.
pub fn acceptor_for(addr: &str, tls: bool, lo: &ListenOpts, policy: Policy) -> Result<Option<TlsAcceptor>> {
    let sa: SocketAddr = addr.parse().map_err(|e| anyhow!("--admin {addr}: {e} (use ip:port)"))?;
    if !tls && sa.ip().is_loopback() { return Ok(None); }
    if let Some(d) = &lo.cert_dir { set_cert_dir(d); }
    let ck = lo.cert.as_ref().map(|(c, k)| (c.as_str(), k.as_str()));
    Ok(Some(TlsAcceptor::from(Arc::new(server_config_mtls(policy.kx(), &[b"http/1.1"], ck, None)?))))
}

fn reply(status: u16, v: serde_json::Value) -> Response<Full<Bytes>> {
    let mut r = Response::new(Full::new(Bytes::from(serde_json::to_vec_pretty(&v).unwrap_or_default())));
    *r.status_mut() = StatusCode::from_u16(status).unwrap();
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/json"));
    r
}

fn route(e: &Engine, m: &str, path: &str, q: &str, body: &Bytes) -> Response<Full<Bytes>> {
    let limit = q.split('&').find_map(|p| p.strip_prefix("limit=")).and_then(|v| v.parse::<usize>().ok()).unwrap_or(50);
    match (m, path) {
        ("GET", "/health") | ("GET", "") => reply(200, json!({"status": "ok", "services": e.service_count(), "methods": e.methods.len(), "uptime_ms": now_ms().saturating_sub(e.started_ms)})),
        ("GET", "/methods") => reply(200, e.methods_json()),
        ("GET", "/calls") => reply(200, e.calls_json(limit)),
        ("GET", "/config") => reply(200, e.config_json()),
        ("GET", "/connections") => reply(200, e.connections_json()),
        ("GET", "/tables") => reply(200, e.tables_json()),
        ("POST", "/verify") => match serde_json::from_slice::<serde_json::Value>(body).map_err(|x| x.to_string()).and_then(|v| e.verify(&v)) { Ok(v) => reply(200, v), Err(x) => reply(400, json!({"error": x})) },
        ("POST", "/reset") => { e.reset(); reply(200, json!({"reset": true})) }
        ("POST", "/reload") => match e.reload() { Ok(()) => reply(200, json!({"reloaded": true})), Err(x) => reply(400, json!({"error": x.to_string()})) },
        (_, "/health" | "/methods" | "/calls" | "/config" | "/connections" | "/tables" | "/verify" | "/reset" | "/reload") => reply(405, json!({"error": "method not allowed"})),
        _ => reply(404, json!({"error": "not found", "endpoints": ["GET /health", "GET /methods", "GET /calls?limit=N", "GET /config", "GET /connections", "GET /tables", "POST /verify", "POST /reset", "POST /reload"]})),
    }
}

async fn serve_conn<IO: AsyncRead + AsyncWrite + Unpin + Send + 'static>(io: IO, e: Arc<Engine>) {
    let svc = service_fn(move |req: Request<hyper::body::Incoming>| { let e = e.clone(); async move {
        let (p, body) = req.into_parts();
        let body = body.collect().await.map(|c| c.to_bytes()).unwrap_or_default();
        Ok::<_, Infallible>(route(&e, p.method.as_str(), p.uri.path().trim_end_matches('/'), p.uri.query().unwrap_or(""), &body)) } });
    let _ = hyper::server::conn::http1::Builder::new().serve_connection(TokioIo::new(io), svc).await;
}

pub async fn start(e: Arc<Engine>, addr: &str, tls: Option<TlsAcceptor>, stop: CancellationToken) -> Result<SocketAddr> {
    let l = TcpListener::bind(addr).await.map_err(|x| anyhow!("--admin bind {addr}: {x}"))?;
    let local = l.local_addr()?;
    event(json!({"ts": now_ms(), "event": "admin", "listen": local.to_string(), "tls": tls.is_some()}));
    tokio::spawn(async move {
        loop {
            let (tcp, _) = tokio::select! { _ = stop.cancelled() => break, r = l.accept() => match r { Ok(x) => x, Err(_) => continue } };
            let (e, tls) = (e.clone(), tls.clone());
            tokio::spawn(async move {
                match tls {
                    None => serve_conn(tcp, e).await,
                    Some(a) => if let Ok(Ok(t)) = tokio::time::timeout(Duration::from_secs(10), a.accept(tcp)).await { serve_conn(t, e).await },
                }
            });
        }
    });
    Ok(local)
}
