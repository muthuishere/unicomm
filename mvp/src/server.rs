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
use crate::{check as unicomm_check, webtools as unicomm_web};
use tokio_rustls::TlsAcceptor;

static CERT_DIR: std::sync::OnceLock<String> = std::sync::OnceLock::new();

// ---- public mode (--public): listen on all interfaces, serve a real certificate (--cert/--key) on every non-cnsa2
// listener, serve the browser dashboard (site.html) on "/" for Accept: text/html, no HSTS, and no /ui or /api routes
// (those dial local ports). Off by default: every default listener stays on loopback.
#[derive(Clone, Default)]
struct PublicCfg { cert: Option<(String, String)>, domains: Vec<String> }
static PUBLIC: std::sync::OnceLock<PublicCfg> = std::sync::OnceLock::new();
fn public() -> bool { PUBLIC.get().is_some() }
/// Listen addresses: loopback (v4 + v6) by default; one dual-stack [::] socket in public mode.
fn bind_addrs(port: u16) -> Vec<SocketAddr> {
    if public() { vec![SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, port))] }
    else { vec![SocketAddr::from(([127, 0, 0, 1], port)), SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port))] }
}
fn wants_html(h: &axum::http::HeaderMap) -> bool {
    public() && h.get(header::ACCEPT).and_then(|v| v.to_str().ok()).map_or(false, |a| a.contains("text/html"))
}
const SITE_HTML: &str = include_str!("site.html");
const PQ_HTML: &str = include_str!("pq.html");
const METHODOLOGY_HTML: &str = include_str!("methodology.html");
const OG_PNG: &[u8] = include_bytes!("og.png");
async fn og_png() -> axum::response::Response {
    ([(header::CONTENT_TYPE, "image/png"), (header::CACHE_CONTROL, "public, max-age=86400")], OG_PNG).into_response()
}
fn page_headers(c: &ConnInfo) -> [(header::HeaderName, String); 4] {
    [(header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()), (header::CACHE_CONTROL, "no-store".to_string()),
     (header::STRICT_TRANSPORT_SECURITY, if c.port != 0 && public() { "max-age=86400".to_string() } else { "max-age=0".to_string() }),
     (header::ALT_SVC, if c.port == 0 { "clear".to_string() } else { format!("h3=\":{}\"; ma=86400", c.port) })]
}
async fn methodology(Extension(c): Extension<ConnInfo>) -> axum::response::Response { (page_headers(&c), METHODOLOGY_HTML).into_response() }
// pq.<domain>/<host> is a shareable result link: same page, with the host in the title; the page runs the check itself.
async fn permalink(axum::extract::Path(d): axum::extract::Path<String>, h: axum::http::HeaderMap, uri: axum::http::Uri, Extension(c): Extension<ConnInfo>) -> axum::response::Response {
    let d = d.to_ascii_lowercase();
    let tld = d.rsplit('.').next().unwrap_or("");
    let ok = public() && is_pq_host(&h, &uri) && d.len() <= 253 && d.contains('.') && !d.starts_with('.') && !d.ends_with('.') && !d.contains("..")
        && d.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'.' || b == b'-')
        && !matches!(tld, "txt" | "ico" | "png" | "jpg" | "json" | "xml" | "html" | "js" | "css" | "map" | "svg" | "webmanifest" | "php" | "env" | "git" | "yml" | "yaml" | "zip" | "sql" | "bak");
    if !ok { return (axum::http::StatusCode::NOT_FOUND, "not found").into_response(); }
    let t = format!("{d} post-quantum check | UniComm");
    let page = PQ_HTML.replacen("<title>Is your site quantum-ready? | UniComm</title>", &format!("<title>{t}</title>"), 1)
        .replacen("<meta property=\"og:title\" content=\"Is your site quantum-ready?\">", &format!("<meta property=\"og:title\" content=\"{t}\">"), 1);
    (page_headers(&c), page).into_response()
}
// pq.<domain> serves the checker-first landing page; Host (h1) or :authority (h2/h3) decides.
fn is_pq_host(h: &axum::http::HeaderMap, u: &axum::http::Uri) -> bool {
    let host = h.get(header::HOST).and_then(|v| v.to_str().ok()).map(str::to_string).or_else(|| u.host().map(str::to_string)).unwrap_or_default();
    host.to_ascii_lowercase().starts_with("pq.")
}
static MEDIA_DIR: std::sync::OnceLock<String> = std::sync::OnceLock::new();
const MAX_XFER: u64 = 100 * 1024 * 1024; // cap for /download and /upload
// Big transfers (the only bandwidth-heavy writes/reads): 6 per minute per address and 4 in flight globally; excess is a jail strike.
static XFER_LIMIT: std::sync::LazyLock<crate::check::RateLimiter> = std::sync::LazyLock::new(|| crate::check::RateLimiter::new(6, std::time::Duration::from_secs(60)));
static XFER_SLOTS: std::sync::LazyLock<std::sync::Arc<tokio::sync::Semaphore>> = std::sync::LazyLock::new(|| std::sync::Arc::new(tokio::sync::Semaphore::new(4)));
fn xfer_admit(peer: &Option<Extension<PeerIp>>) -> Result<tokio::sync::OwnedSemaphorePermit, axum::response::Response> {
    let ip = peer.as_ref().map(|p| p.0.0).unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
    if !XFER_LIMIT.allow(ip) { jail_strike(ip, 2); return Err((axum::http::StatusCode::TOO_MANY_REQUESTS, [(header::RETRY_AFTER, "30")], "big transfers are limited to 6 per minute per address").into_response()); }
    XFER_SLOTS.clone().try_acquire_owned().map_err(|_| (axum::http::StatusCode::SERVICE_UNAVAILABLE, [(header::RETRY_AFTER, "5")], "4 big transfers are already running; try again in a few seconds").into_response())
}

// ---- streaming and media routes (every listener, every protocol incl. HTTP/3) ----
fn conn_json(c: &ConnInfo) -> serde_json::Value {
    serde_json::json!({"protocol": c.proto, "key_exchange": c.group, "cipher": c.cipher, "policy": c.profile, "post_quantum": c.pq})
}
fn stream_headers(ct: &str) -> [(header::HeaderName, String); 4] {
    [(header::CONTENT_TYPE, ct.to_string()), (header::CACHE_CONTROL, "no-store".into()),
     (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*".into()), (header::HeaderName::from_static("x-accel-buffering"), "no".into())]
}
/// Server-Sent Events: 20 events, one per second, each naming the transport and key exchange it travels on.
async fn sse(Extension(c): Extension<ConnInfo>) -> impl IntoResponse {
    let info = conn_json(&c);
    let s = futures_util::stream::unfold(0u32, move |n| { let info = info.clone(); async move {
        if n >= 20 { return None; }
        if n > 0 { tokio::time::sleep(std::time::Duration::from_secs(1)).await; }
        let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0);
        let mut v = info; v["n"] = n.into(); v["ts"] = ts.into();
        Some((Ok::<_, std::convert::Infallible>(Bytes::from(format!("id: {n}
event: tick
data: {v}

"))), n + 1))
    }});
    (stream_headers("text/event-stream"), axum::body::Body::from_stream(s))
}
/// Chunked / streamed NDJSON: 10 lines, 300 ms apart.
async fn chunked(Extension(c): Extension<ConnInfo>) -> impl IntoResponse {
    let info = conn_json(&c);
    let s = futures_util::stream::unfold(0u32, move |n| { let info = info.clone(); async move {
        if n >= 10 { return None; }
        if n > 0 { tokio::time::sleep(std::time::Duration::from_millis(300)).await; }
        let mut v = info; v["chunk"] = n.into();
        Some((Ok::<_, std::convert::Infallible>(Bytes::from(format!("{v}
"))), n + 1))
    }});
    (stream_headers("application/x-ndjson"), axum::body::Body::from_stream(s)).into_response()
}
static ZEROS: [u8; 65536] = [0; 65536];
async fn download(axum::extract::Query(q): axum::extract::Query<std::collections::HashMap<String, String>>, peer: Option<Extension<PeerIp>>) -> axum::response::Response {
    let permit = match xfer_admit(&peer) { Ok(p) => p, Err(r) => return r };
    let total = q.get("bytes").and_then(|b| b.parse::<u64>().ok()).unwrap_or(10 * 1024 * 1024).min(MAX_XFER);
    let s = futures_util::stream::unfold((total, permit), |(left, permit)| async move {
        if left == 0 { return None; }
        let n = left.min(ZEROS.len() as u64);
        Some((Ok::<_, std::convert::Infallible>(Bytes::from_static(&ZEROS[..n as usize])), (left - n, permit)))
    });
    let mut h = stream_headers("application/octet-stream").to_vec();
    h.push((header::CONTENT_LENGTH, total.to_string()));
    (axum::http::HeaderMap::from_iter(h.into_iter().map(|(k, v)| (k, HeaderValue::from_str(&v).unwrap()))), axum::body::Body::from_stream(s)).into_response()
}
async fn upload(Extension(c): Extension<ConnInfo>, peer: Option<Extension<PeerIp>>, body: axum::body::Body) -> axum::response::Response {
    use futures_util::StreamExt;
    let _permit = match xfer_admit(&peer) { Ok(p) => p, Err(r) => return r };
    let t = std::time::Instant::now();
    let (mut n, mut s) = (0u64, body.into_data_stream());
    while let Some(Ok(chunk)) = s.next().await { n += chunk.len() as u64; if n > MAX_XFER { break; } }
    let mut v = conn_json(&c); v["bytes"] = n.into(); v["ms"] = (t.elapsed().as_millis() as u64).into();
    (stream_headers("application/json"), v.to_string()).into_response()
}
/// Media files from --media-dir with HTTP Range (video seek, progressive download, HLS segments).
async fn media(axum::extract::Path(name): axum::extract::Path<String>, h: axum::http::HeaderMap) -> axum::response::Response {
    use axum::http::StatusCode;
    let ok_name = !name.starts_with('.') && name.chars().all(|ch| ch.is_ascii_alphanumeric() || "._-".contains(ch));
    let Some(dir) = MEDIA_DIR.get().filter(|_| ok_name) else { return StatusCode::NOT_FOUND.into_response() };
    let Ok(data) = tokio::fs::read(format!("{dir}/{name}")).await else { return StatusCode::NOT_FOUND.into_response() };
    let ct = match name.rsplit('.').next().unwrap_or("") { "mp4" => "video/mp4", "webm" => "video/webm", "m3u8" => "application/vnd.apple.mpegurl", "ts" => "video/mp2t", "mp3" => "audio/mpeg", "vtt" => "text/vtt", _ => "application/octet-stream" };
    let len = data.len() as u64;
    let range = h.get(header::RANGE).and_then(|v| v.to_str().ok()).and_then(|r| r.strip_prefix("bytes="))
        .and_then(|r| { let (a, b) = r.split_once('-')?; let (a, b): (u64, u64) = if a.is_empty() { let n: u64 = b.parse().ok()?; (len.saturating_sub(n), len - 1) } else { (a.parse().ok()?, if b.is_empty() { len - 1 } else { b.parse::<u64>().ok()?.min(len - 1) }) }; (a <= b && b < len).then_some((a, b)) });
    let base = [(header::CONTENT_TYPE, ct.to_string()), (header::ACCEPT_RANGES, "bytes".to_string()), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*".to_string()), (header::CACHE_CONTROL, "public, max-age=300".to_string())];
    match range {
        Some((a, b)) => (StatusCode::PARTIAL_CONTENT, base, [(header::CONTENT_RANGE, format!("bytes {a}-{b}/{len}"))], data[a as usize..=b as usize].to_vec()).into_response(),
        None => (base, data).into_response(),
    }
}
// ---- rooms: a WebSocket fan-out hub for live chat and WebRTC signaling (/room/{name}) ----
static ROOMS: std::sync::Mutex<std::collections::BTreeMap<String, tokio::sync::broadcast::Sender<(u64, String)>>> = std::sync::Mutex::new(std::collections::BTreeMap::new());
static NEXT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static ROOM_IP: std::sync::LazyLock<crate::check::RateLimiter> = std::sync::LazyLock::new(|| crate::check::RateLimiter::new(20, std::time::Duration::from_secs(60)));
async fn room(axum::extract::Path(name): axum::extract::Path<String>, up: WebSocketUpgrade, peer: Option<Extension<PeerIp>>, Extension(c): Extension<ConnInfo>) -> axum::response::Response {
    let pip = peer.map(|p| p.0.0);
    if let Some(ip) = pip { if !ROOM_IP.allow(ip) { jail_strike(ip, 2); return (axum::http::StatusCode::TOO_MANY_REQUESTS, "too many room connections from this address (20 per minute)").into_response(); } }
    let ok = !name.is_empty() && name.len() <= 40 && name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_');
    if !ok { return axum::http::StatusCode::BAD_REQUEST.into_response(); }
    let tx = { let mut m = ROOMS.lock().unwrap(); if m.len() > 500 { m.retain(|_, t| t.receiver_count() > 0); }
               m.entry(name).or_insert_with(|| tokio::sync::broadcast::channel(64).0).clone() };
    if tx.receiver_count() >= 50 { return (axum::http::StatusCode::SERVICE_UNAVAILABLE, "room full").into_response(); }
    up.max_message_size(64 * 1024).on_upgrade(move |mut s: WebSocket| async move {
        let id = NEXT_ID.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut rx = tx.subscribe();
        let hello = serde_json::json!({"type": "welcome", "id": id, "peers": tx.receiver_count() - 1, "key_exchange": c.group, "post_quantum": c.pq, "protocol": "WebSocket over TLS"});
        if s.send(Message::Text(hello.to_string().into())).await.is_err() { return; }
        let _ = tx.send((id, serde_json::json!({"type": "join", "from": id, "key_exchange": c.group, "post_quantum": c.pq}).to_string()));
        // every room connection closes by itself after 5 minutes (public demo; keeps rooms and sockets from piling up)
        let deadline = tokio::time::sleep(std::time::Duration::from_secs(300));
        tokio::pin!(deadline);
        let (mut msg_t, mut msg_n) = (std::time::Instant::now(), 0u32);
        loop {
            tokio::select! {
                _ = &mut deadline => { let _ = s.send(Message::Text(serde_json::json!({"type": "expired", "reason": "rooms close after 5 minutes"}).to_string().into())).await; break }
                m = s.recv() => match m {
                    Some(Ok(Message::Text(t))) => {
                        // at most 30 messages per 10 s per connection; more closes the socket and is a jail strike
                        if msg_t.elapsed() > std::time::Duration::from_secs(10) { msg_t = std::time::Instant::now(); msg_n = 0; }
                        msg_n += 1;
                        if msg_n > 30 { if let Some(ip) = pip { jail_strike(ip, 3); } break; }
                        // stamp the sender; the payload stays the client's JSON
                        let v = serde_json::from_str::<serde_json::Value>(&t).unwrap_or(serde_json::json!({"type": "text", "text": t.to_string()}));
                        let _ = tx.send((id, serde_json::json!({"from": id, "key_exchange": c.group, "post_quantum": c.pq, "msg": v}).to_string()));
                    }
                    Some(Ok(_)) => {}
                    _ => break,
                },
                r = rx.recv() => match r {
                    Ok((from, t)) if from != id => { if s.send(Message::Text(t.into())).await.is_err() { break; } }
                    Ok(_) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(_) => break,
                },
            }
        }
        let _ = tx.send((id, serde_json::json!({"type": "leave", "from": id}).to_string()));
    })
}
static SITE_PORTS: std::sync::OnceLock<(u16, u16)> = std::sync::OnceLock::new();
async fn site_info() -> impl IntoResponse {
    let (https, http) = SITE_PORTS.get().copied().unwrap_or((DEFAULT_PORT, HTTP_PORT));
    (stream_headers("application/json"), serde_json::json!({"https_port": https, "http_port": http, "pq_required_port": PQ_REQUIRED_PORT, "classical_port": CLASSIC_PORT, "cnsa2_port": CNSA2_PORT, "media": MEDIA_DIR.get().is_some()}).to_string())
}
// ---- /playground: post-quantum primitives demo (pqc.rs). No WebAssembly build is available (aws-lc does not build for
// wasm32), so every operation runs on THIS server on plaintext the visitor sends over TLS. There is no endpoint that accepts a private
// key and none that generates one for the visitor. The server's own demo keys are random, live in memory only and change at every restart.
const PLAYGROUND_HTML: &str = include_str!("playground.html");
const PG_SIGN_PREFIX: &[u8] = b"unicomm-playground-demo-signature-not-an-endorsement\0";
const PG_MAX_TEXT: usize = 16 * 1024;
struct PgKeys { box_pk: Vec<u8>, box_sk: zeroize::Zeroizing<Vec<u8>>, sig_pk: Vec<u8>, sig_sk: zeroize::Zeroizing<Vec<u8>>, started: u64 }
fn pg_keys() -> &'static PgKeys {
    static K: std::sync::OnceLock<PgKeys> = std::sync::OnceLock::new();
    K.get_or_init(|| {
        let b = pqc::box_keygen(pqc::BoxAlg::MlKem1024X25519).expect("demo box key");
        let s = pqc::dsa_keygen(pqc::SigAlg::MlDsa87).expect("demo signing key");
        let started = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        PgKeys { box_pk: b.public, box_sk: b.private, sig_pk: s.public, sig_sk: s.private, started }
    })
}
/// At most 20 playground calls per second for the whole server.
fn pg_allow() -> bool {
    static W: std::sync::Mutex<Option<(std::time::Instant, u32)>> = std::sync::Mutex::new(None);
    let mut w = W.lock().unwrap_or_else(|e| e.into_inner());
    let now = std::time::Instant::now();
    match *w { Some((t, n)) if now.duration_since(t) < std::time::Duration::from_secs(1) => { if n >= 20 { return false; } *w = Some((t, n + 1)); } _ => *w = Some((now, 1)) }
    true
}
fn pg_b64(v: &serde_json::Value, k: &str) -> Result<Option<Vec<u8>>, pqc::PqcError> {
    use base64::Engine;
    match v.get(k) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) if s.len() <= 4 * PG_MAX_TEXT => base64::engine::general_purpose::STANDARD.decode(s.trim()).map(Some).map_err(|_| pqc::PqcError::bad(format!("\"{k}\" is not valid base64"), "standard base64 with padding")),
        Some(_) => Err(pqc::PqcError::bad(format!("\"{k}\" must be a base64 string (max {} bytes)", 4 * PG_MAX_TEXT), "")),
    }
}
fn pg_text(v: &serde_json::Value, k: &str) -> Result<Option<Vec<u8>>, pqc::PqcError> {
    match v.get(k) {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) if s.len() <= PG_MAX_TEXT => Ok(Some(s.as_bytes().to_vec())),
        Some(_) => Err(pqc::PqcError::bad(format!("\"{k}\" must be text of at most {PG_MAX_TEXT} bytes"), "")),
    }
}
fn pg_run(op: &str, v: &serde_json::Value) -> Result<serde_json::Value, pqc::PqcError> {
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let k = pg_keys();
    match op {
        "encrypt" => {
            let pt = pg_text(v, "plaintext")?.ok_or_else(|| pqc::PqcError::bad("\"plaintext\" is required", ""))?;
            let (pk, whose) = match pg_b64(v, "public_key")? { Some(p) => (p, "the public key you supplied"), None => (k.box_pk.clone(), "this server's demo public key") };
            let alg = if pk.len() == pqc::BoxAlg::MlKem1024.public_key_len() { pqc::BoxAlg::MlKem1024 } else { pqc::BoxAlg::MlKem1024X25519 };
            let sealed = pqc::box_encrypt(alg, &pk, &pt, &pg_text(v, "aad")?.unwrap_or_default())?;
            Ok(serde_json::json!({"ok": true, "alg": alg.name(), "to": whose, "sealed": b64(&sealed), "sealed_bytes": sealed.len(), "plaintext_bytes": pt.len()}))
        }
        "decrypt" => {
            let sealed = pg_b64(v, "sealed")?.ok_or_else(|| pqc::PqcError::bad("\"sealed\" is required", ""))?;
            let pt = pqc::box_decrypt(&k.box_sk, &sealed, &pg_text(v, "aad")?.unwrap_or_default())?;
            Ok(serde_json::json!({"ok": true, "plaintext": String::from_utf8_lossy(&pt), "utf8": std::str::from_utf8(&pt).is_ok(), "plaintext_b64": b64(&pt)}))
        }
        "sign" => {
            let m = pg_text(v, "message")?.ok_or_else(|| pqc::PqcError::bad("\"message\" is required", ""))?;
            if m.len() > 4096 { return Err(pqc::PqcError::bad("message is limited to 4096 bytes in the demo", "")); }
            let signed = [PG_SIGN_PREFIX, &m].concat();
            let sig = pqc::dsa_sign(pqc::SigAlg::MlDsa87, &k.sig_sk, &signed)?;
            Ok(serde_json::json!({"ok": true, "alg": "ml-dsa-87", "public_key": b64(&k.sig_pk), "signature": b64(&sig), "signed_message_b64": b64(&signed),
                "note": "the server signs a fixed demo prefix plus your text, so this signature can never be mistaken for an endorsement"}))
        }
        "verify" => {
            let alg = pqc::SigAlg::parse(v.get("alg").and_then(|a| a.as_str()).unwrap_or("ml-dsa-87"))?;
            let pk = pg_b64(v, "public_key")?.unwrap_or_else(|| k.sig_pk.clone());
            let msg = match pg_b64(v, "message_b64")? { Some(m) => m, None => pg_text(v, "message")?.ok_or_else(|| pqc::PqcError::bad("\"message\" or \"message_b64\" is required", ""))? };
            let sig = pg_b64(v, "signature")?.ok_or_else(|| pqc::PqcError::bad("\"signature\" is required", ""))?;
            Ok(serde_json::json!({"ok": true, "alg": alg.name(), "valid": pqc::dsa_verify(alg, &pk, &msg, &sig)?}))
        }
        o => Err(pqc::PqcError::bad(format!("unknown playground operation {o:?}"), "encrypt, decrypt, sign, verify")),
    }
}
fn pg_headers() -> [(header::HeaderName, &'static str); 3] {
    [(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store"), (header::HeaderName::from_static("x-content-type-options"), "nosniff")]
}
async fn playground() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "text/html; charset=utf-8"), (header::CACHE_CONTROL, "no-cache"),
      (header::HeaderName::from_static("x-content-type-options"), "nosniff"),
      (header::HeaderName::from_static("content-security-policy"), "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'")], PLAYGROUND_HTML)
}
async fn pg_info() -> impl IntoResponse {
    use base64::Engine;
    let k = pg_keys();
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    (pg_headers(), serde_json::json!({"demo": true, "prototype": true, "audited": false, "wasm": false, "started_unix": k.started,
        "note": "demo keys are random, kept in memory only and replaced at every restart; the server never accepts or generates private keys for visitors",
        "box": {"alg": "ml-kem-1024+x25519", "public_key": b64(&k.box_pk), "public_key_bytes": k.box_pk.len()},
        "signature": {"alg": "ml-dsa-87", "public_key": b64(&k.sig_pk), "public_key_bytes": k.sig_pk.len(), "signed_prefix": String::from_utf8_lossy(&PG_SIGN_PREFIX[..PG_SIGN_PREFIX.len() - 1])},
        "limits": {"text_bytes": PG_MAX_TEXT, "sign_bytes": 4096, "calls_per_second": 20}}).to_string())
}
static PG_IP: std::sync::LazyLock<crate::check::RateLimiter> = std::sync::LazyLock::new(|| crate::check::RateLimiter::new(60, std::time::Duration::from_secs(60)));
async fn pg_op(axum::extract::Path(op): axum::extract::Path<String>, peer: Option<Extension<PeerIp>>, body: Bytes) -> axum::response::Response {
    use axum::http::StatusCode;
    if let Some(Extension(PeerIp(ip))) = peer { if !PG_IP.allow(ip) { jail_strike(ip, 2); return (StatusCode::TOO_MANY_REQUESTS, pg_headers(), serde_json::json!({"ok": false, "error_code": "RATE_LIMIT", "error": "playground is limited to 60 calls per minute per address"}).to_string()).into_response(); } }
    let reply = |code: StatusCode, v: serde_json::Value| (code, pg_headers(), v.to_string()).into_response();
    if !pg_allow() { return reply(StatusCode::TOO_MANY_REQUESTS, serde_json::json!({"ok": false, "error_code": "RATE_LIMIT", "error": "playground is limited to 20 calls per second", "hint": "wait a second"})); }
    let v: serde_json::Value = match serde_json::from_slice(&body) { Ok(v) => v, Err(e) => return reply(StatusCode::BAD_REQUEST, pqc::PqcError::bad(format!("body is not valid JSON: {e}"), "").to_json()) };
    match std::panic::catch_unwind(|| pg_run(&op, &v)) {
        Ok(Ok(r)) => reply(StatusCode::OK, r),
        Ok(Err(e)) => reply(if e.code == "AUTH_FAILED" { StatusCode::UNPROCESSABLE_ENTITY } else { StatusCode::BAD_REQUEST }, e.to_json()),
        Err(_) => reply(StatusCode::INTERNAL_SERVER_ERROR, serde_json::json!({"ok": false, "error_code": "CRYPTO", "error": "internal error"})),
    }
}
fn playground_routes(r: Router) -> Router {
    r.route("/playground", get(playground)).route("/playground/api/info", get(pg_info))
        .route("/playground/api/{op}", axum::routing::post(pg_op).layer(axum::extract::DefaultBodyLimit::max(96 * 1024)))
}
fn app_router() -> Router {
    let r = Router::new().route("/", get(index)).route("/ws", get(ws))
        .route("/sse", get(sse)).route("/stream", get(chunked)).route("/download", get(download))
        .route("/upload", axum::routing::post(upload)).route("/media/{name}", get(media)).route("/metrics", get(metrics))
        .route("/room/{name}", get(room)).route("/site.json", get(site_info));
    let r = playground_routes(r);
    let r = if public() { r.route("/ca.pem", get(ca_pem)).route("/api/check", get(web_check)).route("/api/badge", get(web_badge)).route("/api/badge.json", get(web_badge_json)).route("/methodology", get(methodology)).route("/og.png", get(og_png)).route("/{domain}", get(permalink)).route("/api/request", axum::routing::post(web_request)).route("/api/cbom", get(web_cbom)).route("/api/compare", get(web_compare)) }
    else { r.route("/ui", get(ui)).route("/api/cases", get(api_cases)).route("/api/run/{id}", get(api_run)).route("/api/custom", get(api_custom)) };
    if public() { r.layer(axum::middleware::from_fn(jail_gate)) } else { r }
}
// ---- jail (public mode): repeat abusers get 401 for a while. In memory only; counts strikes per IP, never stores anything else. ----
// Strikes: 429 from a tool route = 2, 404 or a refused (400) tool request = 1. 10 strikes in 10 minutes = banned 30 minutes
// (401, Retry-After). Loopback is never jailed. Table is capped so a flood of addresses cannot grow it without bound.
struct JailEntry { since: std::time::Instant, strikes: u32, banned_until: Option<std::time::Instant> }
static JAIL: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, JailEntry>>> = std::sync::LazyLock::new(Default::default);
const JAIL_WINDOW: std::time::Duration = std::time::Duration::from_secs(600);
const JAIL_BAN: std::time::Duration = std::time::Duration::from_secs(1800);
const JAIL_LIMIT: u32 = 10;
fn jail_strike(ip: std::net::IpAddr, weight: u32) {
    if ip.is_loopback() { return; }
    let now = std::time::Instant::now();
    let Ok(mut m) = JAIL.lock() else { return };
    if m.len() > 20_000 { m.retain(|_, e| e.banned_until.is_some_and(|u| u > now) || now.duration_since(e.since) < JAIL_WINDOW); if m.len() > 20_000 { return; } }
    let e = m.entry(ip).or_insert(JailEntry { since: now, strikes: 0, banned_until: None });
    if now.duration_since(e.since) >= JAIL_WINDOW { e.since = now; e.strikes = 0; }
    e.strikes += weight;
    if e.strikes >= JAIL_LIMIT && e.banned_until.is_none_or(|u| u <= now) { e.banned_until = Some(now + JAIL_BAN); e.strikes = 0; bump("jail_bans".to_string()); println!("{}", serde_json::json!({"event": "jail_ban", "peer": ip.to_string(), "seconds": JAIL_BAN.as_secs()})); }
}
fn jail_left(ip: std::net::IpAddr) -> Option<u64> {
    let now = std::time::Instant::now();
    let m = JAIL.lock().ok()?;
    m.get(&ip).and_then(|e| e.banned_until).and_then(|u| u.checked_duration_since(now)).map(|d| d.as_secs() + 1)
}
async fn jail_gate(peer: Option<Extension<PeerIp>>, req: axum::extract::Request, next: axum::middleware::Next) -> axum::response::Response {
    let ip = peer.map(|p| p.0.0);
    if let Some(ip) = ip {
        if let Some(left) = jail_left(ip) {
            bump("jail_refused".to_string());
            let mut r = web_err(http::StatusCode::UNAUTHORIZED, "JAILED", "too many bad requests from this address; try again later");
            if let Ok(v) = left.to_string().parse() { r.headers_mut().insert(header::RETRY_AFTER, v); }
            return r;
        }
    }
    let is_api = req.uri().path().starts_with("/api/");
    let resp = next.run(req).await;
    if let Some(ip) = ip {
        match resp.status() {
            http::StatusCode::NOT_FOUND => jail_strike(ip, 1),
            http::StatusCode::BAD_REQUEST if is_api => jail_strike(ip, 1),
            _ => {}
        }
    }
    resp
}
// ---- public web tools (public mode only): check, request, cbom, compare. SSRF guard = check::Guard::Strict. ----
static WEB_LIMIT: std::sync::OnceLock<unicomm_check::RateLimiter> = std::sync::OnceLock::new();
static WEB_SLOTS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(3); // at most 3 tool runs at once, globally
const WEB_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
fn web_json(status: http::StatusCode, v: serde_json::Value) -> axum::response::Response {
    (status, [(header::CONTENT_TYPE, "application/json"), (header::CACHE_CONTROL, "no-store"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], v.to_string()).into_response()
}
fn web_err(status: http::StatusCode, code: &str, msg: &str) -> axum::response::Response { web_json(status, serde_json::json!({"ok": false, "error_code": code, "error": msg})) }
/// Per-IP rate limit (20/min across all tool routes; a compare run is one request but opens five connections), then the global slot.
fn web_admit(peer: Option<Extension<PeerIp>>) -> Result<tokio::sync::SemaphorePermit<'static>, axum::response::Response> {
    let ip = peer.map(|p| p.0.0).unwrap_or(std::net::IpAddr::from([0, 0, 0, 0]));
    if !WEB_LIMIT.get_or_init(|| unicomm_check::RateLimiter::new(20, std::time::Duration::from_secs(60))).allow(ip) {
        jail_strike(ip, 2);
        return Err(web_err(http::StatusCode::TOO_MANY_REQUESTS, "RATE_LIMITED", "too many requests from this address (20 per minute)"));
    }
    WEB_SLOTS.try_acquire().map_err(|_| web_err(http::StatusCode::SERVICE_UNAVAILABLE, "BUSY", "3 checks are already running; try again in a few seconds"))
}
fn refused(e: anyhow::Error) -> axum::response::Response { web_err(http::StatusCode::BAD_REQUEST, "REFUSED", &format!("{e:#}")) }
type Q = axum::extract::Query<std::collections::HashMap<String, String>>;
fn q_url(q: &Q) -> Result<String, axum::response::Response> {
    match q.get("url") { Some(u) if u.len() <= 2048 => Ok(u.clone()), Some(_) => Err(web_err(http::StatusCode::BAD_REQUEST, "BAD_REQUEST", "url too long")), None => Err(web_err(http::StatusCode::BAD_REQUEST, "BAD_REQUEST", "missing url=")) }
}
async fn web_check(axum::extract::Query(q): Q, peer: Option<Extension<PeerIp>>) -> axum::response::Response {
    let url = match q_url(&axum::extract::Query(q.clone())) { Ok(u) => u, Err(r) => return r };
    let policy = match q.get("policy").map(|p| Policy::parse(p)) { None => Policy::Hybrid, Some(Some(p @ (Policy::Hybrid | Policy::PqRequired))) => p, Some(_) => return web_err(http::StatusCode::BAD_REQUEST, "BAD_REQUEST", "policy must be hybrid or pq-required") };
    let _permit = match web_admit(peer) { Ok(p) => p, Err(r) => return r };
    let o = unicomm_check::Opts { policy, ws_path: q.get("ws").cloned(), timeout: WEB_TIMEOUT, guard: unicomm_check::Guard::Strict };
    match unicomm_check::check_url(&url, &o).await { Ok(r) => web_json(http::StatusCode::OK, r.json()), Err(e) => refused(e) }
}
// Badge: cached 10 min per target (bounded). A cache hit costs nothing, so it skips the limiter and the slot (README embeds
// arrive through a few proxy IPs); a miss runs one check behind the same limiter, slot, guard and timeout as /api/check.
static BADGE_CACHE: std::sync::LazyLock<unicomm_check::BadgeCache> = std::sync::LazyLock::new(|| unicomm_check::BadgeCache::new(std::time::Duration::from_secs(600), 512));
async fn badge_resp(q: Q, peer: Option<Extension<PeerIp>>, shields: bool) -> axum::response::Response {
    let fail = |st: http::StatusCode, msg: &str| -> axum::response::Response {
        if shields { return web_json(st, serde_json::json!({"schemaVersion": 1, "label": "post-quantum", "message": msg, "color": "lightgrey", "isError": true})); }
        (st, [(header::CONTENT_TYPE, "image/svg+xml"), (header::CACHE_CONTROL, "no-store"), (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], unicomm_check::badge_error_svg(msg)).into_response()
    };
    let target = match q.get("target") { Some(t) if t.len() <= 300 => t.clone(), _ => return fail(http::StatusCode::BAD_REQUEST, "bad target") };
    let key = match unicomm_check::badge_key(&target) { Ok(k) => k, Err(_) => return fail(http::StatusCode::BAD_REQUEST, "bad target") };
    let v = match BADGE_CACHE.get(&key) {
        Some(v) => v,
        None => {
            let _permit = match web_admit(peer) { Ok(p) => p, Err(r) => return if r.status() == http::StatusCode::TOO_MANY_REQUESTS { fail(r.status(), "rate limited") } else { fail(http::StatusCode::SERVICE_UNAVAILABLE, "busy") } };
            let o = unicomm_check::Opts { timeout: WEB_TIMEOUT, guard: unicomm_check::Guard::Strict, ..Default::default() };
            match unicomm_check::badge_value(&target, &o, &BADGE_CACHE).await { Ok(v) => v, Err(_) => return fail(http::StatusCode::BAD_REQUEST, "refused") }
        }
    };
    let cc = (header::CACHE_CONTROL, "public, max-age=600");
    if shields { return (http::StatusCode::OK, [(header::CONTENT_TYPE, "application/json"), cc, (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], v.shields_json().to_string()).into_response(); }
    (http::StatusCode::OK, [(header::CONTENT_TYPE, "image/svg+xml"), cc, (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*")], v.svg()).into_response()
}
async fn web_badge(axum::extract::Query(q): Q, peer: Option<Extension<PeerIp>>) -> axum::response::Response { badge_resp(axum::extract::Query(q), peer, false).await }
async fn web_badge_json(axum::extract::Query(q): Q, peer: Option<Extension<PeerIp>>) -> axum::response::Response { badge_resp(axum::extract::Query(q), peer, true).await }
async fn web_request(peer: Option<Extension<PeerIp>>, body: String) -> axum::response::Response {
    if body.len() > 128 * 1024 { return web_err(http::StatusCode::PAYLOAD_TOO_LARGE, "BAD_REQUEST", "request body too large"); }
    let spec = match serde_json::from_str::<serde_json::Value>(&body).map_err(anyhow::Error::from).and_then(|v| unicomm_web::parse_spec(&v)) { Ok(s) => s, Err(e) => return web_err(http::StatusCode::BAD_REQUEST, "BAD_REQUEST", &format!("{e:#}")) };
    let _permit = match web_admit(peer) { Ok(p) => p, Err(r) => return r };
    match unicomm_web::request(&spec, unicomm_check::Guard::Strict, WEB_TIMEOUT).await { Ok(v) => web_json(http::StatusCode::OK, v), Err(e) => refused(e) }
}
async fn web_cbom(axum::extract::Query(q): Q, peer: Option<Extension<PeerIp>>) -> axum::response::Response {
    let url = match q_url(&axum::extract::Query(q)) { Ok(u) => u, Err(r) => return r };
    let _permit = match web_admit(peer) { Ok(p) => p, Err(r) => return r };
    match unicomm_web::cbom_endpoint(&url, unicomm_check::Guard::Strict, WEB_TIMEOUT).await { Ok(v) => web_json(http::StatusCode::OK, v), Err(e) => refused(e) }
}
async fn web_compare(axum::extract::Query(q): Q, peer: Option<Extension<PeerIp>>) -> axum::response::Response {
    let url = match q_url(&axum::extract::Query(q)) { Ok(u) => u, Err(r) => return r };
    let _permit = match web_admit(peer) { Ok(p) => p, Err(r) => return r };
    match unicomm_web::compare(&url, unicomm_check::Guard::Strict, WEB_TIMEOUT).await { Ok(v) => web_json(http::StatusCode::OK, v), Err(e) => refused(e) }
}
async fn ca_pem() -> impl IntoResponse {
    ([(header::CONTENT_TYPE, "application/x-pem-file")], std::fs::read_to_string(cert_path("ca.pem")).unwrap_or_default())
}
/// Directory holding cert.pem / key.pem / ca.pem (default ./certs). Set once, before starting.
pub fn set_cert_dir(d: &str) { let _ = CERT_DIR.set(d.to_string()); }
pub fn cert_dir() -> String { CERT_DIR.get().cloned().unwrap_or_else(|| "certs".into()) }
fn cert_path(f: &str) -> String { format!("{}/{f}", cert_dir()) }

#[derive(Clone, Copy)]
struct PeerIp(std::net::IpAddr);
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
        let mut names: Vec<String> = vec!["localhost".into(), "127.0.0.1".into(), "::1".into()];
        names.extend(PUBLIC.get().map(|p| p.domains.clone()).unwrap_or_default());
        let mut leaf = CertificateParams::new(names)?;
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

pub(crate) fn bump(key: String) { if let Ok(mut m) = METRICS.lock() { *m.entry(key).or_insert(0) += 1; } }

pub(crate) fn log_handshake(peer: SocketAddr, proto: &str, group: &str, cipher: &str, kx: Kx) {
    let ts = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
    println!("{}", serde_json::json!({"ts": ts as u64, "event": "handshake", "peer": peer.to_string(), "proto": proto, "group": group, "cipher": cipher, "policy": profile_label(kx), "profile": profile_label(kx), "post_quantum": is_pq(group)}));
    bump(format!("unicomm_handshakes_total{{group=\"{}\",cipher=\"{}\",proto=\"{}\",policy=\"{}\",pq=\"{}\"}}", esc(group), esc(cipher), esc(proto), profile_label(kx), is_pq(group)));
}

pub(crate) fn log_refused(peer: SocketAddr, proto: &str, kx: Kx, err: &str) {
    let reason = if err.contains("NoCertificatesPresented") || err.contains("CertificateRequired") || err.contains("client certificate") { "client_cert_required" }
        else if err.contains("NoKxGroupsInCommon") || err.contains("no_pq_group") { "no_shared_group" }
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

fn server_config(kx: Kx, alpn: &[&[u8]]) -> Result<rustls::ServerConfig> {
    let real = PUBLIC.get().and_then(|p| p.cert.clone()).filter(|_| kx != Kx::Cnsa2);
    server_config_with(kx, alpn, real.as_ref().map(|(c, k)| (c.as_str(), k.as_str())))
}

/// The one TLS server policy (provider, versions, server cipher order) for every listener in this crate, with an
/// optional explicit (cert chain PEM, key PEM) instead of the local dev PKI. The relay uses it for its shop leg.
pub fn server_config_with(kx: Kx, alpn: &[&[u8]], cert_key: Option<(&str, &str)>) -> Result<rustls::ServerConfig> {
    server_config_mtls(kx, alpn, cert_key, None)
}

/// Snapshot of the handshake/proxy counters (for the proxy's optional metrics route).
pub(crate) fn metrics_snapshot() -> std::collections::BTreeMap<String, u64> { METRICS.lock().map(|m| m.clone()).unwrap_or_default() }

/// Like server_config_with, and when client_ca (PEM file of CA certificates) is given, requires a client certificate
/// signed by one of them (mTLS). Handshakes without a valid client certificate fail.
pub fn server_config_mtls(kx: Kx, alpn: &[&[u8]], cert_key: Option<(&str, &str)>, client_ca: Option<&str>) -> Result<rustls::ServerConfig> {
    let (certs, key) = match cert_key {
        Some((c, k)) => (CertificateDer::pem_file_iter(c)?.collect::<Result<Vec<_>, _>>()?, PrivateKeyDer::from_pem_file(k)?),
        None => load_cert(kx)?,
    };
    let builder = rustls::ServerConfig::builder_with_provider(provider(kx)).with_protocol_versions(tls_versions(kx))?;
    let builder = match client_ca {
        None => builder.with_no_client_auth(),
        Some(f) => {
            let mut roots = rustls::RootCertStore::empty();
            for c in CertificateDer::pem_file_iter(f).map_err(|e| anyhow::anyhow!("cannot read client CA file {f}: {e}"))? { roots.add(c?)?; }
            builder.with_client_cert_verifier(rustls::server::WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider(kx)).build()?)
        }
    };
    let mut cfg = builder.with_single_cert(certs, key)?;
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    cfg.ignore_client_order = true; // server order wins: AES-256-GCM first
    Ok(cfg)
}

async fn index(h: axum::http::HeaderMap, uri: axum::http::Uri, Extension(c): Extension<ConnInfo>) -> axum::response::Response {
    if wants_html(&h) {
        let page = if public() && is_pq_host(&h, &uri) { PQ_HTML } else { SITE_HTML };
        return ([(header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()), (header::CACHE_CONTROL, "no-store".to_string()),
                 (header::STRICT_TRANSPORT_SECURITY, if c.port != 0 && public() { "max-age=86400".to_string() } else { "max-age=0".to_string() }),
                 (header::ALT_SVC, if c.port == 0 { "clear".to_string() } else { format!("h3=\":{}\"; ma=86400", c.port) })], page).into_response();
    }
    let body = format!("{{\"service\":\"unicomm-pq-mvp\",\"protocol\":\"{}\",\"alpn\":\"{}\",\"key_exchange\":\"{}\",\"cipher\":\"{}\",\"policy\":\"{}\",\"profile\":\"{}\",\"post_quantum\":{}}}\n",
        c.proto, c.alpn, c.group, c.cipher, c.profile, c.profile, c.pq);
    ([(header::CONTENT_TYPE, "application/json".to_string()),
      (header::ALT_SVC, if c.port == 0 { String::new() } else { format!("h3=\":{}\"; ma=86400", c.port) }),
      (header::STRICT_TRANSPORT_SECURITY, if c.port == 0 { "max-age=0".to_string() } else if public() { "max-age=86400".to_string() } else { "max-age=300".to_string() }), // public site: 1 day, no includeSubDomains/preload (raise once the plain-HTTP demo is retired)
      (header::CACHE_CONTROL, "no-store".to_string()),
      (header::ACCESS_CONTROL_ALLOW_ORIGIN, "*".to_string())], body).into_response()
}

async fn ws(up: WebSocketUpgrade, Extension(c): Extension<ConnInfo>) -> impl IntoResponse {
    up.on_upgrade(move |mut s: WebSocket| async move {
        let _ = s.send(Message::Text(format!("hello over wss, key_exchange={} post_quantum={}", c.group, c.pq).into())).await;
        while let Some(Ok(m)) = s.recv().await {
            let r = match m { Message::Text(t) => s.send(Message::Text(format!("echo: {t}").into())).await, Message::Binary(b) => s.send(Message::Binary(b)).await, _ => Ok(()) };
            if r.is_err() { break; }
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
    let mut ls = Vec::new();
    for (i, a) in bind_addrs(port).into_iter().enumerate() {
        match TcpListener::bind(a).await { Ok(l) => ls.push(l), Err(e) if i == 0 => return Err(anyhow::anyhow!("bind {a}: {e}")), Err(_) => {} }
    }
    let (tx, mut rx) = tokio::sync::mpsc::channel::<(tokio::net::TcpStream, SocketAddr)>(256);
    for l in ls {
        let tx = tx.clone();
        tokio::spawn(async move { while let Ok(c) = l.accept().await { if tx.send(c).await.is_err() { break; } } });
    }
    drop(tx);
    let router = app_router();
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
            let svc = TowerToHyperService::new(router.layer(Extension(info)).layer(Extension(PeerIp(peer.ip()))));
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

async fn serve_plain_http(port: u16) -> Result<()> {
    // Plain HTTP + ws:// for comparison only. Never enabled by default (ADR-0010).
    let router = Router::new().route("/", get(index)).route("/ws", get(ws))
        .route("/sse", get(sse)).route("/stream", get(chunked)).route("/download", get(download))
        .route("/upload", axum::routing::post(upload)).route("/media/{name}", get(media)).route("/site.json", get(site_info)).route("/room/{name}", get(room));
    let router = if public() { router.route("/ca.pem", get(ca_pem)) } else { router };
    let router = router.layer(Extension(ConnInfo { proto: "HTTP/1.1 (plaintext)".into(), group: "none".into(), pq: false, alpn: "".into(), port: 0, cipher: "none".into(), profile: "plaintext-demo".into() }));
    let addrs = bind_addrs(port);
    for a in addrs.iter().skip(1) { if let Ok(l) = TcpListener::bind(a).await { let r = router.clone(); tokio::spawn(async move { let _ = axum::serve(l, r).await; }); } }
    axum::serve(TcpListener::bind(addrs[0]).await.map_err(|e| anyhow::anyhow!("bind {}: {e}", addrs[0]))?, router).await?;
    Ok(())
}

async fn serve_h3(port: u16, kx: Kx) -> Result<()> {
    // The negotiated group is read per connection (quic_conn_group), so hybrid listeners report it too.
    let tls = server_config(kx, &[b"h3"])?;
    let qcfg = quinn::ServerConfig::with_crypto(Arc::new(quinn::crypto::rustls::QuicServerConfig::with_initial(Arc::new(tls), quic_initial_suite())?));
    let addrs = bind_addrs(port);
    for a in addrs.iter().skip(1) { if let Ok(ep) = quinn::Endpoint::server(qcfg.clone(), *a) { tokio::spawn(accept_h3(ep, port, kx)); } }
    let ep = quinn::Endpoint::server(qcfg, addrs[0]).map_err(|e| anyhow::anyhow!("bind udp {}: {e}", addrs[0]))?;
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
            let profile = profile_label(kx);
            let info = ConnInfo { proto: "HTTP/3".into(), pq: is_pq(&group), group: group.clone(), alpn: "h3".into(), port, cipher: cipher.clone(), profile: profile.into() };
            let router = app_router().layer(Extension(info)).layer(Extension(PeerIp(peer.ip())));
            let mut h3c = match h3::server::Connection::new(h3_quinn::Connection::new(conn)).await { Ok(c) => c, Err(_) => return };
            while let Ok(Some(resolver)) = h3c.accept().await {
                let router = router.clone();
                tokio::spawn(async move {
                    // HTTP/3 goes through the same axum router as TCP, so every route (SSE, streaming, upload, media) works over QUIC.
                    use bytes::Buf;
                    use http_body_util::BodyExt;
                    use tower_service::Service;
                    let Ok((req, mut stream)) = resolver.resolve_request().await else { return };
                    let mut body = Vec::new();
                    while let Ok(Some(mut chunk)) = stream.recv_data().await {
                        while chunk.has_remaining() { let c = chunk.chunk(); body.extend_from_slice(c); let n = c.len(); chunk.advance(n); }
                        if body.len() as u64 > MAX_XFER { break; }
                    }
                    let (parts, ()) = req.into_parts();
                    let Ok(resp) = router.clone().call(http::Request::from_parts(parts, axum::body::Body::from(body))).await;
                    let (mut parts, mut b) = resp.into_parts();
                    parts.headers.remove(header::CONTENT_LENGTH); // QUIC frames carry the length; a stale value breaks streamed bodies
                    if stream.send_response(http::Response::from_parts(parts, ())).await.is_err() { return; }
                    while let Some(Ok(f)) = b.frame().await {
                        if let Ok(d) = f.into_data() { if !d.is_empty() && stream.send_data(d).await.is_err() { return; } }
                    }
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
    let demo = args.iter().any(|a| a == "--demo-insecure" || a == "--demo");
    let cnsa2 = flag("--profile").as_deref() == Some("cnsa2");
    if args.iter().any(|a| a == "--public") {
        let cert = match (flag("--cert"), flag("--key")) {
            (Some(c), Some(k)) => Some((c, k)),
            (None, None) => None,
            _ => anyhow::bail!("--cert and --key go together"),
        };
        let domains = flag("--domain").map(|d| d.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()).unwrap_or_default();
        let _ = PUBLIC.set(PublicCfg { cert, domains });
    }
    if let Some(d) = flag("--cert-dir") { set_cert_dir(&d); }
    if let Some(d) = flag("--media-dir") { let _ = MEDIA_DIR.set(d); }
    let port_flag = |name: &str, d: u16| -> Result<u16> { flag(name).map(|p| p.parse::<u16>().map_err(|e| anyhow::anyhow!("{name} {p}: {e}"))).transpose().map(|p| p.unwrap_or(d)) };
    let main_port = port_flag("--https-port", DEFAULT_PORT)?;
    let http_port = port_flag("--http-port", HTTP_PORT)?;
    let _ = SITE_PORTS.set((main_port, http_port));
    if public() { println!("  [public] all interfaces; real certificate: {}", if PUBLIC.get().unwrap().cert.is_some() { "yes (non-cnsa2 listeners)" } else { "no (local dev PKI)" }); }
    load_or_create_cert()?; // once, before the listeners start (they ran concurrently and raced)
    println!("UniComm MVP (TLS policy per listener; default policy hybrid)");
    println!("  https+wss :{main_port}  policy {}  groups {:?}", main_policy.name(), group_names(&provider(main_kx)));
    let mut tasks = vec![tokio::spawn(serve_tls_tcp(main_port, main_kx))];
    if main_kx == Kx::Cnsa2 {
        println!("  h3   udp/{main_port}  not offered (policy cnsa2: rustls QUIC requires AES-128-GCM to be negotiable)");
    } else {
        println!("  h3   udp/{main_port}  policy {}", main_policy.name());
        tasks.push(tokio::spawn(serve_h3(main_port, main_kx)));
    }
    println!("  https+wss+h3 :{PQ_REQUIRED_PORT}  policy pq-required  groups {:?}", group_names(&provider(Kx::Require)));
    tasks.push(tokio::spawn(serve_tls_tcp(PQ_REQUIRED_PORT, Kx::Require)));
    tasks.push(tokio::spawn(serve_h3(PQ_REQUIRED_PORT, Kx::Require)));
    println!("  metrics   https://localhost:{main_port}/metrics");
    // Console port: --ui-port N, else a random free port in 21118..=21218. --ui-port 0 disables it.
    let ui_req: Option<u16> = flag("--ui-port").and_then(|p| p.parse().ok());
    if ui_req != Some(0) && !(public() && ui_req.is_none()) {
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
        println!("  [demo-insecure] http+ws   :{http_port}  plaintext");
        println!("  [demo-insecure] https+wss :{CLASSIC_PORT}  policy classical  groups {:?}", group_names(&provider(Kx::Classical)));
        println!("  [demo-insecure] h3   udp/{CLASSIC_PORT}  policy classical");
        tasks.push(tokio::spawn(serve_plain_http(http_port)));
        tasks.push(tokio::spawn(serve_tls_tcp(CLASSIC_PORT, Kx::Classical)));
        tasks.push(tokio::spawn(serve_h3(CLASSIC_PORT, Kx::Classical)));
    }
    for t in tasks { t.await??; }
    Ok(())
}

#[cfg(test)]
mod playground_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn playground_round_trip_and_limits() {
        let e = pg_run("encrypt", &json!({"plaintext": "hi", "aad": "a"})).unwrap();
        assert_eq!(e["to"], "this server's demo public key");
        let d = pg_run("decrypt", &json!({"sealed": e["sealed"], "aad": "a"})).unwrap();
        assert_eq!(d["plaintext"], "hi");
        assert_eq!(pg_run("decrypt", &json!({"sealed": e["sealed"], "aad": "b"})).unwrap_err().code, "AUTH_FAILED");
        let s = pg_run("sign", &json!({"message": "m"})).unwrap();
        let ok = pg_run("verify", &json!({"message_b64": s["signed_message_b64"], "signature": s["signature"]})).unwrap();
        assert_eq!(ok["valid"], true);
        assert_eq!(pg_run("verify", &json!({"message": "m", "signature": s["signature"]})).unwrap()["valid"], false, "unprefixed message must not verify");
        assert!(pg_run("encrypt", &json!({"plaintext": "x".repeat(PG_MAX_TEXT + 1)})).is_err());
        assert!(pg_run("sign", &json!({"message": "x".repeat(5000)})).is_err());
        assert!(pg_run("keygen", &json!({})).is_err(), "the playground must not generate keys for visitors");
        assert!(pg_run("sign", &json!({"message": "m", "private_key": "AAAA"})).is_ok(), "an extra private_key field is ignored, never used");
    }
}

#[cfg(test)]
mod jail_tests {
    use super::*;
    #[test]
    fn repeated_strikes_ban_and_loopback_is_exempt() {
        let ip: std::net::IpAddr = "203.0.113.77".parse().unwrap();
        assert!(jail_left(ip).is_none());
        for _ in 0..9 { jail_strike(ip, 1); }
        assert!(jail_left(ip).is_none(), "9 strikes must not ban");
        jail_strike(ip, 1);
        assert!(jail_left(ip).is_some_and(|s| s > 1700), "10 strikes ban for ~30 minutes");
        let lo: std::net::IpAddr = "127.0.0.1".parse().unwrap();
        for _ in 0..50 { jail_strike(lo, 2); }
        assert!(jail_left(lo).is_none());
    }
}
