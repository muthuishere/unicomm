//! gRPC server on raw hyper h2 (no tonic): 5-byte message framing, trailers, deadlines, cancellation, size limits.
//!
//! Registry over raw bytes (plus an optional prost-reflect descriptor set for server reflection):
//!   GrpcServer::builder().unary("pkg.Svc/Method", |ctx, bytes| async { Ok(bytes) }).server_stream(..).client_stream(..).bidi(..).build()
//! Built in (builder.with_builtin()): unicomm.demo.Echo, grpc.health.v1.Health, grpc.reflection.v1 + v1alpha ServerReflection.
//! Mount: GrpcServer::handle(req, ConnInfo) serves one request from any hyper/axum h2 connection; serve_connection serves
//! a whole h2 connection; start() runs a standalone PQ-TLS (ALPN h2) or h2c listener; run(args) is the CLI entry.
use crate::server::{cert_dir, log_handshake, log_refused, server_config_mtls, set_cert_dir, bump};
use crate::*;
use anyhow::{anyhow, bail, Result};
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::{future::BoxFuture, stream::{self, BoxStream}, FutureExt, Stream, StreamExt};
use http::{header, HeaderMap, HeaderName, HeaderValue, Method, Request, Response, StatusCode};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message as _;
use std::{collections::{BTreeMap, BTreeSet, HashMap}, convert::Infallible, future::Future, net::SocketAddr, pin::Pin, sync::{atomic::{AtomicU64, Ordering}, Arc, RwLock}, task::{Context, Poll}, time::{Duration, Instant}};
use tokio::{io::{AsyncRead, AsyncWrite}, net::TcpListener, time::Sleep};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::{CancellationToken, DropGuard};

mod admin;
mod config;
mod crud;
mod fake;
mod http_backend;
mod record;
mod sim;
pub use sim::{serve as serve_sim, Engine, SimOpts, SimServer};

pub const ECHO_DESC: &[u8] = include_bytes!("../schema/echo.desc");
pub const HEALTH_DESC: &[u8] = include_bytes!("../schema/health.desc");
pub const REFLECTION_DESC: &[u8] = include_bytes!("../schema/reflection.desc");
pub const REFLECTION_V1ALPHA_DESC: &[u8] = include_bytes!("../schema/reflection_v1alpha.desc");

/// gRPC status codes.
pub mod code {
    pub const OK: i32 = 0; pub const CANCELLED: i32 = 1; pub const UNKNOWN: i32 = 2; pub const INVALID_ARGUMENT: i32 = 3;
    pub const DEADLINE_EXCEEDED: i32 = 4; pub const NOT_FOUND: i32 = 5; pub const ALREADY_EXISTS: i32 = 6; pub const PERMISSION_DENIED: i32 = 7;
    pub const RESOURCE_EXHAUSTED: i32 = 8; pub const FAILED_PRECONDITION: i32 = 9; pub const ABORTED: i32 = 10; pub const OUT_OF_RANGE: i32 = 11;
    pub const UNIMPLEMENTED: i32 = 12; pub const INTERNAL: i32 = 13; pub const UNAVAILABLE: i32 = 14; pub const DATA_LOSS: i32 = 15; pub const UNAUTHENTICATED: i32 = 16;
}

#[derive(Clone, Debug, PartialEq)]
pub struct Status { pub code: i32, pub message: String }
impl Status {
    pub fn new(code: i32, message: impl Into<String>) -> Status { Status { code, message: message.into() } }
}
impl std::fmt::Display for Status { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "grpc status {}: {}", self.code, self.message) } }
impl std::error::Error for Status {}

/// What the transport knows about the connection a call arrived on.
#[derive(Clone, Debug)]
pub struct ConnInfo { pub peer: Option<SocketAddr>, pub key_exchange: String }
impl Default for ConnInfo { fn default() -> Self { ConnInfo { peer: None, key_exchange: "plaintext".into() } } }

/// Per-call context handed to handlers.
#[derive(Clone)]
pub struct Ctx {
    pub method: String,
    pub metadata: HeaderMap,
    pub peer: Option<SocketAddr>,
    /// TLS key exchange group of the connection this server terminated ("plaintext" on h2c).
    pub key_exchange: String,
    pub deadline: Option<Instant>,
    cancel: CancellationToken,
}
impl Ctx {
    /// Resolves when the client cancelled (RST_STREAM / connection loss) or the call ended.
    pub async fn cancelled(&self) { self.cancel.cancelled().await }
    pub fn is_cancelled(&self) -> bool { self.cancel.is_cancelled() }
    pub fn metadata_str(&self, name: &str) -> Option<&str> { self.metadata.get(name).and_then(|v| v.to_str().ok()) }
}

pub type MsgStream = BoxStream<'static, Result<Bytes, Status>>;
type HandlerFn = Arc<dyn Fn(Ctx, MsgStream) -> BoxFuture<'static, Result<MsgStream, Status>> + Send + Sync>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind { Unary, ServerStream, ClientStream, Bidi }
struct MethodEntry { kind: Kind, f: HandlerFn }

// ---- framing -----------------------------------------------------------------------------------------
fn frame_msg(b: &Bytes) -> Bytes {
    let mut o = BytesMut::with_capacity(5 + b.len());
    o.put_u8(0);
    o.put_u32(b.len() as u32);
    o.extend_from_slice(b);
    o.freeze()
}

/// Per-connection request-byte budget (0 = unlimited).
pub struct ConnBudget { used: AtomicU64, limit: u64 }
impl ConnBudget { pub fn new(limit: u64) -> Arc<ConnBudget> { Arc::new(ConnBudget { used: AtomicU64::new(0), limit }) } }

struct DecodeState<B> { body: Pin<Box<B>>, buf: BytesMut, eof: bool, failed: bool }

/// Splits a request body into gRPC messages. Enforces the per-message limit from the length prefix (before buffering)
/// and the per-connection byte budget; only identity encoding is supported.
fn decode_stream<B>(body: B, max: usize, budget: Arc<ConnBudget>) -> MsgStream
where B: Body<Data = Bytes> + Send + 'static, B::Error: std::fmt::Display { decode_stream_t(body, max, budget, None) }

type TrailerSlot = Arc<std::sync::Mutex<Option<HeaderMap>>>;
fn decode_stream_t<B>(body: B, max: usize, budget: Arc<ConnBudget>, slot: Option<TrailerSlot>) -> MsgStream
where B: Body<Data = Bytes> + Send + 'static, B::Error: std::fmt::Display {
    let st = DecodeState { body: Box::pin(body), buf: BytesMut::new(), eof: false, failed: false };
    stream::unfold(st, move |mut st| {
        let (budget, slot) = (budget.clone(), slot.clone());
        async move {
            macro_rules! fail { ($c:expr, $m:expr) => {{ st.failed = true; return Some((Err(Status::new($c, $m)), st)); }} }
            loop {
                if st.failed { return None; }
                if st.buf.len() >= 5 {
                    let flag = st.buf[0];
                    let len = u32::from_be_bytes([st.buf[1], st.buf[2], st.buf[3], st.buf[4]]) as usize;
                    if flag > 1 { fail!(code::INTERNAL, "invalid gRPC message compression flag") }
                    if len > max { fail!(code::RESOURCE_EXHAUSTED, format!("received message of {len} bytes exceeds the {max} byte limit")) }
                    if flag == 1 { fail!(code::UNIMPLEMENTED, "compressed messages are not supported (identity only)") }
                    if st.buf.len() >= 5 + len {
                        let _ = st.buf.split_to(5);
                        let m = st.buf.split_to(len).freeze();
                        return Some((Ok(m), st));
                    }
                }
                if st.eof {
                    if st.buf.is_empty() { return None; }
                    fail!(code::INTERNAL, "request ended in the middle of a message")
                }
                match st.body.frame().await {
                    Some(Ok(f)) => match f.into_data() {
                        Ok(d) => {
                            if budget.limit > 0 && budget.used.fetch_add(d.len() as u64, Ordering::Relaxed) + d.len() as u64 > budget.limit {
                                fail!(code::RESOURCE_EXHAUSTED, format!("connection exceeded its {} byte request budget", budget.limit))
                            }
                            st.buf.extend_from_slice(&d);
                        }
                        Err(f) => if let (Ok(t), Some(s)) = (f.into_trailers(), slot.as_ref()) { *s.lock().unwrap() = Some(t); },
                    },
                    Some(Err(e)) => fail!(code::CANCELLED, format!("request stream failed: {e}")),
                    None => st.eof = true,
                }
            }
        }
    }).boxed()
}

pub(crate) fn pct_encode(s: &str) -> String {
    let mut o = String::new();
    for b in s.bytes() { if (0x20..=0x7e).contains(&b) && b != b'%' { o.push(b as char) } else { o.push_str(&format!("%{b:02X}")) } }
    o
}

fn status_headers(h: &mut HeaderMap, s: &Status) {
    bump(format!("unicomm_grpc_responses_total{{code=\"{}\"}}", s.code));
    h.insert(HeaderName::from_static("grpc-status"), HeaderValue::from(s.code));
    if !s.message.is_empty() { if let Ok(v) = HeaderValue::from_str(&pct_encode(&s.message)) { h.insert(HeaderName::from_static("grpc-message"), v); } }
}

/// One line per call (JSON on stdout): method, key exchange of the connection, grpc-status, duration.
struct CallLog { method: String, key_exchange: String, peer: Option<SocketAddr>, start: Instant }
fn log_call(log: &mut Option<CallLog>, s: &Status) {
    if let Some(l) = log.take() {
        println!("{}", serde_json::json!({"ts": now_ms(), "event": "call", "method": l.method, "key_exchange": l.key_exchange, "post_quantum": is_pq(&l.key_exchange),
            "peer": l.peer.map(|p| p.to_string()), "grpc_status": s.code, "grpc_message": s.message, "ms": l.start.elapsed().as_millis() as u64}));
    }
}

enum BodyState { Streaming, Final(Option<HeaderMap>), Reset, Done }

/// Marker status: the handler wants the stream reset (RST_STREAM), not a grpc-status. Never sent on the wire.
pub const RESET_CODE: i32 = -7;
/// Body error that makes hyper reset the h2 stream.
#[derive(Debug)]
pub struct BodyErr;
impl std::fmt::Display for BodyErr { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "stream reset") } }
impl std::error::Error for BodyErr {}

/// Response body: length-prefixed data frames from a message stream, then the grpc-status trailers.
pub struct GrpcBody {
    state: BodyState,
    stream: MsgStream,
    deadline: Option<Pin<Box<Sleep>>>,
    max_send: usize,
    _guard: Option<DropGuard>,
    log: Option<CallLog>,
    /// gRPC-Web: Some(text) = trailers go in the body as a 0x80 frame; text = base64
    web: Option<bool>,
    wbuf: BytesMut,
}
impl GrpcBody {
    fn web_flush(&mut self, frame: Bytes, last: bool) -> Bytes {
        if self.web != Some(true) { return frame; }
        use base64::Engine as _;
        self.wbuf.extend_from_slice(&frame);
        let n = if last { self.wbuf.len() } else { self.wbuf.len() / 3 * 3 };
        Bytes::from(base64::engine::general_purpose::STANDARD.encode(self.wbuf.split_to(n)))
    }
    fn empty() -> GrpcBody { GrpcBody { state: BodyState::Done, stream: stream::empty().boxed(), deadline: None, max_send: 0, _guard: None, log: None, web: None, wbuf: BytesMut::new() } }
}
impl Drop for GrpcBody { fn drop(&mut self) { log_call(&mut self.log, &Status::new(code::CANCELLED, "client went away")); } }
impl Body for GrpcBody {
    type Data = Bytes;
    type Error = BodyErr;
    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, BodyErr>>> {
        let me = self.get_mut();
        loop {
            match &mut me.state {
                BodyState::Done => return Poll::Ready(None),
                BodyState::Reset => { me.state = BodyState::Done; return Poll::Ready(Some(Err(BodyErr))); }
                BodyState::Final(t) => {
                    let t = t.take();
                    me.state = BodyState::Done;
                    if me.web.is_some() {
                        let mut f = BytesMut::new();
                        if let Some(h) = t {
                            let mut txt = String::new();
                            for (k, v) in h.iter() { txt.push_str(&format!("{}: {}\r\n", k, v.to_str().unwrap_or(""))); }
                            f.put_u8(0x80); f.put_u32(txt.len() as u32); f.extend_from_slice(txt.as_bytes());
                        }
                        let out = me.web_flush(f.freeze(), true);
                        return if out.is_empty() { Poll::Ready(None) } else { Poll::Ready(Some(Ok(Frame::data(out)))) };
                    }
                    return Poll::Ready(t.map(|h| Ok(Frame::trailers(h))));
                }
                BodyState::Streaming => {
                    let end = |me: &mut GrpcBody, s: Status| { let mut h = HeaderMap::new(); log_call(&mut me.log, &s); status_headers(&mut h, &s); me.state = BodyState::Final(Some(h)); me.stream = stream::empty().boxed(); };
                    if let Some(d) = me.deadline.as_mut() {
                        if d.as_mut().poll(cx).is_ready() { end(me, Status::new(code::DEADLINE_EXCEEDED, "deadline exceeded")); continue; }
                    }
                    match me.stream.poll_next_unpin(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Some(Ok(b))) => {
                            if b.len() > me.max_send { end(me, Status::new(code::RESOURCE_EXHAUSTED, format!("response message of {} bytes exceeds the {} byte limit", b.len(), me.max_send))); continue; }
                            let f = frame_msg(&b);
                            if me.web.is_some() { let o = me.web_flush(f, false); if o.is_empty() { continue; } return Poll::Ready(Some(Ok(Frame::data(o)))); }
                            return Poll::Ready(Some(Ok(Frame::data(f))));
                        }
                        Poll::Ready(Some(Err(s))) if s.code == RESET_CODE => { log_call(&mut me.log, &Status::new(code::UNAVAILABLE, "stream reset")); me.state = BodyState::Reset; me.stream = stream::empty().boxed(); }
                        Poll::Ready(Some(Err(s))) => end(me, s),
                        Poll::Ready(None) => end(me, Status::new(code::OK, "")),
                    }
                }
            }
        }
    }
    fn is_end_stream(&self) -> bool { matches!(self.state, BodyState::Done) }
}

fn web_wrap(resp: Response<GrpcBody>, text: bool) -> Response<GrpcBody> {
    let (mut p, mut b) = resp.into_parts();
    if p.status != StatusCode::OK { return Response::from_parts(p, b); }
    p.headers.insert(header::CONTENT_TYPE, HeaderValue::from_static(if text { "application/grpc-web-text+proto" } else { "application/grpc-web+proto" }));
    if matches!(b.state, BodyState::Done) && p.headers.contains_key("grpc-status") {
        let mut h = HeaderMap::new();
        for n in ["grpc-status", "grpc-message"] { if let Some(v) = p.headers.remove(n) { h.insert(HeaderName::from_static(n), v); } }
        b.state = BodyState::Final(Some(h));
    }
    b.web = Some(text);
    Response::from_parts(p, b)
}

fn cors_headers(r: &mut Response<GrpcBody>, origin: Option<HeaderValue>) {
    let h = r.headers_mut();
    match origin { Some(o) => { h.insert("access-control-allow-origin", o); h.insert(header::VARY, HeaderValue::from_static("origin")); } None => { h.insert("access-control-allow-origin", HeaderValue::from_static("*")); } }
    h.insert("access-control-expose-headers", HeaderValue::from_static("grpc-status, grpc-message, grpc-status-details-bin, grpc-encoding, grpc-accept-encoding, content-type"));
}

fn trailers_only(s: &Status, mut log: Option<CallLog>) -> Response<GrpcBody> {
    if s.code == RESET_CODE {
        log_call(&mut log, &Status::new(code::UNAVAILABLE, "stream reset"));
        let mut b = GrpcBody::empty(); b.state = BodyState::Reset;
        let mut r = Response::new(b);
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
        return r;
    }
    log_call(&mut log, s);
    let mut r = Response::new(GrpcBody::empty());
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
    status_headers(r.headers_mut(), s);
    r
}

fn parse_timeout(v: &str) -> Option<Duration> {
    if !v.is_ascii() || v.len() < 2 || v.len() > 9 { return None; }
    let (n, u) = v.split_at(v.len() - 1);
    let n: u64 = n.parse().ok()?;
    Some(match u { "H" => Duration::from_secs(n * 3600), "M" => Duration::from_secs(n * 60), "S" => Duration::from_secs(n), "m" => Duration::from_millis(n), "u" => Duration::from_micros(n), "n" => Duration::from_nanos(n), _ => return None })
}

// ---- server ------------------------------------------------------------------------------------------
pub struct GrpcServer {
    methods: HashMap<String, MethodEntry>,
    pub max_recv: usize,
    pub max_send: usize,
    pub max_streams: u32,
    pub max_conn_bytes: u64,
    pool: Option<prost_reflect::DescriptorPool>,
    fallback: Option<HandlerFn>,
    log_calls: bool,
    cors: bool,
}

pub struct GrpcServerBuilder {
    methods: HashMap<String, MethodEntry>,
    descriptors: Vec<Bytes>,
    max_recv: usize, max_send: usize, max_streams: u32, max_conn_bytes: u64,
    echo: bool, health: bool, reflection: bool,
    fallback: Option<HandlerFn>, log_calls: bool, cors: bool,
}

impl GrpcServer { pub fn builder() -> GrpcServerBuilder { GrpcServerBuilder::new() } }

fn one_msg(inb: &mut MsgStream) -> BoxFuture<'_, Result<Bytes, Status>> {
    async move {
        let m = match inb.next().await { Some(r) => r?, None => return Err(Status::new(code::INTERNAL, "request carried no message")) };
        match inb.next().await { None => Ok(m), Some(Err(e)) => Err(e), Some(Ok(_)) => Err(Status::new(code::INTERNAL, "unary request carried more than one message")) }
    }.boxed()
}

impl GrpcServerBuilder {
    fn new() -> Self {
        GrpcServerBuilder { methods: HashMap::new(), descriptors: vec![], max_recv: 16 << 20, max_send: 16 << 20, max_streams: 128, max_conn_bytes: 0, echo: false, health: false, reflection: false, fallback: None, log_calls: false, cors: false }
    }
    fn add(mut self, path: &str, kind: Kind, f: HandlerFn) -> Self {
        let p = if path.starts_with('/') { path.to_string() } else { format!("/{path}") };
        self.methods.insert(p, MethodEntry { kind, f });
        self
    }
    pub fn unary<F, Fut>(self, path: &str, f: F) -> Self where F: Fn(Ctx, Bytes) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Bytes, Status>> + Send + 'static {
        let f = Arc::new(f);
        self.add(path, Kind::Unary, Arc::new(move |ctx, mut inb| { let f = f.clone(); async move {
            let m = one_msg(&mut inb).await?;
            let out = f(ctx, m).await?;
            Ok(stream::once(async move { Ok(out) }).boxed())
        }.boxed() }))
    }
    pub fn server_stream<F, Fut>(self, path: &str, f: F) -> Self where F: Fn(Ctx, Bytes) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<MsgStream, Status>> + Send + 'static {
        let f = Arc::new(f);
        self.add(path, Kind::ServerStream, Arc::new(move |ctx, mut inb| { let f = f.clone(); async move {
            // the call starts on the first message: a client may keep its side open (watch-style streams)
            let m = match inb.next().await { Some(r) => r?, None => return Err(Status::new(code::INTERNAL, "request carried no message")) };
            f(ctx, m).await
        }.boxed() }))
    }
    pub fn client_stream<F, Fut>(self, path: &str, f: F) -> Self where F: Fn(Ctx, MsgStream) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<Bytes, Status>> + Send + 'static {
        let f = Arc::new(f);
        self.add(path, Kind::ClientStream, Arc::new(move |ctx, inb| { let f = f.clone(); async move { let out = f(ctx, inb).await?; Ok(stream::once(async move { Ok(out) }).boxed()) }.boxed() }))
    }
    pub fn bidi<F, Fut>(self, path: &str, f: F) -> Self where F: Fn(Ctx, MsgStream) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<MsgStream, Status>> + Send + 'static {
        let f = Arc::new(f);
        self.add(path, Kind::Bidi, Arc::new(move |ctx, inb| { let f = f.clone(); async move { f(ctx, inb).await }.boxed() }))
    }
    /// A serialized FileDescriptorSet (protoc --include_imports --descriptor_set_out) served by reflection.
    pub fn descriptor_set(mut self, bytes: impl Into<Bytes>) -> Self { self.descriptors.push(bytes.into()); self }
    pub fn max_message_size(mut self, n: usize) -> Self { self.max_recv = n; self.max_send = n; self }
    pub fn max_recv_message_size(mut self, n: usize) -> Self { self.max_recv = n; self }
    pub fn max_send_message_size(mut self, n: usize) -> Self { self.max_send = n; self }
    pub fn max_concurrent_streams(mut self, n: u32) -> Self { self.max_streams = n; self }
    /// Total request bytes one connection may send before its calls fail with RESOURCE_EXHAUSTED (0 = unlimited).
    pub fn max_connection_bytes(mut self, n: u64) -> Self { self.max_conn_bytes = n; self }
    /// Print one JSON line per call (method, key exchange, grpc-status, ms).
    pub fn log_calls(mut self, on: bool) -> Self { self.log_calls = on; self }
    /// Permissive CORS (preflight, allow-origin, exposed grpc-status headers) for browser gRPC-Web clients.
    pub fn cors(mut self, on: bool) -> Self { self.cors = on; self }
    pub fn with_echo(mut self) -> Self { self.echo = true; self }
    pub fn with_health(mut self) -> Self { self.health = true; self }
    pub fn with_reflection(mut self) -> Self { self.reflection = true; self }
    /// unicomm.demo.Echo + grpc.health.v1.Health + grpc.reflection.v1/v1alpha.ServerReflection.
    pub fn with_builtin(self) -> Self { self.with_echo().with_health().with_reflection() }

    pub fn build(mut self) -> Result<Arc<GrpcServer>> {
        if self.echo { self.descriptors.push(Bytes::from_static(ECHO_DESC)); self = builtin_echo(self); }
        if self.health { self.descriptors.push(Bytes::from_static(HEALTH_DESC)); }
        if self.reflection { self.descriptors.push(Bytes::from_static(REFLECTION_DESC)); self.descriptors.push(Bytes::from_static(REFLECTION_V1ALPHA_DESC)); }
        let mut pool = None;
        if !self.descriptors.is_empty() {
            let mut p = prost_reflect::DescriptorPool::new();
            for d in &self.descriptors { p.decode_file_descriptor_set(d.clone()).map_err(|e| anyhow!("bad descriptor set: {e}"))?; }
            pool = Some(p);
        }
        if self.health {
            let names: Vec<String> = service_names(&self.methods).into_iter().chain(["grpc.health.v1.Health".to_string()]).collect();
            self = builtin_health(self, names);
        }
        if self.reflection {
            let mut names = service_names(&self.methods);
            names.extend(["grpc.reflection.v1.ServerReflection".to_string(), "grpc.reflection.v1alpha.ServerReflection".to_string()]);
            names.sort(); names.dedup();
            self = builtin_reflection(self, names, pool.clone().ok_or_else(|| anyhow!("reflection needs descriptors"))?);
        }
        Ok(Arc::new(GrpcServer { methods: self.methods, max_recv: self.max_recv, max_send: self.max_send, max_streams: self.max_streams, max_conn_bytes: self.max_conn_bytes, pool, fallback: self.fallback, log_calls: self.log_calls, cors: self.cors }))
    }
}

fn service_names(m: &HashMap<String, MethodEntry>) -> Vec<String> {
    let s: BTreeSet<String> = m.keys().filter_map(|p| p.trim_start_matches('/').split('/').next().map(str::to_string)).collect();
    s.into_iter().collect()
}

impl GrpcServer {
    /// (path, kind) of every registered method.
    pub fn methods(&self) -> Vec<(String, Kind)> { let mut v: Vec<_> = self.methods.iter().map(|(k, m)| (k.clone(), m.kind)).collect(); v.sort_by(|a, b| a.0.cmp(&b.0)); v }
    pub fn services(&self) -> Vec<String> { service_names(&self.methods) }
    pub fn pool(&self) -> Option<&prost_reflect::DescriptorPool> { self.pool.as_ref() }

    /// Serves one gRPC call (headers + body of a hyper/axum h2 request). Mount point for other servers.
    pub async fn handle<B>(&self, req: Request<B>, info: ConnInfo, budget: Arc<ConnBudget>) -> Response<GrpcBody>
    where B: Body<Data = Bytes> + Send + 'static, B::Error: std::fmt::Display {
        let origin = req.headers().get(header::ORIGIN).cloned();
        let ct = req.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("").to_ascii_lowercase();
        if self.cors && req.method() == Method::OPTIONS {
            let mut r = Response::new(GrpcBody::empty());
            *r.status_mut() = StatusCode::NO_CONTENT;
            let h = r.headers_mut();
            h.insert("access-control-allow-methods", HeaderValue::from_static("POST, OPTIONS"));
            let ah = req.headers().get("access-control-request-headers").cloned().unwrap_or(HeaderValue::from_static("content-type, x-grpc-web, x-user-agent, grpc-timeout, authorization, x-token"));
            h.insert("access-control-allow-headers", ah);
            h.insert("access-control-max-age", HeaderValue::from_static("86400"));
            cors_headers(&mut r, origin);
            return r;
        }
        let mut r = if ct.starts_with("application/grpc-web") { self.handle_web(req, info, budget, ct.starts_with("application/grpc-web-text")).await } else { self.handle_grpc(req, info, budget).await };
        if self.cors { cors_headers(&mut r, origin); }
        r
    }

    /// gRPC-Web: same handlers, trailers delivered in the body as a 0x80 frame; grpc-web-text is base64 both ways.
    async fn handle_web<B>(&self, req: Request<B>, info: ConnInfo, budget: Arc<ConnBudget>, text: bool) -> Response<GrpcBody>
    where B: Body<Data = Bytes> + Send + 'static, B::Error: std::fmt::Display {
        let (mut parts, body) = req.into_parts();
        let bad = |m: &str| web_wrap(trailers_only(&Status::new(code::INVALID_ARGUMENT, m.to_string()), None), text);
        let raw = match body.collect().await { Ok(c) => c.to_bytes(), Err(e) => return bad(&format!("request body: {e}")) };
        let data = if text {
            use base64::Engine as _;
            let clean: Vec<u8> = raw.iter().copied().filter(|b| !b.is_ascii_whitespace()).collect();
            match base64::engine::general_purpose::STANDARD.decode(&clean) { Ok(d) => Bytes::from(d), Err(_) => return bad("grpc-web-text body is not valid base64") }
        } else { raw };
        parts.headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
        let resp = self.handle_grpc(Request::from_parts(parts, http_body_util::Full::new(data)), info, budget).await;
        web_wrap(resp, text)
    }

    async fn handle_grpc<B>(&self, req: Request<B>, info: ConnInfo, budget: Arc<ConnBudget>) -> Response<GrpcBody>
    where B: Body<Data = Bytes> + Send + 'static, B::Error: std::fmt::Display {
        bump("unicomm_grpc_requests_total{}".into());
        let (parts, body) = req.into_parts();
        let ct = parts.headers.get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or("");
        if parts.method != Method::POST || !ct.starts_with("application/grpc") {
            let mut r = Response::new(GrpcBody::empty());
            *r.status_mut() = StatusCode::UNSUPPORTED_MEDIA_TYPE;
            return r;
        }
        let path = parts.uri.path().to_string();
        let mk_log = || self.log_calls.then(|| CallLog { method: path.clone(), key_exchange: info.key_exchange.clone(), peer: info.peer, start: Instant::now() });
        let Some(f) = self.methods.get(&path).map(|m| m.f.clone()).or_else(|| self.fallback.clone()) else { return trailers_only(&Status::new(code::UNIMPLEMENTED, format!("unknown method {path}")), mk_log()) };
        if let Some(enc) = parts.headers.get("grpc-encoding").and_then(|v| v.to_str().ok()) {
            if enc != "identity" { return trailers_only(&Status::new(code::UNIMPLEMENTED, format!("grpc-encoding {enc} is not supported (identity only)")), mk_log()); }
        }
        let timeout = match parts.headers.get("grpc-timeout").map(|v| v.to_str().ok().and_then(parse_timeout)) {
            None => None,
            Some(Some(d)) => Some(d),
            Some(None) => return trailers_only(&Status::new(code::INVALID_ARGUMENT, "malformed grpc-timeout"), mk_log()),
        };
        let deadline = timeout.map(|d| Instant::now() + d);
        let token = CancellationToken::new();
        let guard = token.clone().drop_guard(); // dropped with the call future or the response body: RST_STREAM, connection loss, completion
        let log = mk_log();
        let ctx = Ctx { method: path, metadata: parts.headers, peer: info.peer, key_exchange: info.key_exchange, deadline, cancel: token };
        let inbound = decode_stream(body, self.max_recv, budget);
        let fut = f(ctx, inbound);
        let res = match deadline {
            Some(dl) => match tokio::time::timeout_at(tokio::time::Instant::from_std(dl), fut).await { Ok(r) => r, Err(_) => Err(Status::new(code::DEADLINE_EXCEEDED, "deadline exceeded")) },
            None => fut.await,
        };
        match res {
            Err(s) => trailers_only(&s, log),
            Ok(stream) => {
                let mut r = Response::new(GrpcBody { state: BodyState::Streaming, stream, deadline: deadline.map(|d| Box::pin(tokio::time::sleep_until(tokio::time::Instant::from_std(d)))), max_send: self.max_send, _guard: Some(guard), log, web: None, wbuf: BytesMut::new() });
                r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/grpc"));
                r.headers_mut().insert(HeaderName::from_static("grpc-accept-encoding"), HeaderValue::from_static("identity"));
                r
            }
        }
    }

    /// Serves an h2 connection (TLS-terminated or h2c) until it closes or shutdown fires (then GOAWAY and drain for `grace`).
    pub async fn serve_connection<IO>(self: Arc<Self>, io: IO, info: ConnInfo, shutdown: CancellationToken, grace: Duration)
    where IO: AsyncRead + AsyncWrite + Unpin + Send + 'static {
        let budget = ConnBudget::new(self.max_conn_bytes);
        let me = self.clone();
        let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
            let (me, info, budget) = (me.clone(), info.clone(), budget.clone());
            async move { Ok::<_, Infallible>(me.handle(req, info, budget).await) }
        });
        let mut b = hyper::server::conn::http2::Builder::new(TokioExecutor::new());
        b.max_concurrent_streams(self.max_streams).initial_stream_window_size(1 << 20).initial_connection_window_size(4 << 20).max_header_list_size(64 << 10);
        let conn = b.serve_connection(TokioIo::new(io), svc);
        tokio::pin!(conn);
        tokio::select! {
            _ = conn.as_mut() => {}
            _ = shutdown.cancelled() => { conn.as_mut().graceful_shutdown(); let _ = tokio::time::timeout(grace, conn.as_mut()).await; }
        }
    }
}

// ---- listener ----------------------------------------------------------------------------------------
#[derive(Clone)]
pub struct ListenOpts {
    pub listen: String,
    pub policy: Policy,
    /// false = cleartext h2c (prior knowledge), for an upstream behind unicomm serve or for tests.
    pub tls: bool,
    pub cert: Option<(String, String)>,
    pub cert_dir: Option<String>,
    pub client_ca: Option<String>,
    pub grace: Duration,
}
impl Default for ListenOpts {
    fn default() -> Self { ListenOpts { listen: "127.0.0.1:50051".into(), policy: Policy::Hybrid, tls: true, cert: None, cert_dir: None, client_ca: None, grace: Duration::from_secs(10) } }
}

pub struct Running { pub addr: SocketAddr, pub ca: Option<String>, cancel: CancellationToken, join: tokio::task::JoinHandle<()> }
impl Running {
    pub fn shutdown(&self) { self.cancel.cancel(); }
    pub async fn wait(self) { let _ = self.join.await; }
    pub async fn stop(self) { self.cancel.cancel(); let _ = self.join.await; }
}

fn event(v: serde_json::Value) { println!("{v}"); }
fn now_ms() -> u64 { std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0) }

pub async fn start(server: Arc<GrpcServer>, o: ListenOpts) -> Result<Running> {
    if let Some(d) = &o.cert_dir { set_cert_dir(d); }
    let kx = o.policy.kx();
    let acceptor = if o.tls {
        let ck = o.cert.as_ref().map(|(c, k)| (c.as_str(), k.as_str()));
        Some(TlsAcceptor::from(Arc::new(server_config_mtls(kx, &[b"h2"], ck, o.client_ca.as_deref())?)))
    } else { None };
    let l = TcpListener::bind(&o.listen).await.map_err(|e| anyhow!("bind {}: {e}", o.listen))?;
    let addr = l.local_addr()?;
    let ca = if o.tls && o.cert.is_none() { Some(format!("{}/ca.pem", cert_dir())) } else { None };
    let cancel = CancellationToken::new();
    let join = tokio::spawn(accept_loop(l, acceptor, server, o.policy, o.grace, cancel.clone()));
    Ok(Running { addr, ca, cancel, join })
}

async fn accept_loop(l: TcpListener, acceptor: Option<TlsAcceptor>, server: Arc<GrpcServer>, policy: Policy, grace: Duration, cancel: CancellationToken) {
    let (done_tx, mut done_rx) = tokio::sync::mpsc::channel::<()>(1);
    loop {
        let (tcp, peer) = tokio::select! {
            _ = cancel.cancelled() => break,
            r = l.accept() => match r { Ok(x) => x, Err(_) => { tokio::time::sleep(Duration::from_millis(50)).await; continue } },
        };
        let _ = tcp.set_nodelay(true);
        let (server, acceptor, cancel, done) = (server.clone(), acceptor.clone(), cancel.clone(), done_tx.clone());
        tokio::spawn(async move {
            let _done = done;
            match acceptor {
                None => server.serve_connection(tcp, ConnInfo { peer: Some(peer), key_exchange: "plaintext".into() }, cancel, grace).await,
                Some(a) => {
                    let tls = match tokio::time::timeout(Duration::from_secs(10), a.accept(tcp)).await {
                        Ok(Ok(t)) => t,
                        Ok(Err(e)) => { log_refused(peer, "grpc", policy.kx(), &e.get_ref().and_then(|i| i.downcast_ref::<rustls::Error>()).map(|r| format!("{r:?}")).unwrap_or_else(|| e.to_string())); return; }
                        Err(_) => { log_refused(peer, "grpc", policy.kx(), "handshake timed out"); return; }
                    };
                    let c = tls.get_ref().1;
                    let group = c.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or("none".into());
                    let cipher = c.negotiated_cipher_suite().map(|s| format!("{:?}", s.suite())).unwrap_or("none".into());
                    if c.alpn_protocol() != Some(b"h2".as_slice()) { log_refused(peer, "grpc", policy.kx(), "client did not negotiate ALPN h2 (other: no_application_protocol)"); return; }
                    log_handshake(peer, "gRPC/h2", &group, &cipher, policy.kx());
                    server.serve_connection(tls, ConnInfo { peer: Some(peer), key_exchange: group }, cancel, grace).await;
                }
            }
        });
    }
    drop(l);
    drop(done_tx);
    let _ = tokio::time::timeout(grace + Duration::from_secs(2), done_rx.recv()).await;
}

// ---- built-in services -------------------------------------------------------------------------------
pub mod pb {
    #[derive(Clone, PartialEq, prost::Message)] pub struct SayRequest { #[prost(string, tag = "1")] pub text: String }
    #[derive(Clone, PartialEq, prost::Message)] pub struct SayReply {
        #[prost(string, tag = "1")] pub text: String, #[prost(uint32, tag = "2")] pub seq: u32,
        #[prost(string, tag = "3")] pub key_exchange: String, #[prost(string, tag = "4")] pub forwarded_key_exchange: String }
    #[derive(Clone, PartialEq, prost::Message)] pub struct RepeatRequest { #[prost(string, tag = "1")] pub text: String, #[prost(uint32, tag = "2")] pub count: u32, #[prost(uint32, tag = "3")] pub interval_ms: u32 }
    #[derive(Clone, PartialEq, prost::Message)] pub struct CollectReply {
        #[prost(uint32, tag = "1")] pub count: u32, #[prost(uint64, tag = "2")] pub bytes: u64, #[prost(string, tag = "3")] pub first: String,
        #[prost(string, tag = "4")] pub key_exchange: String, #[prost(string, tag = "5")] pub forwarded_key_exchange: String }

    #[derive(Clone, PartialEq, prost::Message)] pub struct HealthCheckRequest { #[prost(string, tag = "1")] pub service: String }
    #[derive(Clone, PartialEq, prost::Message)] pub struct HealthCheckResponse { #[prost(int32, tag = "1")] pub status: i32 }

    #[derive(Clone, PartialEq, prost::Message)] pub struct ServerReflectionRequest {
        #[prost(string, tag = "1")] pub host: String,
        #[prost(oneof = "reflection_request::MessageRequest", tags = "3, 4, 5, 6, 7")] pub message_request: Option<reflection_request::MessageRequest> }
    pub mod reflection_request {
        #[derive(Clone, PartialEq, prost::Oneof)] pub enum MessageRequest {
            #[prost(string, tag = "3")] FileByFilename(String), #[prost(string, tag = "4")] FileContainingSymbol(String),
            #[prost(message, tag = "5")] FileContainingExtension(super::ExtensionRequest), #[prost(string, tag = "6")] AllExtensionNumbersOfType(String),
            #[prost(string, tag = "7")] ListServices(String) }
    }
    #[derive(Clone, PartialEq, prost::Message)] pub struct ExtensionRequest { #[prost(string, tag = "1")] pub containing_type: String, #[prost(int32, tag = "2")] pub extension_number: i32 }
    #[derive(Clone, PartialEq, prost::Message)] pub struct ServerReflectionResponse {
        #[prost(string, tag = "1")] pub valid_host: String,
        #[prost(message, optional, tag = "2")] pub original_request: Option<ServerReflectionRequest>,
        #[prost(oneof = "reflection_response::MessageResponse", tags = "4, 5, 6, 7")] pub message_response: Option<reflection_response::MessageResponse> }
    pub mod reflection_response {
        #[derive(Clone, PartialEq, prost::Oneof)] pub enum MessageResponse {
            #[prost(message, tag = "4")] FileDescriptorResponse(super::FileDescriptorResponse), #[prost(message, tag = "5")] AllExtensionNumbersResponse(super::ExtensionNumberResponse),
            #[prost(message, tag = "6")] ListServicesResponse(super::ListServiceResponse), #[prost(message, tag = "7")] ErrorResponse(super::ErrorResponse) }
    }
    #[derive(Clone, PartialEq, prost::Message)] pub struct FileDescriptorResponse { #[prost(bytes = "vec", repeated, tag = "1")] pub file_descriptor_proto: Vec<Vec<u8>> }
    #[derive(Clone, PartialEq, prost::Message)] pub struct ExtensionNumberResponse { #[prost(string, tag = "1")] pub base_type_name: String, #[prost(int32, repeated, tag = "2")] pub extension_number: Vec<i32> }
    #[derive(Clone, PartialEq, prost::Message)] pub struct ListServiceResponse { #[prost(message, repeated, tag = "1")] pub service: Vec<ServiceResponse> }
    #[derive(Clone, PartialEq, prost::Message)] pub struct ServiceResponse { #[prost(string, tag = "1")] pub name: String }
    #[derive(Clone, PartialEq, prost::Message)] pub struct ErrorResponse { #[prost(int32, tag = "1")] pub error_code: i32, #[prost(string, tag = "2")] pub error_message: String }
}
use pb::*;

fn dec<M: prost::Message + Default>(b: &Bytes) -> Result<M, Status> { M::decode(b.clone()).map_err(|e| Status::new(code::INVALID_ARGUMENT, format!("cannot decode request: {e}"))) }
fn enc<M: prost::Message>(m: &M) -> Bytes { Bytes::from(m.encode_to_vec()) }

static ECHO_CANCELLED: AtomicU64 = AtomicU64::new(0);
/// How many Echo calls ended because the client went away (demo/test hook).
pub fn echo_cancelled() -> u64 { ECHO_CANCELLED.load(Ordering::Relaxed) }

/// Counts a cancellation when dropped before the call finished.
struct CancelNote { done: bool }
impl Drop for CancelNote { fn drop(&mut self) { if !self.done { ECHO_CANCELLED.fetch_add(1, Ordering::Relaxed); } } }

fn builtin_echo(b: GrpcServerBuilder) -> GrpcServerBuilder {
    fn kx(ctx: &Ctx) -> (String, String) { (ctx.key_exchange.clone(), ctx.metadata_str("x-unicomm-key-exchange").unwrap_or("").to_string()) }
    b.unary("unicomm.demo.Echo/Say", |ctx, m| async move {
        let r: SayRequest = dec(&m)?;
        if let Some(ms) = r.text.strip_prefix("sleep:").and_then(|s| s.parse::<u64>().ok()) {
            let mut note = CancelNote { done: false };
            tokio::select! { _ = tokio::time::sleep(Duration::from_millis(ms)) => note.done = true, _ = ctx.cancelled() => return Err(Status::new(code::CANCELLED, "cancelled")) }
        }
        if let Some(c) = r.text.strip_prefix("fail:").and_then(|s| s.parse::<i32>().ok()) { return Err(Status::new(c, "requested failure")); }
        let (key_exchange, forwarded_key_exchange) = kx(&ctx);
        Ok(enc(&SayReply { text: r.text, seq: 0, key_exchange, forwarded_key_exchange }))
    })
    .server_stream("unicomm.demo.Echo/Repeat", |ctx, m| async move {
        let r: RepeatRequest = dec(&m)?;
        let (key_exchange, forwarded_key_exchange) = kx(&ctx);
        let n = r.count.min(1_000_000);
        let st = (1u32, CancelNote { done: false });
        Ok(stream::unfold(st, move |(i, note)| {
            let (r, k1, k2) = (r.clone(), key_exchange.clone(), forwarded_key_exchange.clone());
            async move {
                if i > n { let mut note = note; note.done = true; return None; }
                if i > 1 && r.interval_ms > 0 { tokio::time::sleep(Duration::from_millis(r.interval_ms as u64)).await; }
                Some((Ok(enc(&SayReply { text: r.text.clone(), seq: i, key_exchange: k1, forwarded_key_exchange: k2 })), (i + 1, note)))
            }
        }).boxed())
    })
    .client_stream("unicomm.demo.Echo/Collect", |ctx, mut inb| async move {
        let (mut count, mut bytes, mut first) = (0u32, 0u64, String::new());
        while let Some(m) = inb.next().await {
            let r: SayRequest = dec(&m?)?;
            if count == 0 { first = r.text.chars().take(64).collect(); }
            count += 1; bytes += r.text.len() as u64;
        }
        let (key_exchange, forwarded_key_exchange) = kx(&ctx);
        Ok(enc(&CollectReply { count, bytes, first, key_exchange, forwarded_key_exchange }))
    })
    .bidi("unicomm.demo.Echo/Chat", |ctx, inb| async move {
        let (key_exchange, forwarded_key_exchange) = kx(&ctx);
        Ok(inb.enumerate().map(move |(i, m)| {
            let r: SayRequest = dec(&m?)?;
            Ok(enc(&SayReply { text: r.text, seq: i as u32 + 1, key_exchange: key_exchange.clone(), forwarded_key_exchange: forwarded_key_exchange.clone() }))
        }).boxed())
    })
}

/// Health statuses (grpc.health.v1.ServingStatus): 1 SERVING, 2 NOT_SERVING, 3 SERVICE_UNKNOWN.
fn builtin_health(b: GrpcServerBuilder, names: Vec<String>) -> GrpcServerBuilder {
    let known: Arc<RwLock<BTreeMap<String, i32>>> = Arc::new(RwLock::new(names.into_iter().map(|n| (n, 1)).chain([(String::new(), 1)]).collect()));
    let (k1, k2) = (known.clone(), known);
    b.unary("grpc.health.v1.Health/Check", move |_ctx, m| { let k = k1.clone(); async move {
        let r: HealthCheckRequest = dec(&m)?;
        match k.read().unwrap().get(&r.service) { Some(s) => Ok(enc(&HealthCheckResponse { status: *s })), None => Err(Status::new(code::NOT_FOUND, format!("unknown service {:?}", r.service))) }
    } })
    .server_stream("grpc.health.v1.Health/Watch", move |_ctx, m| { let k = k2.clone(); async move {
        let r: HealthCheckRequest = dec(&m)?;
        Ok(stream::unfold(None::<i32>, move |last| {
            let (k, svc) = (k.clone(), r.service.clone());
            async move {
                loop {
                    let cur = k.read().unwrap().get(&svc).copied().unwrap_or(3);
                    if last != Some(cur) { return Some((Ok(enc(&HealthCheckResponse { status: cur })), Some(cur))); }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            }
        }).boxed())
    } })
}

fn file_closure(f: &prost_reflect::FileDescriptor, out: &mut Vec<Vec<u8>>, seen: &mut BTreeSet<String>) {
    if !seen.insert(f.name().to_string()) { return; }
    out.push(f.file_descriptor_proto().encode_to_vec());
    for d in f.dependencies() { file_closure(&d, out, seen); }
}

fn reflect(pool: &prost_reflect::DescriptorPool, names: &[String], req: ServerReflectionRequest) -> ServerReflectionResponse {
    use reflection_request::MessageRequest as Rq;
    use reflection_response::MessageResponse as Rs;
    let err = |c: i32, m: String| Rs::ErrorResponse(ErrorResponse { error_code: c, error_message: m });
    let file = |f: Option<prost_reflect::FileDescriptor>, what: &str| match f {
        Some(f) => { let (mut v, mut s) = (vec![], BTreeSet::new()); file_closure(&f, &mut v, &mut s); Rs::FileDescriptorResponse(FileDescriptorResponse { file_descriptor_proto: v }) }
        None => err(code::NOT_FOUND, format!("{what} not found")),
    };
    let resp = match req.message_request.clone() {
        Some(Rq::ListServices(_)) => Rs::ListServicesResponse(ListServiceResponse { service: names.iter().map(|n| ServiceResponse { name: n.clone() }).collect() }),
        Some(Rq::FileByFilename(n)) => file(pool.get_file_by_name(&n), &n),
        Some(Rq::FileContainingSymbol(s)) => {
            let f = pool.get_service_by_name(&s).map(|x| x.parent_file())
                .or_else(|| pool.get_message_by_name(&s).map(|x| x.parent_file()))
                .or_else(|| pool.get_enum_by_name(&s).map(|x| x.parent_file()))
                .or_else(|| pool.services().find(|sv| sv.methods().any(|m| m.full_name() == s)).map(|sv| sv.parent_file()));
            file(f, &s)
        }
        Some(Rq::FileContainingExtension(e)) => file(pool.get_message_by_name(&e.containing_type).and_then(|m| m.extensions().find(|x| x.number() as i32 == e.extension_number).map(|x| x.parent_file())), &e.containing_type),
        Some(Rq::AllExtensionNumbersOfType(t)) => match pool.get_message_by_name(&t) {
            Some(m) => Rs::AllExtensionNumbersResponse(ExtensionNumberResponse { base_type_name: t, extension_number: m.extensions().map(|x| x.number() as i32).collect() }),
            None => err(code::NOT_FOUND, format!("{t} not found")),
        },
        None => err(code::INVALID_ARGUMENT, "empty reflection request".into()),
    };
    ServerReflectionResponse { valid_host: req.host.clone(), original_request: Some(req), message_response: Some(resp) }
}

fn builtin_reflection(b: GrpcServerBuilder, names: Vec<String>, pool: prost_reflect::DescriptorPool) -> GrpcServerBuilder {
    let mut b = b;
    for svc in ["grpc.reflection.v1.ServerReflection", "grpc.reflection.v1alpha.ServerReflection"] {
        let (names, pool) = (names.clone(), pool.clone());
        b = b.bidi(&format!("{svc}/ServerReflectionInfo"), move |_ctx, inb| { let (names, pool) = (names.clone(), pool.clone()); async move {
            Ok(inb.map(move |m| { let req: ServerReflectionRequest = dec(&m?)?; Ok(enc(&reflect(&pool, &names, req))) }).boxed())
        } });
    }
    b
}

// ---- mock services from a descriptor set -------------------------------------------------------------
fn json_to_msg(d: &prost_reflect::MessageDescriptor, v: &serde_json::Value) -> Result<Bytes> {
    let m = prost_reflect::DynamicMessage::deserialize(d.clone(), v.clone()).map_err(|e| anyhow!("mock response for {}: {e}", d.full_name()))?;
    Ok(Bytes::from(m.encode_to_vec()))
}

impl GrpcServerBuilder {
    /// Serves every method of a FileDescriptorSet with canned JSON responses (proto3 JSON). mocks maps "pkg.Svc/Method" (or
    /// "pkg.Svc.Method") to a response object; for server-streaming and bidi methods an array is a sequence of responses
    /// (bidi: one per request, cycling). {"_grpc_error": {"code": 5, "message": "..."}} makes the method fail. Methods
    /// without a mock answer UNIMPLEMENTED. The descriptors are also served by reflection.
    pub fn mock_services(mut self, desc: impl Into<Bytes>, mocks: &serde_json::Map<String, serde_json::Value>) -> Result<Self> {
        let desc: Bytes = desc.into();
        let mut pool = prost_reflect::DescriptorPool::new();
        pool.decode_file_descriptor_set(desc.clone()).map_err(|e| anyhow!("bad descriptor set: {e}"))?;
        let norm = |k: &str| { let k = k.trim_start_matches('/'); if k.contains('/') { k.to_string() } else { match k.rsplit_once('.') { Some((a, b)) => format!("{a}/{b}"), None => k.to_string() } } };
        let mocks: BTreeMap<String, serde_json::Value> = mocks.iter().map(|(k, v)| (norm(k), v.clone())).collect();
        let mut used = BTreeSet::new();
        for svc in pool.services() {
            for m in svc.methods() {
                let path = format!("{}/{}", svc.full_name(), m.name());
                let (inp, outp, cs, ss) = (m.input(), m.output(), m.is_client_streaming(), m.is_server_streaming());
                let spec = mocks.get(&path).cloned();
                if spec.is_some() { used.insert(path.clone()); }
                let resp: Result<Vec<Bytes>, Status> = match spec {
                    None => Err(Status::new(code::UNIMPLEMENTED, format!("no mock for {path} (pass --mock / --mock-file)"))),
                    Some(v) => match v.get("_grpc_error") {
                        Some(e) => Err(Status::new(e["code"].as_i64().unwrap_or(2) as i32, e["message"].as_str().unwrap_or(""))),
                        None => { let items = match v { serde_json::Value::Array(a) if ss => a, o => vec![o] }; Ok(items.iter().map(|x| json_to_msg(&outp, x)).collect::<Result<Vec<_>>>()?) }
                    },
                };
                let kind = match (cs, ss) { (false, false) => Kind::Unary, (false, true) => Kind::ServerStream, (true, false) => Kind::ClientStream, (true, true) => Kind::Bidi };
                let check = move |inp: &prost_reflect::MessageDescriptor, b: Bytes| prost_reflect::DynamicMessage::decode(inp.clone(), b).map(|_| ()).map_err(|e| Status::new(code::INVALID_ARGUMENT, format!("request does not match {}: {e}", inp.full_name())));
                let f: HandlerFn = Arc::new(move |_ctx, mut inb: MsgStream| {
                    let (inp, resp) = (inp.clone(), resp.clone());
                    async move {
                        if kind == Kind::Bidi {
                            let resp = resp?;
                            if resp.is_empty() { return Ok(stream::empty().boxed()); }
                            return Ok(inb.enumerate().map(move |(i, m)| { check(&inp, m?)?; Ok(resp[i % resp.len()].clone()) }).boxed());
                        }
                        while let Some(m) = inb.next().await { check(&inp, m?)?; }
                        Ok(stream::iter(resp?.into_iter().map(Ok)).boxed())
                    }.boxed()
                });
                self = self.add(&path, kind, f);
            }
        }
        if let Some(k) = mocks.keys().find(|k| !used.contains(*k)) { bail!("mock {k:?} matches no method in the descriptor set"); }
        self.descriptors.push(desc);
        self.health = true; self.reflection = true;
        Ok(self)
    }
}

// ---- forwarding to a backend gRPC server -------------------------------------------------------------
type BoxErr = Box<dyn std::error::Error + Send + Sync>;
type BackBody = http_body_util::combinators::UnsyncBoxBody<Bytes, BoxErr>;
type BackSender = hyper::client::conn::http2::SendRequest<BackBody>;

fn pct_decode(s: &str) -> String {
    let b = s.as_bytes();
    let (mut o, mut i) = (Vec::new(), 0);
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() && s.is_char_boundary(i + 1) && s.is_char_boundary(i + 3) { if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) { o.push(v); i += 3; continue; } }
        o.push(b[i]); i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}
fn status_from(h: &HeaderMap) -> Option<Status> {
    let c: i32 = h.get("grpc-status")?.to_str().ok()?.parse().ok()?;
    Some(Status::new(c, h.get("grpc-message").and_then(|v| v.to_str().ok()).map(pct_decode).unwrap_or_default()))
}

/// Forwards every call this server has no local handler for to an upstream gRPC server over h2 (h2c or TLS), streaming both
/// ways, with the upstream's grpc-status and message passed back in the trailers. Request metadata is forwarded (plus
/// x-unicomm-key-exchange = this connection's group); the backend's initial response metadata is not.
pub struct Backend { authority: String, tls: Option<(tokio_rustls::TlsConnector, rustls::pki_types::ServerName<'static>)>, slot: tokio::sync::Mutex<Option<BackSender>>, max_recv: usize }
impl Backend {
    /// target: host:port or h2c://host:port (plain h2), https://host:port (TLS, ALPN h2; policy decides the key exchange).
    pub fn new(target: &str, policy: Policy, cacert: Option<&str>) -> Result<Arc<Backend>> {
        let tls = target.starts_with("https://") || target.starts_with("tls://");
        let rest = target.split_once("://").map(|x| x.1).unwrap_or(target).trim_end_matches('/');
        let host = rest.rsplit_once(':').map(|x| x.0).ok_or_else(|| anyhow!("--backend needs host:port, got {target:?}"))?.trim_matches(|c| c == '[' || c == ']').to_string();
        let tls = if tls {
            let cfg = client_tls_auth(policy.kx(), cacert, cacert.is_none(), &[b"h2"], None)?;
            Some((tokio_rustls::TlsConnector::from(cfg), rustls::pki_types::ServerName::try_from(host).map_err(|e| anyhow!("bad backend host: {e}"))?))
        } else { None };
        Ok(Arc::new(Backend { authority: rest.to_string(), tls, slot: tokio::sync::Mutex::new(None), max_recv: 16 << 20 }))
    }
    async fn sender(&self, fresh: bool) -> Result<BackSender, Status> {
        let mut g = self.slot.lock().await;
        if !fresh { if let Some(s) = g.as_ref() { if !s.is_closed() { return Ok(s.clone()); } } }
        let un = |m: String| Status::new(code::UNAVAILABLE, m);
        let tcp = match tokio::time::timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(&self.authority)).await {
            Ok(Ok(t)) => t, Ok(Err(e)) => return Err(un(format!("backend {}: {e}", self.authority))), Err(_) => return Err(un(format!("backend {}: connect timed out", self.authority))),
        };
        let _ = tcp.set_nodelay(true);
        let b = || { let mut b = hyper::client::conn::http2::Builder::new(TokioExecutor::new()); b.initial_stream_window_size(1 << 20).initial_connection_window_size(4 << 20); b };
        let sender = match &self.tls {
            None => { let (s, c) = b().handshake(TokioIo::new(tcp)).await.map_err(|e| un(format!("backend h2 handshake: {e}")))?; tokio::spawn(async move { let _ = c.await; }); s }
            Some((conn, name)) => {
                let t = conn.connect(name.clone(), tcp).await.map_err(|e| un(format!("backend TLS: {e}")))?;
                if t.get_ref().1.alpn_protocol() != Some(b"h2".as_slice()) { return Err(un("backend did not negotiate h2".into())); }
                let (s, c) = b().handshake(TokioIo::new(t)).await.map_err(|e| un(format!("backend h2 handshake: {e}")))?; tokio::spawn(async move { let _ = c.await; }); s
            }
        };
        *g = Some(sender.clone());
        Ok(sender)
    }
    fn handler(self: &Arc<Self>) -> HandlerFn { let be = self.clone(); Arc::new(move |ctx, inb| { let be = be.clone(); async move { be.call(ctx, inb).await }.boxed() }) }

    async fn call(&self, ctx: Ctx, inb: MsgStream) -> Result<MsgStream, Status> {
        let body: BackBody = http_body_util::StreamBody::new(inb.map(|r| r.map(|b| Frame::data(frame_msg(&b))).map_err(|s| Box::new(s) as BoxErr))).boxed_unsync();
        let mut rb = Request::post(format!("{}://{}{}", if self.tls.is_some() { "https" } else { "http" }, self.authority, ctx.method)).version(http::Version::HTTP_2);
        for (k, v) in ctx.metadata.iter() {
            let n = k.as_str();
            if matches!(n, "host" | "te" | "connection" | "keep-alive" | "transfer-encoding" | "content-length" | "grpc-timeout" | "grpc-encoding" | "grpc-accept-encoding" | "upgrade" | "proxy-connection") || n.starts_with("x-unicomm-") { continue; }
            rb = rb.header(k, v);
        }
        rb = rb.header("te", "trailers").header("x-unicomm-key-exchange", ctx.key_exchange.as_str());
        if let Some(dl) = ctx.deadline { rb = rb.header("grpc-timeout", format!("{}m", dl.saturating_duration_since(Instant::now()).as_millis().max(1).min(99_999_999))); }
        if let Some(p) = ctx.peer { rb = rb.header("x-forwarded-for", p.ip().to_string()); }
        let req = rb.body(body).map_err(|e| Status::new(code::INTERNAL, e.to_string()))?;
        let mut fresh = false;
        let (mut s, resp);
        loop {
            s = self.sender(fresh).await?;
            match s.ready().await { Ok(()) => { resp = s.send_request(req).await.map_err(|e| Status::new(code::UNAVAILABLE, format!("backend: {e}")))?; break; } Err(e) => { if fresh { return Err(Status::new(code::UNAVAILABLE, format!("backend: {e}"))); } fresh = true; } }
        }
        let (parts, body) = resp.into_parts();
        if let Some(st) = status_from(&parts.headers) { return if st.code == 0 { Ok(stream::empty().boxed()) } else { Err(st) }; } // trailers-only
        if parts.status != StatusCode::OK { return Err(Status::new(code::UNAVAILABLE, format!("backend answered HTTP {}", parts.status))); }
        let slot: TrailerSlot = Arc::new(std::sync::Mutex::new(None));
        let tail = { let slot = slot.clone(); stream::once(async move {
            let t = slot.lock().unwrap().take();
            match t.as_ref().and_then(status_from) { Some(s) if s.code != 0 => Some(Err(s)), Some(_) => None, None => Some(Err(Status::new(code::UNKNOWN, "backend ended the call without grpc-status"))) }
        }).filter_map(|x| async move { x }) };
        Ok(decode_stream_t(body, self.max_recv, ConnBudget::new(0), Some(slot)).chain(tail).boxed())
    }
}

impl GrpcServerBuilder {
    /// Forward every method without a local handler to this backend.
    pub fn backend(mut self, b: &Arc<Backend>) -> Self { self.fallback = Some(b.handler()); self }
}

// ---- CLI ---------------------------------------------------------------------------------------------
const USAGE: &str = "unicomm grpc serve: gRPC server over post-quantum TLS (ALPN h2), logging every call
  what to serve (combine; default --echo when none given):
  --echo                 built-in unicomm.demo.Echo + health + reflection
  --desc FILE            FileDescriptorSet (protoc --include_imports --descriptor_set_out): serve its services with mock responses (repeatable)
  --mock JSON            {\"pkg.Svc/Method\": {response json}, ...}   (array = response sequence for streaming methods)
  --mock-file FILE       the same JSON from a file (repeatable)
  --backend TARGET       forward every other call to a gRPC server: host:port or h2c://host:port (plain h2), https://host:port (TLS)
  --backend-ca FILE      CA for an https:// backend
  --config FILE          unicomm-grpc.json (desc, listen, policy, defaults, methods, backend, record); hot-reloaded on change
  --no-watch             do not hot-reload --config (reload is on by default; --watch is accepted)
  --seed N               deterministic generated data
  --latency MS --jitter MS --error-rate F   defaults for every method
  --stream-count N --stream-interval MS     generated server-stream length / spacing
  --no-generate          unconfigured methods answer UNIMPLEMENTED instead of generated data
  --chaos [--chaos-rate F]   random UNAVAILABLE / DEADLINE_EXCEEDED / dropped streams (default 20% of calls)
  --http-backend URL     answer methods by calling this REST API (google.api.http annotations, --map, or POST /pkg.Svc/Method)
  --http-ca FILE         CA for an https:// --http-backend
  --map 'pkg.Svc/Method=GET /users/{id}'   explicit REST mapping (repeatable)
  --forward-header NAME  copy this gRPC metadata key to the HTTP call (repeatable)
  --record DIR           store every call forwarded to a backend as JSON, plus DIR/unicomm-grpc.json to edit
  --replay DIR           serve recorded calls (same method + request); others fall back
  --admin ADDR           read-only JSON admin: /health /methods /calls /config /connections, POST /reset (plain on loopback, else TLS; --admin-tls forces TLS)
  --crud                 stateful CRUD: bind GetX/ListX/CreateX/UpdateX/DeleteX to in-memory tables (see tables and bindings in the config)
  --state-file FILE      persist CRUD tables to FILE after every change, load it at start
  --cors                 permissive CORS (preflight, exposed grpc-status headers) for gRPC-Web in a browser
  --no-log               do not print one JSON line per call
  --listen ADDR          default 127.0.0.1:50051
  --policy NAME          hybrid (default), pq-required, cnsa2, classical
  --cert F --key F       PEM chain + key (default: local dev CA in --cert-dir)
  --cert-dir DIR         default certs
  --client-ca F          require client certificates signed by this CA (mTLS)
  --h2c                  cleartext h2 (prior knowledge), no TLS: for an upstream behind unicomm serve
  --max-message-size N   bytes per message, both directions (default 16777216)
  --max-streams N        concurrent calls per connection (default 128)
  --max-conn-bytes N     request bytes one connection may send in total (default unlimited)
  --grace SECONDS        drain time on shutdown (default 10)";

pub async fn run(args: Vec<String>) -> Result<()> {
    let mut o = ListenOpts::default();
    let (mut max_msg, mut max_streams, mut max_conn) = (16usize << 20, 128u32, 0u64);
    let (mut cert, mut key) = (None, None);
    let (mut echo, mut descs, mut mocks, mut backend, mut backend_ca, mut log) = (false, Vec::<String>::new(), serde_json::Map::new(), None::<String>, None::<String>, true);
    let mut sim = SimOpts::default();
    let mut cors = false;
    let (mut listen_set, mut policy_set) = (false, false);
    let mut add_mock = |text: &str| -> Result<()> { match serde_json::from_str::<serde_json::Value>(text)? { serde_json::Value::Object(m) => { mocks.extend(m); Ok(()) } _ => bail!("mock JSON must be an object") } };
    let mut it = args.into_iter().peekable();
    if matches!(it.peek().map(String::as_str), Some("serve")) { it.next(); }
    while let Some(a) = it.next() {
        let (k, inline) = match a.split_once('=') { Some((k, v)) if k.starts_with("--") => (k.to_string(), Some(v.to_string())), _ => (a.clone(), None) };
        let mut val = |name: &str| -> Result<String> { inline.clone().or_else(|| it.next()).ok_or_else(|| anyhow!("{name} needs a value")) };
        match k.as_str() {
            "-h" | "--help" => { println!("{USAGE}"); return Ok(()); }
            "--listen" => { o.listen = val("--listen")?; listen_set = true; }
            "--policy" => { let p = val("--policy")?; o.policy = Policy::parse(&p).ok_or_else(|| anyhow!("unknown --policy {p:?}: hybrid, pq-required, cnsa2, classical"))?; policy_set = true; }
            "--cors" => cors = true,
            "--crud" => sim.crud = true,
            "--state-file" => sim.state_file = Some(val("--state-file")?),
            "--config" => sim.config_path = Some(val("--config")?),
            "--watch" => sim.no_watch = false,
            "--no-watch" => sim.no_watch = true,
            "--seed" => sim.seed = Some(val("--seed")?.parse()?),
            "--latency" => sim.latency_ms = Some(val("--latency")?.parse()?),
            "--jitter" => sim.jitter_ms = Some(val("--jitter")?.parse()?),
            "--error-rate" => sim.error_rate = Some(val("--error-rate")?.parse()?),
            "--stream-count" => sim.stream_count = Some(val("--stream-count")?.parse()?),
            "--stream-interval" => sim.stream_interval_ms = Some(val("--stream-interval")?.parse()?),
            "--no-generate" => sim.generate = Some(false),
            "--simulate" => sim.simulate = true,
            "--chaos" => { if sim.chaos.is_none() { sim.chaos = Some(0.2); } }
            "--chaos-rate" => sim.chaos = Some(val("--chaos-rate")?.parse()?),
            "--http-backend" => sim.http_backend = Some(val("--http-backend")?),
            "--http-ca" => sim.http_ca = Some(val("--http-ca")?),
            "--map" => sim.maps.push(val("--map")?),
            "--forward-header" => sim.forward_headers.push(val("--forward-header")?.to_ascii_lowercase()),
            "--record" => sim.record = Some(val("--record")?),
            "--replay" => sim.replay = Some(val("--replay")?),
            "--admin" => sim.admin = Some(val("--admin")?),
            "--admin-tls" => sim.admin_tls = true,
            "--cert" => cert = Some(val("--cert")?),
            "--key" => key = Some(val("--key")?),
            "--cert-dir" => o.cert_dir = Some(val("--cert-dir")?),
            "--client-ca" => o.client_ca = Some(val("--client-ca")?),
            "--h2c" => o.tls = false,
            "--echo" => echo = true,
            "--desc" => descs.push(val("--desc")?),
            "--mock" => add_mock(&val("--mock")?)?,
            "--mock-file" => { let p = val("--mock-file")?; add_mock(&std::fs::read_to_string(&p).map_err(|e| anyhow!("{p}: {e}"))?)? }
            "--backend" => backend = Some(val("--backend")?),
            "--backend-ca" => backend_ca = Some(val("--backend-ca")?),
            "--no-log" => log = false,
            "--max-message-size" => max_msg = val("--max-message-size")?.parse()?,
            "--max-streams" => max_streams = val("--max-streams")?.parse()?,
            "--max-conn-bytes" => max_conn = val("--max-conn-bytes")?.parse()?,
            "--grace" => o.grace = Duration::from_secs(val("--grace")?.parse()?),
            other => bail!("unknown option {other:?}
{USAGE}"),
        }
    }
    o.cert = match (cert, key) { (Some(c), Some(k)) => Some((c, k)), (None, None) => None, _ => bail!("--cert and --key go together") };
    if o.cert_dir.is_none() { o.cert_dir = Some("certs".into()); }
    let use_sim = sim.config_path.is_some() || !descs.is_empty();
    if !use_sim && (sim.http_backend.is_some() || !sim.maps.is_empty() || sim.record.is_some() || sim.replay.is_some() || sim.admin.is_some()) { bail!("--http-backend, --map, --record, --replay and --admin need --desc or --config"); }
    if !echo && !use_sim && backend.is_none() { echo = true; }
    if !mocks.is_empty() && !use_sim { bail!("--mock needs --desc"); }
    let mut b = GrpcServer::builder().with_health().max_message_size(max_msg).max_concurrent_streams(max_streams).max_connection_bytes(max_conn).log_calls(log);
    if echo { b = b.with_builtin(); }
    b = b.cors(cors);
    if use_sim {
        let (cfg, _) = sim::effective(&sim)?;
        if !listen_set { if let Some(l) = &cfg.listen { o.listen = l.clone(); } }
        if !policy_set { if let Some(p) = cfg.policy.as_deref() { o.policy = Policy::parse(p).ok_or_else(|| anyhow!("config policy {p:?} is not hybrid, pq-required, cnsa2 or classical"))?; } }
        for d in &descs { sim.descs.push(std::fs::read(d).map_err(|e| anyhow!("{d}: {e}"))?); }
        sim.desc_paths = descs.clone();
        sim.mocks = mocks;
        sim.grpc_backend = backend.clone();
        sim.backend_ca = backend_ca.clone();
        sim.policy = Some(o.policy);
        let ss = sim::serve(b, sim, o.clone()).await?;
        let services = ss.engine.services_all();
        event(serde_json::json!({"ts": now_ms(), "event": "ready", "service": "unicomm-grpc-server", "listen": ss.addr.to_string(), "port": ss.addr.port(),
            "policy": o.policy.name(), "tls": o.tls, "backend": backend, "mocked_descriptors": descs, "mtls": o.client_ca.is_some(), "services": services, "max_message_size": max_msg, "ca": ss.ca,
            "admin": ss.admin_addr.map(|a| a.to_string()), "summary": ss.engine.summary(), "methods": ss.engine.modes().into_iter().map(|(m, k)| serde_json::json!({"method": m, "mode": k})).collect::<Vec<_>>()}));
        shutdown_signal().await;
        event(serde_json::json!({"ts": now_ms(), "event": "shutdown", "grace_secs": o.grace.as_secs()}));
        ss.stop().await;
        return Ok(());
    }
    if let Some(t) = &backend { b = b.backend(&Backend::new(t, o.policy, backend_ca.as_deref())?); }
    let server = b.build()?;
    let services = server.services();
    let run = start(server, o.clone()).await?;
    event(serde_json::json!({"ts": now_ms(), "event": "ready", "service": "unicomm-grpc-server", "listen": run.addr.to_string(), "port": run.addr.port(),
        "policy": o.policy.name(), "tls": o.tls, "backend": backend, "mocked_descriptors": descs, "mtls": o.client_ca.is_some(), "services": services, "max_message_size": max_msg, "ca": run.ca}));
    shutdown_signal().await;
    event(serde_json::json!({"ts": now_ms(), "event": "shutdown", "grace_secs": o.grace.as_secs()}));
    run.stop().await;
    Ok(())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        if let Ok(mut t) = signal(SignalKind::terminate()) { tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = t.recv() => {} } return; }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[allow(dead_code)]
fn _assert_stream<S: Stream>(_: &S) {}
