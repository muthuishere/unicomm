//! gRPC client on hyper's HTTP/2 (no tonic): TLS through the crate's policy-aware rustls setup, so every
//! connection knows (and can print) its negotiated key exchange.
use super::frame::*;
use crate::{client_tls, is_pq, Policy};
use base64::Engine;
use bytes::Bytes;
use futures_util::{stream::BoxStream, StreamExt};
use http_body_util::{BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::ServerName;
use std::{convert::Infallible, time::Duration};
use tokio::{net::TcpStream, sync::mpsc, task::JoinHandle, time::Instant};

type ReqBody = StreamBody<BoxStream<'static, Result<Frame<Bytes>, Infallible>>>;

/// Connection and per-call settings.
///
/// Connection fields (used by [Client::connect]): policy, cacert, plaintext, server_name, print_kx.
/// Call fields (used by every call, taken from the options passed to [Client::call]): timeout, metadata,
/// max_message_size, verbose.
#[derive(Clone, Debug)]
pub struct CallOptions {
    /// TLS policy: hybrid (default), pq-required, cnsa2 or classical.
    pub policy: Policy,
    /// Extra trusted CA (PEM file); the OS roots are always trusted too.
    pub cacert: Option<String>,
    /// h2c (HTTP/2 prior knowledge, no TLS). Refused for pq-required and cnsa2.
    pub plaintext: bool,
    /// Deadline for the whole call: sent as grpc-timeout and enforced locally (DEADLINE_EXCEEDED).
    pub timeout: Option<Duration>,
    /// Request metadata (name, value). Names ending in -bin carry base64 text (padded or not), sent unpadded.
    pub metadata: Vec<(String, String)>,
    /// Largest message accepted from the server and sent to it (checked before any allocation on receive).
    pub max_message_size: usize,
    /// Print request and response headers/trailers to stderr (curl -v style).
    pub verbose: bool,
    /// SNI / certificate name when it differs from the host in the address.
    pub server_name: Option<String>,
    /// Print "* h2 key_exchange=... post_quantum=... policy=..." to stderr after connecting.
    pub print_kx: bool,
}

impl Default for CallOptions {
    fn default() -> Self {
        CallOptions { policy: Policy::DEFAULT, cacert: None, plaintext: false, timeout: None, metadata: Vec::new(),
            max_message_size: DEFAULT_MAX_MESSAGE, verbose: false, server_name: None, print_kx: false }
    }
}

/// What the TLS handshake negotiated.
#[derive(Clone, Debug)]
pub struct ConnInfo {
    /// "h2" (TLS) or "h2c" (plaintext).
    pub protocol: &'static str,
    pub key_exchange: String,
    pub cipher: String,
    pub post_quantum: bool,
    pub policy: Policy,
}
impl ConnInfo {
    /// The line printed to stderr, same shape as unicomm curl.
    pub fn line(&self) -> String {
        format!("* {} key_exchange={} cipher={} post_quantum={} policy={}", self.protocol, self.key_exchange, self.cipher, self.post_quantum, self.policy.name())
    }
}

/// Plaintext or policy-refused connection (the CLI maps this to exit code 3).
#[derive(Debug)]
pub struct PolicyRefused(pub String);
impl std::fmt::Display for PolicyRefused { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.0) } }
impl std::error::Error for PolicyRefused {}

/// A multiplexed HTTP/2 connection to one gRPC server. Cheap to clone; clones share the connection.
#[derive(Clone)]
pub struct Client {
    sender: http2::SendRequest<ReqBody>,
    authority: String,
    scheme: &'static str,
    info: ConnInfo,
}

/// "host:port" or "[v6]:port" to (host, port).
pub fn split_host_port(addr: &str) -> anyhow::Result<(String, u16)> {
    let addr = addr.trim_start_matches("https://").trim_start_matches("http://").trim_end_matches('/');
    let (h, p) = addr.rsplit_once(':').ok_or_else(|| anyhow::anyhow!("address must be HOST:PORT, got {addr:?}"))?;
    Ok((h.trim_matches(|c| c == '[' || c == ']').to_string(), p.parse().map_err(|_| anyhow::anyhow!("bad port in {addr:?}"))?))
}

fn chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut c = e.source();
    while let Some(x) = c { let t = x.to_string(); if !s.contains(&t) { s.push_str(": "); s.push_str(&t); } c = x.source(); }
    s
}

async fn h2_over<I>(io: I) -> anyhow::Result<http2::SendRequest<ReqBody>>
where I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static {
    let (sender, conn) = http2::Builder::new(TokioExecutor::new()).handshake(TokioIo::new(io)).await?;
    tokio::spawn(async move { let _ = conn.await; });
    Ok(sender)
}

impl Client {
    /// Connects to HOST:PORT and negotiates h2. Returns an error (a [PolicyRefused] for plaintext under a PQ
    /// policy) without sending anything when the policy forbids the connection.
    pub async fn connect(addr: &str, o: &CallOptions) -> anyhow::Result<Client> {
        use anyhow::Context;
        let (host, port) = split_host_port(addr)?;
        let authority = if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
        if o.plaintext && o.policy.requires_pq() {
            return Err(PolicyRefused(format!("plaintext h2c is not allowed by policy {}", o.policy.name())).into());
        }
        let tcp = TcpStream::connect((host.as_str(), port)).await.with_context(|| format!("connect {authority}"))?;
        tcp.set_nodelay(true).ok();
        let (sender, info, scheme) = if o.plaintext {
            eprintln!("* WARNING: plaintext h2c - no encryption, post_quantum=false");
            let info = ConnInfo { protocol: "h2c", key_exchange: "none".into(), cipher: "none".into(), post_quantum: false, policy: o.policy };
            (h2_over(tcp).await.context("h2c handshake")?, info, "http")
        } else {
            let mut cacert = o.cacert.clone();
            if cacert.is_none() && std::path::Path::new("certs/ca.pem").exists() { cacert = Some("certs/ca.pem".into()); }
            let cfg = client_tls(o.policy.kx(), cacert.as_deref(), true, &[b"h2"])?;
            let name = ServerName::try_from(o.server_name.clone().unwrap_or_else(|| host.clone())).context("bad server name")?;
            let tls = tokio_rustls::TlsConnector::from(cfg).connect(name, tcp).await.with_context(|| format!("TLS handshake with {authority} (policy {})", o.policy.name()))?;
            let (_, conn) = tls.get_ref();
            if conn.alpn_protocol() != Some(b"h2") { anyhow::bail!("server did not negotiate h2 via ALPN (got {:?})", conn.alpn_protocol().map(String::from_utf8_lossy)); }
            let group = conn.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or_else(|| "none".into());
            let cipher = conn.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite())).unwrap_or_else(|| "none".into());
            let info = ConnInfo { protocol: "h2", post_quantum: is_pq(&group), key_exchange: group, cipher, policy: o.policy };
            if o.policy.requires_pq() && !info.post_quantum { anyhow::bail!("policy {} not met: key exchange {}", o.policy.name(), info.key_exchange); }
            (h2_over(tls).await.context("h2 handshake")?, info, "https")
        };
        if o.print_kx { eprintln!("{}", info.line()); }
        Ok(Client { sender, authority, scheme, info })
    }

    /// What the handshake negotiated (key exchange, cipher, post_quantum).
    pub fn conn_info(&self) -> &ConnInfo { &self.info }

    /// Starts a call. method is "/pkg.Service/Method" (or "pkg.Service/Method"). The request stream stays
    /// open until the [CallSender]s are dropped (half-close); dropping the [CallReceiver] before the call
    /// ends cancels it (RST_STREAM CANCEL).
    pub async fn call(&self, method: &str, o: &CallOptions) -> Result<Call, Status> {
        let path = if method.starts_with('/') { method.to_string() } else { format!("/{method}") };
        if path.matches('/').count() != 2 { return Err(Status::new(Code::InvalidArgument, format!("method must look like pkg.Service/Method, got {method:?}"))); }
        let mut b = hyper::Request::builder().method("POST").uri(format!("{}://{}{}", self.scheme, self.authority, path))
            .header("content-type", "application/grpc").header("te", "trailers").header("grpc-accept-encoding", "identity")
            .header("user-agent", concat!("unicomm-grpc/", env!("CARGO_PKG_VERSION")));
        if let Some(t) = o.timeout { b = b.header("grpc-timeout", encode_timeout(t)); }
        for (k, v) in &o.metadata {
            let (name, val) = metadata_header(k, v)?;
            b = b.header(name, val);
        }
        let (tx, rx) = mpsc::channel::<Bytes>(8);
        let stream: BoxStream<'static, Result<Frame<Bytes>, Infallible>> =
            futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|b| (Ok(Frame::data(b)), rx)) }).boxed();
        let req = b.body(StreamBody::new(stream)).map_err(|e| Status::new(Code::InvalidArgument, format!("bad request: {e}")))?;
        if o.verbose {
            eprintln!("> POST {path} HTTP/2\n> :authority: {}", self.authority);
            for (k, v) in req.headers() { eprintln!("> {k}: {}", v.to_str().unwrap_or("<binary>")); }
        }
        let mut sender = self.sender.clone();
        let task = tokio::spawn(async move { sender.ready().await?; sender.send_request(req).await });
        Ok(Call {
            sender: Some(CallSender { tx, max: o.max_message_size }),
            receiver: CallReceiver { state: Rx::Pending(task), dec: FrameDecoder::new(o.max_message_size), deadline: o.timeout.map(|t| Instant::now() + t),
                headers: Vec::new(), done: None, verbose: o.verbose },
        })
    }

    /// Unary call: one request message, exactly one response message.
    pub async fn unary(&self, method: &str, request: &[u8], o: &CallOptions) -> Result<Bytes, Status> {
        let mut call = self.call(method, o).await?;
        call.send(request).await?;
        call.close_send();
        let first = call.recv().await?;
        let Some(msg) = first else { return Err(Status::new(Code::Internal, "unary call finished without a response message")) };
        if call.recv().await?.is_some() { return Err(Status::new(Code::Internal, "unary call returned more than one response message")); }
        Ok(msg)
    }
}

fn metadata_header(k: &str, v: &str) -> Result<(http::HeaderName, http::HeaderValue), Status> {
    let k = k.to_ascii_lowercase();
    let bad = |m: String| Status::new(Code::InvalidArgument, m);
    if k.is_empty() || k.starts_with(':') || k.starts_with("grpc-") || matches!(k.as_str(), "content-type" | "te" | "user-agent" | "host" | "content-length" | "connection" | "transfer-encoding") {
        return Err(bad(format!("metadata key {k:?} is reserved")));
    }
    let name = http::HeaderName::from_bytes(k.as_bytes()).map_err(|_| bad(format!("bad metadata key {k:?}")))?;
    let val = if k.ends_with("-bin") {
        let raw = base64::engine::general_purpose::STANDARD.decode(v.trim_end_matches('=')).or_else(|_| base64::engine::general_purpose::STANDARD_NO_PAD.decode(v.trim_end_matches('=')))
            .map_err(|_| bad(format!("metadata {k} is a -bin key: the value must be base64")))?;
        base64::engine::general_purpose::STANDARD_NO_PAD.encode(raw)
    } else { v.to_string() };
    Ok((name, http::HeaderValue::from_str(&val).map_err(|_| bad(format!("bad metadata value for {k} (printable ASCII only; use a -bin key for binary)")))?))
}

/// An in-flight call: send request messages, receive response messages and the final [Status].
pub struct Call { sender: Option<CallSender>, receiver: CallReceiver }

impl Call {
    /// Sends one request message (protobuf bytes).
    pub async fn send(&self, msg: &[u8]) -> Result<(), Status> {
        match &self.sender { Some(s) => s.send(msg).await, None => Err(Status::new(Code::FailedPrecondition, "request side already closed")) }
    }
    /// Half-closes: no more request messages (END_STREAM).
    pub fn close_send(&mut self) { self.sender = None; }
    /// Next response message; Ok(None) after a clean OK finish; Err(status) for any non-OK status.
    pub async fn recv(&mut self) -> Result<Option<Bytes>, Status> { self.receiver.recv().await }
    /// Splits into independently usable halves (send and receive concurrently, e.g. bidi streaming).
    pub fn split(self) -> (CallSender, CallReceiver) {
        (self.sender.expect("request side closed"), self.receiver)
    }
    /// The receiving half (response headers, final status).
    pub fn receiver(&self) -> &CallReceiver { &self.receiver }
}

/// Sending half of a call. Clone it freely; the request stream half-closes when the last clone is dropped.
#[derive(Clone)]
pub struct CallSender { tx: mpsc::Sender<Bytes>, max: usize }
impl CallSender {
    pub async fn send(&self, msg: &[u8]) -> Result<(), Status> {
        if msg.len() > self.max { return Err(Status::new(Code::ResourceExhausted, format!("request message of {} bytes exceeds the limit of {} bytes", msg.len(), self.max))); }
        self.tx.send(encode_frame(msg)).await.map_err(|_| Status::new(Code::Cancelled, "call is closed (the server finished or the call was cancelled)"))
    }
}

enum Rx { Pending(JoinHandle<Result<hyper::Response<Incoming>, hyper::Error>>), Body(Incoming), Closed }

/// Receiving half of a call. Dropping it before the call finishes cancels the call (RST_STREAM CANCEL).
pub struct CallReceiver { state: Rx, dec: FrameDecoder, deadline: Option<Instant>, headers: Vec<(String, String)>, done: Option<Status>, verbose: bool }

impl Drop for CallReceiver { fn drop(&mut self) { if let Rx::Pending(h) = &self.state { h.abort(); } } }

fn header_pairs(h: &http::HeaderMap) -> Vec<(String, String)> {
    h.iter().map(|(k, v)| {
        let s = if k.as_str().ends_with("-bin") { String::from_utf8_lossy(v.as_bytes()).into_owned() } else { v.to_str().map(str::to_string).unwrap_or_else(|_| String::from_utf8_lossy(v.as_bytes()).into_owned()) };
        (k.as_str().to_string(), s)
    }).collect()
}

fn status_from(h: &http::HeaderMap) -> Status {
    let code = h.get("grpc-status").and_then(|v| v.to_str().ok()).and_then(|s| s.trim().parse::<i32>().ok());
    let Some(code) = code else { return Status::new(Code::Unknown, "response has no valid grpc-status") };
    let mut st = Status::new(Code::from_i32(code), h.get("grpc-message").and_then(|v| v.to_str().ok()).map(percent_decode).unwrap_or_default());
    st.details = h.get("grpc-status-details-bin").and_then(|v| {
        let s = v.to_str().ok()?.trim_end_matches('=');
        base64::engine::general_purpose::STANDARD_NO_PAD.decode(s).ok().map(Bytes::from)
    });
    st.metadata = header_pairs(h).into_iter().filter(|(k, _)| !matches!(k.as_str(), "grpc-status" | "grpc-message" | "grpc-status-details-bin")).collect();
    st
}

impl CallReceiver {
    /// Response headers (empty until the first recv has seen them).
    pub fn headers(&self) -> &[(String, String)] { &self.headers }
    /// The final status once the call has finished (None while it is still running).
    pub fn status(&self) -> Option<&Status> { self.done.as_ref() }

    fn finish(&mut self, st: Status) -> Status { self.state = Rx::Closed; self.done = Some(st.clone()); st }

    /// Next response message. Ok(None) = finished with status OK. Err = non-OK status (also local
    /// failures: DEADLINE_EXCEEDED, UNAVAILABLE for transport errors, RESOURCE_EXHAUSTED for oversize).
    pub async fn recv(&mut self) -> Result<Option<Bytes>, Status> {
        match self.deadline {
            None => self.recv_inner().await,
            Some(d) => match tokio::time::timeout_at(d, self.recv_inner()).await {
                Ok(r) => r,
                Err(_) => Err(self.finish(Status::new(Code::DeadlineExceeded, "deadline exceeded"))),
            },
        }
    }

    async fn recv_inner(&mut self) -> Result<Option<Bytes>, Status> {
        loop {
            match self.dec.next_message() {
                Ok(Some(m)) => return Ok(Some(m)),
                Ok(None) => {}
                Err(st) => return Err(self.finish(st)),
            }
            if let Some(st) = &self.done {
                if st.is_ok() && self.dec.pending() > 0 { let st = Status::new(Code::Internal, "stream ended inside a message"); return Err(self.finish(st)); }
                return if st.is_ok() { Ok(None) } else { Err(st.clone()) };
            }
            match std::mem::replace(&mut self.state, Rx::Closed) {
                Rx::Pending(mut h) => {
                    let r = (&mut h).await;
                    match r {
                        Ok(Ok(resp)) => self.on_headers(resp),
                        Ok(Err(e)) => { self.finish(Status::new(Code::Unavailable, chain(&e))); }
                        Err(e) => { self.finish(Status::new(Code::Internal, format!("call task failed: {e}"))); }
                    }
                }
                Rx::Body(mut body) => match body.frame().await {
                    Some(Ok(f)) => {
                        self.state = Rx::Body(body);
                        match f.into_data() {
                            Ok(d) => self.dec.push(&d),
                            Err(f) => if let Ok(t) = f.into_trailers() {
                                if self.verbose { for (k, v) in header_pairs(&t) { eprintln!("< {k}: {v}"); } }
                                let st = if t.contains_key("grpc-status") { status_from(&t) } else { Status::new(Code::Unknown, "trailers carry no grpc-status") };
                                self.finish(st);
                            },
                        }
                    }
                    Some(Err(e)) => { self.finish(Status::new(Code::Unavailable, chain(&e))); }
                    None => { self.finish(Status::new(Code::Internal, "stream ended without grpc-status")); }
                },
                Rx::Closed => return Err(Status::new(Code::Cancelled, "call is closed")),
            }
        }
    }

    fn on_headers(&mut self, resp: hyper::Response<Incoming>) {
        self.headers = header_pairs(resp.headers());
        if self.verbose { eprintln!("< HTTP/2 {}", resp.status().as_u16()); for (k, v) in &self.headers { eprintln!("< {k}: {v}"); } }
        if resp.headers().contains_key("grpc-status") { let st = status_from(resp.headers()); self.finish(st); return; } // Trailers-Only
        if resp.status() != 200 { self.finish(Status::new(code_from_http(resp.status().as_u16()), format!("HTTP status {}", resp.status().as_u16()))); return; }
        let ct = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("");
        if !ct.starts_with("application/grpc") { self.finish(Status::new(Code::Unknown, format!("unexpected content-type {ct:?}"))); return; }
        self.state = Rx::Body(resp.into_body());
    }
}
