//! Minimal hyper-based gRPC test client (independent of the library's own client).
#![allow(dead_code)]
use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, Request};
use http_body_util::{combinators::UnsyncBoxBody, BodyExt, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use std::time::Duration;
use tokio::{net::TcpStream, sync::mpsc, task::JoinHandle};
use unicomm_core::{grpc_server::pb::*, Kx};

pub type BoxErr = Box<dyn std::error::Error + Send + Sync>;
pub type Body = UnsyncBoxBody<Bytes, BoxErr>;

pub struct Client { sender: hyper::client::conn::http2::SendRequest<Body>, pub kx: String, scheme: &'static str }

impl Client {
    pub async fn tls(port: u16, ca: &str, kx: Kx) -> Client {
        let cfg = unicomm_core::client_tls_auth(kx, Some(ca), false, &[b"h2"], None).unwrap();
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let tls = tokio_rustls::TlsConnector::from(cfg).connect("localhost".try_into().unwrap(), tcp).await.unwrap();
        let kx = tls.get_ref().1.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or_default();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        Client { sender: Self::h2(tls).await, kx, scheme: "https" }
    }
    pub async fn plain(port: u16) -> Client {
        let tcp = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        Client { sender: Self::h2(tcp).await, kx: "plaintext".into(), scheme: "http" }
    }
    async fn h2<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static>(io: S) -> hyper::client::conn::http2::SendRequest<Body> {
        let (s, c) = hyper::client::conn::http2::Builder::new(TokioExecutor::new()).handshake(TokioIo::new(io)).await.unwrap();
        tokio::spawn(async move { let _ = c.await; });
        s
    }
    pub fn start(&self, path: &str, headers: &[(&str, &str)]) -> Call {
        let (tx, mut rx) = mpsc::unbounded_channel::<Bytes>();
        let st = futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx).map(|o| o.map(|b| Ok::<_, BoxErr>(Frame::data(b)))));
        let mut rb = Request::post(format!("{}://localhost{path}", self.scheme)).header("content-type", "application/grpc").header("te", "trailers");
        for (k, v) in headers { rb = rb.header(*k, *v); }
        let req = rb.body(StreamBody::new(st).boxed_unsync()).unwrap();
        let mut s = self.sender.clone();
        Call { tx: Some(tx), resp: Some(tokio::spawn(async move { s.ready().await?; s.send_request(req).await })) }
    }
    /// One request message, all response messages, final status.
    pub async fn unary(&self, path: &str, msg: impl Message, headers: &[(&str, &str)]) -> Outcome {
        let mut c = self.start(path, headers);
        c.send(&msg); c.finish();
        c.response().await.collect().await
    }
}

pub struct Call { tx: Option<mpsc::UnboundedSender<Bytes>>, resp: Option<JoinHandle<Result<http::Response<Incoming>, hyper::Error>>> }
impl Call {
    pub fn send(&mut self, m: &impl Message) { self.send_raw(m.encode_to_vec()); }
    pub fn send_raw(&mut self, payload: Vec<u8>) {
        let mut b = BytesMut::new();
        b.extend_from_slice(&[0]); b.extend_from_slice(&(payload.len() as u32).to_be_bytes()); b.extend_from_slice(&payload);
        let _ = self.tx.as_ref().unwrap().send(b.freeze());
    }
    pub async fn response_early(&mut self) -> Reader { self.response().await }
    pub fn finish(&mut self) { self.tx = None; }
    pub async fn response(&mut self) -> Reader {
        let r = tokio::time::timeout(Duration::from_secs(20), self.resp.take().unwrap()).await.expect("no response headers").unwrap().expect("h2 error");
        let (p, body) = r.into_parts();
        Reader { status: p.status.as_u16(), headers: p.headers, body, buf: BytesMut::new(), trailers: None, eof: false }
    }
}

pub struct Reader { pub status: u16, pub headers: HeaderMap, body: Incoming, buf: BytesMut, pub trailers: Option<HeaderMap>, eof: bool }
pub struct Outcome { pub msgs: Vec<Bytes>, pub code: i32, pub message: String, pub trailers_only: bool, pub headers: HeaderMap, pub trailers: Option<HeaderMap> }

impl Reader {
    pub async fn next(&mut self) -> Option<Bytes> {
        loop {
            if self.buf.len() >= 5 {
                let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
                if self.buf.len() >= 5 + len { self.buf.advance(5); return Some(self.buf.split_to(len).freeze()); }
            }
            if self.eof { return None; }
            match tokio::time::timeout(Duration::from_secs(30), self.body.frame()).await.expect("response stalled") {
                Some(Ok(f)) => match f.into_data() { Ok(d) => self.buf.extend_from_slice(&d), Err(f) => if let Ok(t) = f.into_trailers() { self.trailers = Some(t); } },
                Some(Err(e)) => panic!("body error: {e}"),
                None => self.eof = true,
            }
        }
    }
    pub async fn collect(mut self) -> Outcome {
        let mut msgs = vec![];
        while let Some(m) = self.next().await { msgs.push(m); }
        let from = |h: &HeaderMap| h.get("grpc-status").map(|v| (v.to_str().unwrap().parse::<i32>().unwrap(), h.get("grpc-message").map(|m| m.to_str().unwrap().to_string()).unwrap_or_default()));
        let (trailers_only, st) = match self.trailers.as_ref().and_then(from) { Some(s) => (false, s), None => (true, from(&self.headers).expect("no grpc-status in trailers or headers")) };
        Outcome { msgs, code: st.0, message: st.1, trailers_only, headers: self.headers, trailers: self.trailers }
    }
}

pub fn say(t: &str) -> SayRequest { SayRequest { text: t.into() } }
pub fn reply(b: &Bytes) -> SayReply { SayReply::decode(b.clone()).unwrap() }
