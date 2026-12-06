//! A WebSocket as one raw byte stream (futures-io), the transport under the yamux session.
//!
//! Since the memory fix (see rawws.rs, ADR-0021 update) the relay itself uses `RawWsIo` on the shop leg; this tungstenite-based
//! adapter is what client-side peers and the tests (fake shops) use.
//!
//! The shop leg is "websocket binary messages = one byte stream" (ownshop-relay.v1). This adapter:
//!   * reads: binary message payloads are handed to the reader as they arrive (one copy, into the reader's buffer);
//!   * writes: everything written between two flushes becomes ONE binary message (yamux flushes after each frame,
//!     so header + payload travel together instead of as two tiny websocket frames);
//!   * optionally filters yamux GoAway(normal) frames out of the inbound bytes (see Frames) so the stock yamux
//!     crate, which tears the whole session down on any GoAway, can drain in-flight streams like hashicorp/yamux;
//!   * keeps the link honest: a websocket Ping every `ping_every` and a read-idle cut-off. The yamux crate
//!     sends no keepalive on an idle session, so without this a vanished shop (NAT timeout, doze) would stay forever.
use bytes::{Buf, Bytes, BytesMut};
use futures_util::{
    io::{AsyncRead, AsyncWrite},
    Sink, Stream,
};
use std::{
    io,
    pin::Pin,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    task::{ready, Context, Poll, Waker},
    time::{Duration, Instant},
};
use tokio::io::{AsyncRead as TokioRead, AsyncWrite as TokioWrite};
use tokio_tungstenite::{tungstenite::{Error as WsError, Message}, WebSocketStream};

/// State shared between the adapter (inside the yamux connection) and the session owner.
#[derive(Default)]
pub struct Shared {
    /// The peer sent GoAway(normal): it takes no new streams, in-flight ones finish (hashicorp/yamux Shutdown).
    pub draining: AtomicBool,
    /// Woken once when draining is set (the session owner then waits for in-flight streams and closes).
    pub drain_notify: tokio::sync::Notify,
    /// Test hook: raw bytes to put on the wire (as one message) at the next frame boundary.
    pub(super) inject: Mutex<Option<Bytes>>,
    pub(super) waker: Mutex<Option<Waker>>,
}

impl Shared {
    pub fn is_draining(&self) -> bool { self.draining.load(Ordering::Acquire) }
    /// Queue raw bytes (for tests: a hand-made GoAway frame) and wake the connection that owns the adapter.
    pub fn inject_raw(&self, b: &'static [u8]) {
        *self.inject.lock().unwrap() = Some(Bytes::from_static(b));
        if let Some(w) = self.waker.lock().unwrap().take() { w.wake(); }
    }
}

/// yamux frame header: version(1) type(1) flags(2) stream(4) length(4), big endian. Only Data (type 0) carries a payload;
/// WindowUpdate (1), Ping (2) and GoAway (3) carry a value in "length" and nothing after the header.
const HDR: usize = 12;
const T_DATA: u8 = 0;
const T_GOAWAY: u8 = 3;

/// Frame-boundary tracker over the inbound bytes. A GoAway with code 0 is dropped and sets Shared::draining; every
/// other byte passes through unchanged (a GoAway with an error code still reaches yamux and ends the session).
struct Frames {
    hdr: [u8; HDR],
    hdr_len: usize,
    emit_pos: usize,
    emit_len: usize,
    payload_left: usize,
}

impl Frames {
    fn new() -> Self { Frames { hdr: [0; HDR], hdr_len: 0, emit_pos: 0, emit_len: 0, payload_left: 0 } }
    fn busy(&self) -> bool { self.emit_pos < self.emit_len }

    /// Copy from `cur` into `out`, filtering. Returns bytes written (0 is fine: only a header was consumed).
    fn fill(&mut self, cur: &mut Bytes, out: &mut [u8], shared: &Shared) -> usize {
        let mut n = 0;
        while n < out.len() {
            if self.emit_pos < self.emit_len {
                let k = (out.len() - n).min(self.emit_len - self.emit_pos);
                out[n..n + k].copy_from_slice(&self.hdr[self.emit_pos..self.emit_pos + k]);
                self.emit_pos += k;
                n += k;
                continue;
            }
            if self.payload_left > 0 {
                let k = (out.len() - n).min(self.payload_left).min(cur.len());
                if k == 0 { break; }
                out[n..n + k].copy_from_slice(&cur[..k]);
                cur.advance(k);
                self.payload_left -= k;
                n += k;
                continue;
            }
            if cur.is_empty() { break; }
            let take = (HDR - self.hdr_len).min(cur.len());
            self.hdr[self.hdr_len..self.hdr_len + take].copy_from_slice(&cur[..take]);
            cur.advance(take);
            self.hdr_len += take;
            if self.hdr_len == HDR {
                self.hdr_len = 0;
                let typ = self.hdr[1];
                let value = u32::from_be_bytes([self.hdr[8], self.hdr[9], self.hdr[10], self.hdr[11]]);
                if typ == T_GOAWAY && value == 0 {
                    shared.draining.store(true, Ordering::Release);
                    shared.drain_notify.notify_one();
                    continue; // swallowed
                }
                if typ == T_DATA { self.payload_left = value as usize; }
                self.emit_pos = 0;
                self.emit_len = HDR;
            }
        }
        n
    }
}

pub struct Keepalive {
    /// Send a websocket Ping this often.
    pub ping_every: Duration,
    /// Fail the read side when nothing (not even a Pong) arrived for this long.
    pub idle_timeout: Duration,
}

pub struct WsIo<S> {
    ws: WebSocketStream<S>,
    cur: Bytes,
    frames: Option<Frames>,
    wbuf: BytesMut,
    shared: Arc<Shared>,
    ka: Option<(Keepalive, tokio::time::Interval)>,
    last_rx: Instant,
}

const WBUF_HIGH: usize = 256 * 1024;

impl<S: TokioRead + TokioWrite + Unpin> WsIo<S> {
    /// `filter_goaway`: swallow GoAway(normal) on the read side (relay side). Shop-side test peers leave it off.
    pub fn new(ws: WebSocketStream<S>, shared: Arc<Shared>, filter_goaway: bool, ka: Option<Keepalive>) -> Self {
        let ka = ka.map(|k| {
            let mut i = tokio::time::interval_at(tokio::time::Instant::now() + k.ping_every, k.ping_every);
            i.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            (k, i)
        });
        WsIo { ws, cur: Bytes::new(), frames: filter_goaway.then(Frames::new), wbuf: BytesMut::new(), shared, ka, last_rx: Instant::now() }
    }

    fn keepalive(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let Some((k, iv)) = self.ka.as_mut() else { return Ok(()) };
        while iv.poll_tick(cx).is_ready() {
            if self.last_rx.elapsed() > k.idle_timeout {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "relay: shop link idle (no data, no pong)"));
            }
            if Pin::new(&mut self.ws).poll_ready(cx).is_ready() {
                let _ = Pin::new(&mut self.ws).start_send(Message::Ping(Bytes::new()));
                let _ = Pin::new(&mut self.ws).poll_flush(cx);
            }
        }
        Ok(())
    }

    fn flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.wbuf.is_empty() {
            let inj = self.shared.inject.lock().unwrap().take();
            if let Some(b) = inj {
                ready!(Pin::new(&mut self.ws).poll_ready(cx)).map_err(io_err)?;
                Pin::new(&mut self.ws).start_send(Message::Binary(b)).map_err(io_err)?;
            }
        } else {
            ready!(Pin::new(&mut self.ws).poll_ready(cx)).map_err(io_err)?;
            let b = self.wbuf.split().freeze();
            Pin::new(&mut self.ws).start_send(Message::Binary(b)).map_err(io_err)?;
        }
        Pin::new(&mut self.ws).poll_flush(cx).map_err(io_err)
    }
}

fn io_err(e: WsError) -> io::Error {
    match e {
        WsError::Io(e) => e,
        WsError::ConnectionClosed | WsError::AlreadyClosed => io::Error::new(io::ErrorKind::BrokenPipe, "websocket closed"),
        e => io::Error::other(e),
    }
}

impl<S: TokioRead + TokioWrite + Unpin> AsyncRead for WsIo<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        *this.shared.waker.lock().unwrap() = Some(cx.waker().clone());
        this.keepalive(cx)?;
        if out.is_empty() { return Poll::Ready(Ok(0)); }
        loop {
            let have = !this.cur.is_empty() || this.frames.as_ref().is_some_and(Frames::busy);
            if have {
                let n = match this.frames.as_mut() {
                    Some(f) => f.fill(&mut this.cur, out, &this.shared),
                    None => {
                        let k = out.len().min(this.cur.len());
                        out[..k].copy_from_slice(&this.cur[..k]);
                        this.cur.advance(k);
                        k
                    }
                };
                if n > 0 { return Poll::Ready(Ok(n)); }
                continue;
            }
            match ready!(Pin::new(&mut this.ws).poll_next(cx)) {
                None => return Poll::Ready(Ok(0)),
                Some(Err(WsError::ConnectionClosed | WsError::AlreadyClosed)) => return Poll::Ready(Ok(0)),
                Some(Err(e)) => return Poll::Ready(Err(io_err(e))),
                Some(Ok(Message::Binary(b))) => { this.last_rx = Instant::now(); this.cur = b; }
                Some(Ok(Message::Close(_))) => return Poll::Ready(Ok(0)),
                Some(Ok(Message::Text(_))) => return Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidData, "relay: text frame on a binary byte stream"))),
                Some(Ok(_)) => { this.last_rx = Instant::now(); } // ping / pong
            }
        }
    }
}

impl<S: TokioRead + TokioWrite + Unpin> AsyncWrite for WsIo<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.wbuf.len() >= WBUF_HIGH { ready!(this.flush_inner(cx))?; }
        this.wbuf.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { self.flush_inner(cx) }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.flush_inner(cx))?;
        Pin::new(&mut this.ws).poll_close(cx).map_err(io_err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(typ: u8, stream: u32, value: u32, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0, typ, 0, 0];
        v.extend_from_slice(&stream.to_be_bytes());
        v.extend_from_slice(&value.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    /// Feed the stream in `chunk`-byte messages with a small reader buffer; return (bytes out, draining).
    fn run(input: &[u8], chunk: usize, outbuf: usize) -> (Vec<u8>, bool) {
        let shared = Shared::default();
        let mut f = Frames::new();
        let mut out = Vec::new();
        let mut buf = vec![0u8; outbuf];
        for part in input.chunks(chunk) {
            let mut cur = Bytes::copy_from_slice(part);
            while !cur.is_empty() || f.busy() {
                let n = f.fill(&mut cur, &mut buf, &shared);
                out.extend_from_slice(&buf[..n]);
            }
        }
        (out, shared.is_draining())
    }

    #[test]
    fn goaway_normal_is_swallowed_everything_else_passes_unchanged() {
        let mut input = Vec::new();
        input.extend(frame(0, 1, 5, b"hello")); // data
        input.extend(frame(1, 1, 256, b""));    // window update
        input.extend(frame(3, 0, 0, b""));      // GoAway normal
        input.extend(frame(2, 0, 7, b""));      // ping
        input.extend(frame(0, 3, 3, b"abc"));
        let mut want = Vec::new();
        want.extend(frame(0, 1, 5, b"hello"));
        want.extend(frame(1, 1, 256, b""));
        want.extend(frame(2, 0, 7, b""));
        want.extend(frame(0, 3, 3, b"abc"));
        for chunk in [1, 2, 5, 11, 12, 13, 17, 1000] {
            for outbuf in [1, 3, 12, 64] {
                let (got, draining) = run(&input, chunk, outbuf);
                assert_eq!(got, want, "chunk {chunk} outbuf {outbuf}");
                assert!(draining, "chunk {chunk}");
            }
        }
    }

    #[test]
    fn goaway_with_error_code_is_not_swallowed() {
        let input = frame(3, 0, 1, b"");
        let (got, draining) = run(&input, 5, 4);
        assert_eq!(got, input);
        assert!(!draining);
    }

    #[test]
    fn payload_that_looks_like_goaway_is_data() {
        let fake = frame(3, 0, 0, b""); // 12 bytes inside a data payload
        let input = frame(0, 1, 12, &fake);
        let (got, draining) = run(&input, 7, 5);
        assert_eq!(got, input);
        assert!(!draining);
    }
}
