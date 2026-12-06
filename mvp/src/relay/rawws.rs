//! The shop leg's websocket, server side, as one raw byte stream (futures-io) under the yamux session.
//!
//! Why this exists instead of tungstenite on the relay side: tungstenite reads a whole frame into a per-connection buffer
//! (BytesMut::reserve(frame length)) and never shrinks it. hashicorp/yamux sends data frames of up to the whole 256 KiB
//! window as one websocket message, so every session that ever carried a big response kept 0.25 to 1 MiB for good: at 1000
//! shops that was most of the relay's 456 MiB. Here the payload of a data frame is read straight from the socket into the
//! reader's buffer (yamux's frame buffer), unmasked in place, so nothing is held per session except a 4 KiB header buffer.
//!
//! Same contract as WsIo (see wsio.rs): everything written between two flushes is ONE binary message; GoAway(normal) is
//! swallowed on the way in and sets Shared::draining; a websocket Ping every ping_every and a read-idle cut-off keep the
//! link honest. RFC 6455 server role: client frames must be masked, text frames are refused, fragmented binary messages are
//! accepted (the byte stream does not care where a message ends), Ping is answered with Pong, Close is answered and ends
//! the stream.
use super::wsio::{Keepalive, Shared};
use bytes::{Bytes, BytesMut};
use futures_util::io::{AsyncRead, AsyncWrite};
use std::{
    collections::VecDeque,
    io::{self, IoSlice},
    pin::Pin,
    sync::{atomic::Ordering, Arc},
    task::{ready, Context, Poll},
    time::Instant,
};
use tokio::io::{AsyncRead as TokioRead, AsyncWrite as TokioWrite, ReadBuf};

const HDR: usize = 12; // yamux frame header
const T_DATA: u8 = 0;
const T_GOAWAY: u8 = 3;
const RBUF: usize = 4096;
const WBUF_HIGH: usize = 256 * 1024;
const OP_CONT: u8 = 0;
const OP_TEXT: u8 = 1;
const OP_BIN: u8 = 2;
const OP_CLOSE: u8 = 8;
const OP_PING: u8 = 9;
const OP_PONG: u8 = 10;

fn bad(why: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidData, why) }

/// XOR the client's mask over bytes that start at payload offset `off`.
pub fn apply_mask(buf: &mut [u8], mask: [u8; 4], off: usize) {
    let mut m = mask;
    m.rotate_left(off % 4);
    let m8 = u64::from_ne_bytes([m[0], m[1], m[2], m[3], m[0], m[1], m[2], m[3]]);
    let mut chunks = buf.chunks_exact_mut(8);
    for c in &mut chunks {
        let v = u64::from_ne_bytes(c.try_into().unwrap()) ^ m8;
        c.copy_from_slice(&v.to_ne_bytes());
    }
    // 8 is a multiple of 4, so the tail continues the (rotated) mask from its start
    for (i, b) in chunks.into_remainder().iter_mut().enumerate() { *b ^= m[i % 4]; }
}

/// One server-to-client frame (never masked): header, then payload.
struct Pending {
    hdr: [u8; 10],
    hl: usize,
    pos: usize,
    payload: Bytes,
}

fn pending(op: u8, payload: Bytes) -> Pending {
    let mut hdr = [0u8; 10];
    hdr[0] = 0x80 | op;
    let n = payload.len();
    let hl = if n < 126 { hdr[1] = n as u8; 2 } else if n <= 0xFFFF { hdr[1] = 126; hdr[2..4].copy_from_slice(&(n as u16).to_be_bytes()); 4 } else { hdr[1] = 127; hdr[2..10].copy_from_slice(&(n as u64).to_be_bytes()); 10 };
    Pending { hdr, hl, pos: 0, payload }
}

/// A Close frame, for the one case where the session is refused after the upgrade (missing subprotocol).
pub fn close_frame(code: u16, reason: &str) -> Vec<u8> {
    let mut p = code.to_be_bytes().to_vec();
    p.extend_from_slice(&reason.as_bytes()[..reason.len().min(123)]);
    let f = pending(OP_CLOSE, Bytes::from(p));
    let mut v = f.hdr[..f.hl].to_vec();
    v.extend_from_slice(&f.payload);
    v
}

/// GoAway(normal) filter over the inbound yamux bytes, in place (see wsio::Frames for the reasoning). Header bytes of a frame
/// whose header is not complete yet are withheld (`held`) and put back in front of the next bytes.
struct GoAwayFilter {
    hdr: [u8; HDR],
    held: usize,
    payload_left: usize,
}

impl GoAwayFilter {
    /// Put the withheld header bytes at the front of `buf`; returns how many.
    fn restore(&mut self, buf: &mut [u8]) -> usize {
        let h = self.held;
        buf[..h].copy_from_slice(&self.hdr[..h]);
        self.held = 0;
        h
    }

    /// `buf[..len]` holds restored header bytes and new bytes; compact it in place and return the new length.
    fn filter(&mut self, buf: &mut [u8], len: usize, shared: &Shared) -> usize {
        let (mut i, mut w) = (0, 0);
        while i < len {
            if self.payload_left > 0 {
                let k = self.payload_left.min(len - i);
                buf.copy_within(i..i + k, w);
                i += k;
                w += k;
                self.payload_left -= k;
                continue;
            }
            if len - i < HDR {
                let r = len - i;
                self.hdr[..r].copy_from_slice(&buf[i..len]);
                self.held = r;
                break;
            }
            let typ = buf[i + 1];
            let value = u32::from_be_bytes([buf[i + 8], buf[i + 9], buf[i + 10], buf[i + 11]]);
            if typ == T_GOAWAY && value == 0 {
                shared.draining.store(true, Ordering::Release);
                shared.drain_notify.notify_one();
                i += HDR;
                continue;
            }
            if typ == T_DATA { self.payload_left = value as usize; }
            buf.copy_within(i..i + HDR, w);
            i += HDR;
            w += HDR;
        }
        w
    }
}

enum Rs {
    Head,
    /// Payload of a binary / continuation frame: bytes left, mask, offset into the payload.
    Data { left: u64, mask: [u8; 4], off: usize },
    /// Payload of a control frame, collected whole (at most 125 bytes).
    Ctl { op: u8, left: usize, mask: [u8; 4] },
}

pub struct RawWsIo<S> {
    sock: S,
    buf: Box<[u8; RBUF]>,
    bs: usize,
    be: usize,
    rs: Rs,
    ctl: Vec<u8>,
    /// Inside a fragmented message (a data frame without FIN was seen).
    in_msg: bool,
    max_frame: u64,
    filter: GoAwayFilter,
    /// Bytes already filtered but not yet handed out (only for reads smaller than a yamux header).
    spill: VecDeque<u8>,
    rx_closed: bool,
    out: VecDeque<Pending>,
    wbuf: BytesMut,
    close_sent: bool,
    shared: Arc<Shared>,
    ka: Option<(Keepalive, tokio::time::Interval)>,
    last_rx: Instant,
}

impl<S: TokioRead + TokioWrite + Unpin> RawWsIo<S> {
    /// `max_frame`: the largest websocket frame accepted (a protocol breach above it).
    pub fn new(sock: S, shared: Arc<Shared>, ka: Option<Keepalive>, max_frame: usize) -> Self {
        let ka = ka.map(|k| {
            let mut i = tokio::time::interval_at(tokio::time::Instant::now() + k.ping_every, k.ping_every);
            i.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            (k, i)
        });
        RawWsIo {
            sock, buf: Box::new([0; RBUF]), bs: 0, be: 0, rs: Rs::Head, ctl: Vec::new(), in_msg: false, max_frame: max_frame as u64,
            filter: GoAwayFilter { hdr: [0; HDR], held: 0, payload_left: 0 }, spill: VecDeque::new(), rx_closed: false,
            out: VecDeque::new(), wbuf: BytesMut::new(), close_sent: false, shared, ka, last_rx: Instant::now(),
        }
    }

    fn keepalive(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        let Some((k, iv)) = self.ka.as_mut() else { return Ok(()) };
        while iv.poll_tick(cx).is_ready() {
            if self.last_rx.elapsed() > k.idle_timeout {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "relay: shop link idle (no data, no pong)"));
            }
            if self.out.is_empty() { self.out.push_back(pending(OP_PING, Bytes::new())); }
        }
        Ok(())
    }

    /// Test hook: raw bytes queued by Shared::inject_raw go out as one message at a frame boundary.
    fn queue_inject(&mut self) {
        if self.wbuf.is_empty() {
            if let Some(b) = self.shared.inject.lock().unwrap().take() { self.out.push_back(pending(OP_BIN, b)); }
        }
    }

    /// Write queued frames until the queue is empty or the socket is full.
    fn drive_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while let Some(f) = self.out.front_mut() {
            let total = f.hl + f.payload.len();
            while f.pos < total {
                let n = if f.pos < f.hl {
                    let s = [IoSlice::new(&f.hdr[f.pos..f.hl]), IoSlice::new(&f.payload)];
                    ready!(Pin::new(&mut self.sock).poll_write_vectored(cx, &s))?
                } else {
                    ready!(Pin::new(&mut self.sock).poll_write(cx, &f.payload[f.pos - f.hl..]))?
                };
                if n == 0 { return Poll::Ready(Err(io::ErrorKind::WriteZero.into())); }
                f.pos += n;
            }
            self.out.pop_front();
        }
        Poll::Ready(Ok(()))
    }

    fn flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.queue_inject();
        if !self.wbuf.is_empty() {
            let b = self.wbuf.split().freeze();
            // an emptied BytesMut still pins the allocation it was split from: do not keep a big one per session
            if self.wbuf.capacity() > 16 * 1024 { self.wbuf = BytesMut::new(); }
            self.out.push_back(pending(OP_BIN, b));
        }
        ready!(self.drive_out(cx))?;
        Pin::new(&mut self.sock).poll_flush(cx)
    }

    /// Refill the header buffer; Ready(0) is end of stream.
    fn fill(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        if self.bs == self.be { self.bs = 0; self.be = 0; } else if self.bs > 0 { self.buf.copy_within(self.bs..self.be, 0); self.be -= self.bs; self.bs = 0; }
        let mut rb = ReadBuf::new(&mut self.buf[self.be..]);
        ready!(Pin::new(&mut self.sock).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        self.be += n;
        if n > 0 { self.last_rx = Instant::now(); }
        Poll::Ready(Ok(n))
    }

    /// Parse a frame header from the buffer. Ok(None): need more bytes.
    fn parse_head(&mut self) -> io::Result<Option<Rs>> {
        let b = &self.buf[self.bs..self.be];
        if b.len() < 2 { return Ok(None); }
        let (fin, rsv, op) = (b[0] & 0x80 != 0, b[0] & 0x70, b[0] & 0x0F);
        let masked = b[1] & 0x80 != 0;
        let l7 = (b[1] & 0x7F) as usize;
        let ext = match l7 { 126 => 2, 127 => 8, _ => 0 };
        let need = 2 + ext + 4;
        if rsv != 0 { return Err(bad("relay: websocket reserved bits set (no extension was negotiated)")); }
        if !masked { return Err(bad("relay: unmasked websocket frame from the shop")); }
        if b.len() < need { return Ok(None); }
        let len = match ext { 0 => l7 as u64, 2 => u16::from_be_bytes([b[2], b[3]]) as u64, _ => u64::from_be_bytes(b[2..10].try_into().unwrap()) };
        let mask: [u8; 4] = b[2 + ext..need].try_into().unwrap();
        if len > self.max_frame { return Err(bad("relay: websocket frame larger than the limit")); }
        let st = match op {
            OP_BIN | OP_CONT => {
                if (op == OP_BIN) == self.in_msg { return Err(bad("relay: websocket fragmentation out of order")); }
                self.in_msg = !fin;
                Rs::Data { left: len, mask, off: 0 }
            }
            OP_TEXT => return Err(bad("relay: text frame on a binary byte stream")),
            OP_CLOSE | OP_PING | OP_PONG => {
                if !fin || len > 125 { return Err(bad("relay: bad websocket control frame")); }
                self.ctl.clear();
                Rs::Ctl { op, left: len as usize, mask }
            }
            _ => return Err(bad("relay: unknown websocket opcode")),
        };
        self.bs += need;
        Ok(Some(st))
    }

    fn ctl_done(&mut self, op: u8) {
        match op {
            OP_PING => { let p = Bytes::copy_from_slice(&self.ctl); self.out.push_back(pending(OP_PONG, p)); }
            OP_CLOSE => {
                if !self.close_sent {
                    self.close_sent = true;
                    let code = if self.ctl.len() >= 2 { self.ctl[..2].to_vec() } else { 1000u16.to_be_bytes().to_vec() };
                    self.out.push_back(pending(OP_CLOSE, Bytes::from(code)));
                }
                self.rx_closed = true;
            }
            _ => {} // pong
        }
    }

    /// Read from the socket (or the header buffer first) into `out`, which is at most `left` bytes long.
    fn read_raw(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<io::Result<usize>> {
        if self.bs < self.be {
            let k = out.len().min(self.be - self.bs);
            out[..k].copy_from_slice(&self.buf[self.bs..self.bs + k]);
            self.bs += k;
            return Poll::Ready(Ok(k));
        }
        let mut rb = ReadBuf::new(out);
        ready!(Pin::new(&mut self.sock).poll_read(cx, &mut rb))?;
        let n = rb.filled().len();
        if n > 0 { self.last_rx = Instant::now(); }
        Poll::Ready(Ok(n))
    }

    /// One step of the reader: yamux bytes into `out` (len >= 1), before the GoAway filter. Ready(Ok(0)) is end of stream.
    fn read_step(&mut self, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<io::Result<usize>> {
        loop {
            if self.rx_closed { return Poll::Ready(Ok(0)); }
            match self.rs {
                Rs::Head => match self.parse_head()? {
                    Some(st) => self.rs = st,
                    None => { if ready!(self.fill(cx))? == 0 { return Poll::Ready(Ok(0)); } }
                },
                Rs::Data { left: 0, .. } => self.rs = Rs::Head,
                Rs::Data { left, mask, off } => {
                    let want = out.len().min(left.min(usize::MAX as u64) as usize);
                    let n = ready!(self.read_raw(cx, &mut out[..want]))?;
                    if n == 0 { return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())); }
                    apply_mask(&mut out[..n], mask, off);
                    self.rs = Rs::Data { left: left - n as u64, mask, off: off + n };
                    return Poll::Ready(Ok(n));
                }
                Rs::Ctl { op, left, mask } => {
                    if left == 0 { self.ctl_done(op); self.rs = Rs::Head; continue; }
                    let have = self.ctl.len();
                    let mut tmp = [0u8; 125];
                    let n = ready!(self.read_raw(cx, &mut tmp[..left]))?;
                    if n == 0 { return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into())); }
                    apply_mask(&mut tmp[..n], mask, have);
                    self.ctl.extend_from_slice(&tmp[..n]);
                    self.rs = Rs::Ctl { op, left: left - n, mask };
                }
            }
        }
    }
}

impl<S: TokioRead + TokioWrite + Unpin> AsyncRead for RawWsIo<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, out: &mut [u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        *this.shared.waker.lock().unwrap() = Some(cx.waker().clone());
        this.keepalive(cx)?;
        this.queue_inject();
        // pongs, pings and injected bytes go out from here too: nothing else polls the writer while the session is idle
        if !this.out.is_empty() { if let Poll::Ready(Err(e)) = this.drive_out(cx) { return Poll::Ready(Err(e)); } }
        if out.is_empty() { return Poll::Ready(Ok(0)); }
        if !this.spill.is_empty() {
            let k = out.len().min(this.spill.len());
            for (o, b) in out.iter_mut().zip(this.spill.drain(..k)) { *o = b; }
            return Poll::Ready(Ok(k));
        }
        loop {
            // room for the withheld header bytes (at most 11) in front of the new ones; tiny reads go through a scratch
            let held = this.filter.held;
            if out.len() <= held + 1 {
                let mut scratch = [0u8; 2 * HDR];
                let h = this.filter.restore(&mut scratch);
                let n = match this.read_step(cx, &mut scratch[h..]) {
                    Poll::Ready(Ok(n)) => n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => { this.filter.hdr[..h].copy_from_slice(&scratch[..h]); this.filter.held = h; return Poll::Pending; }
                };
                if n == 0 { return Poll::Ready(Ok(0)); }
                let shared = this.shared.clone();
                let w = this.filter.filter(&mut scratch, h + n, &shared);
                let k = w.min(out.len());
                out[..k].copy_from_slice(&scratch[..k]);
                this.spill.extend(&scratch[k..w]);
                if k > 0 { return Poll::Ready(Ok(k)); }
                continue;
            }
            let h = this.filter.restore(out);
            let n = match this.read_step(cx, &mut out[h..]) {
                Poll::Ready(Ok(n)) => n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {
                    // keep the withheld bytes for the next call
                    if h > 0 { this.filter.hdr[..h].copy_from_slice(&out[..h]); this.filter.held = h; }
                    return Poll::Pending;
                }
            };
            if n == 0 { return Poll::Ready(Ok(0)); }
            let shared = this.shared.clone();
            let w = this.filter.filter(out, h + n, &shared);
            if w > 0 { return Poll::Ready(Ok(w)); }
        }
    }
}

impl<S: TokioRead + TokioWrite + Unpin> AsyncWrite for RawWsIo<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        if this.wbuf.len() >= WBUF_HIGH { ready!(this.flush_inner(cx))?; }
        this.wbuf.extend_from_slice(buf);
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> { self.flush_inner(cx) }
    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if !this.close_sent {
            this.close_sent = true;
            this.out.push_back(pending(OP_CLOSE, Bytes::from_static(&[0x03, 0xE8]))); // 1000
        }
        ready!(this.flush_inner(cx))?;
        Pin::new(&mut this.sock).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures_util::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    fn yframe(typ: u8, stream: u32, value: u32, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![0, typ, 0, 0];
        v.extend_from_slice(&stream.to_be_bytes());
        v.extend_from_slice(&value.to_be_bytes());
        v.extend_from_slice(payload);
        v
    }

    /// A masked client frame.
    fn cframe(fin: bool, op: u8, payload: &[u8], mask: [u8; 4]) -> Vec<u8> {
        let mut v = vec![(if fin { 0x80 } else { 0 }) | op];
        let n = payload.len();
        if n < 126 { v.push(0x80 | n as u8); } else if n <= 0xFFFF { v.push(0x80 | 126); v.extend_from_slice(&(n as u16).to_be_bytes()); } else { v.push(0x80 | 127); v.extend_from_slice(&(n as u64).to_be_bytes()); }
        v.extend_from_slice(&mask);
        let mut p = payload.to_vec();
        apply_mask(&mut p, mask, 0);
        v.extend_from_slice(&p);
        v
    }

    fn io_pair() -> (RawWsIo<tokio::io::DuplexStream>, tokio::io::DuplexStream, Arc<Shared>) {
        let (a, b) = tokio::io::duplex(4 << 20);
        let shared = Arc::new(Shared::default());
        (RawWsIo::new(a, shared.clone(), None, 1 << 20), b, shared)
    }

    #[test]
    fn mask_matches_the_naive_loop_at_every_offset_and_length() {
        let mask = [0x12, 0x34, 0x56, 0x78];
        for off in 0..9 {
            for len in 0..40 {
                let src: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
                let mut got = src.clone();
                apply_mask(&mut got, mask, off);
                let want: Vec<u8> = src.iter().enumerate().map(|(i, b)| b ^ mask[(off + i) % 4]).collect();
                assert_eq!(got, want, "off {off} len {len}");
            }
        }
    }

    #[tokio::test]
    async fn reads_split_frames_fragments_control_frames_and_swallows_goaway() {
        let mut yamux = Vec::new();
        yamux.extend(yframe(0, 1, 5, b"hello"));
        yamux.extend(yframe(3, 0, 0, b""));            // GoAway normal: swallowed
        yamux.extend(yframe(0, 3, 300, &[7u8; 300]));
        yamux.extend(yframe(2, 0, 9, b""));             // yamux ping: passes
        let mut want = Vec::new();
        want.extend(yframe(0, 1, 5, b"hello"));
        want.extend(yframe(0, 3, 300, &[7u8; 300]));
        want.extend(yframe(2, 0, 9, b""));
        // one websocket wire image: the yamux bytes cut into fragments of 7 bytes, a Ping in the middle, a big frame at the end
        let mut wire = Vec::new();
        let frags: Vec<&[u8]> = yamux.chunks(7).collect();
        for (i, c) in frags.iter().enumerate() {
            wire.extend(cframe(i + 1 == frags.len(), if i == 0 { OP_BIN } else { OP_CONT }, c, [i as u8, 9, 200, 31]));
            if i == 3 { wire.extend(cframe(true, OP_PING, b"are you there", [1, 2, 3, 4])); }
        }
        let big: Vec<u8> = (0..70_000u32).map(|i| (i % 251) as u8).collect();
        let big_y = yframe(0, 5, big.len() as u32, &big);
        wire.extend(cframe(true, OP_BIN, &big_y, [250, 1, 2, 3]));
        want.extend(&big_y);
        for (piece, outbuf) in [(1usize, 1usize), (3, 5), (13, 12), (1000, 13), (100_000, 4096), (100_000, 100_000)] {
            let (mut io, mut peer, shared) = io_pair();
            let w = wire.clone();
            let writer = tokio::spawn(async move { for c in w.chunks(piece) { peer.write_all(c).await.unwrap(); } peer });
            let mut got = Vec::new();
            let mut buf = vec![0u8; outbuf];
            while got.len() < want.len() {
                let n = io.read(&mut buf).await.unwrap();
                assert!(n > 0, "early end at {} of {} (piece {piece}, outbuf {outbuf})", got.len(), want.len());
                got.extend_from_slice(&buf[..n]);
            }
            assert!(got == want, "bytes differ (piece {piece}, outbuf {outbuf})");
            assert!(shared.is_draining());
            // the Ping was answered with a Pong carrying the same bytes
            let mut peer = writer.await.unwrap();
            io.flush().await.unwrap();
            let mut pong = vec![0u8; 2 + 13];
            peer.read_exact(&mut pong).await.unwrap();
            assert_eq!(&pong[..2], &[0x80 | OP_PONG, 13]);
            assert_eq!(&pong[2..], b"are you there");
        }
    }

    #[tokio::test]
    async fn writes_one_binary_message_per_flush() {
        let (mut io, mut peer, _) = io_pair();
        for n in [5usize, 125, 126, 300, 65_535, 65_536, 70_000] {
            let data: Vec<u8> = (0..n).map(|i| (i % 253) as u8).collect();
            io.write_all(&data[..n / 2]).await.unwrap();
            io.write_all(&data[n / 2..]).await.unwrap();
            io.flush().await.unwrap();
            let mut h = [0u8; 2];
            peer.read_exact(&mut h).await.unwrap();
            assert_eq!(h[0], 0x80 | OP_BIN, "n {n}");
            let len = match h[1] { 126 => { let mut e = [0u8; 2]; peer.read_exact(&mut e).await.unwrap(); u16::from_be_bytes(e) as usize } 127 => { let mut e = [0u8; 8]; peer.read_exact(&mut e).await.unwrap(); u64::from_be_bytes(e) as usize } l => l as usize };
            assert_eq!(len, n);
            let mut got = vec![0u8; n];
            peer.read_exact(&mut got).await.unwrap();
            assert!(got == data, "n {n}");
        }
    }

    #[tokio::test]
    async fn refuses_unmasked_text_unknown_and_oversized_frames() {
        for (frame, what) in [
            (vec![0x82, 0x01, 0xAA], "unmasked"),
            (cframe(true, OP_TEXT, b"hi", [1, 2, 3, 4]), "text"),
            (cframe(true, 3, b"hi", [1, 2, 3, 4]), "reserved opcode"),
            (cframe(false, OP_PING, b"hi", [1, 2, 3, 4]), "fragmented control"),
            (cframe(true, OP_CONT, b"hi", [1, 2, 3, 4]), "continuation without a start"),
            (cframe(true, OP_BIN, &vec![0u8; (1 << 20) + 1], [1, 2, 3, 4]), "over max_frame"),
        ] {
            let (mut io, mut peer, _) = io_pair();
            peer.write_all(&frame).await.unwrap();
            let mut buf = [0u8; 64];
            let e = io.read(&mut buf).await.expect_err(what);
            assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{what}");
        }
    }

    #[tokio::test]
    async fn close_is_answered_and_ends_the_stream() {
        let (mut io, mut peer, _) = io_pair();
        peer.write_all(&cframe(true, OP_CLOSE, &1001u16.to_be_bytes(), [5, 6, 7, 8])).await.unwrap();
        let mut buf = [0u8; 64];
        assert_eq!(io.read(&mut buf).await.unwrap(), 0);
        io.close().await.unwrap();
        let mut echo = [0u8; 4];
        peer.read_exact(&mut echo).await.unwrap();
        assert_eq!(echo, [0x80 | OP_CLOSE, 2, 0x03, 0xE9]);
    }

    #[tokio::test]
    async fn an_idle_session_holds_no_frame_buffer_after_a_big_frame() {
        let (mut io, mut peer, _) = io_pair();
        let body = vec![1u8; 200_000];
        peer.write_all(&cframe(true, OP_BIN, &yframe(0, 1, body.len() as u32, &body), [9, 8, 7, 6])).await.unwrap();
        let mut got = 0;
        let mut buf = vec![0u8; 65_536];
        while got < 12 + body.len() { got += io.read(&mut buf).await.unwrap(); }
        assert!(io.wbuf.capacity() == 0 && io.spill.is_empty());
        // the only per-session read memory is the fixed header buffer
        assert_eq!(std::mem::size_of_val(&*io.buf), RBUF);
    }
}
