//! unicomm net: raw byte transports (tcp, tls, udp, unix, npipe, stdio) for the command line.
//!
//!   unicomm net send   <endpoint> [-d data | -f file | -] [--frame] [--read N] [--timeout s] [--hex|--base64]
//!   unicomm net listen <endpoint> [--echo] [--frame] [--once] [--exec cmd]
//!   unicomm net ping   <endpoint> [-c N] [--size N] [--frame]
//!
//! Endpoints: tcp://host:port  tls://host:port  udp://host:port  unix:///path.sock
//!            npipe://./pipe/name (Windows)  stdio://cmd?arg=a&arg=b  (or stdio:// with --exec "cmd args")
//!
//! HONEST NOTE: only tls:// is cryptographically protected (rustls, the UniComm policy setup, key exchange reported on
//! stderr). tcp, udp, unix, npipe and stdio carry NO cryptography: every use prints
//! "* plaintext transport: not post-quantum, not encrypted", and --policy pq-required|cnsa2 refuses them.
//!
//! Framing: --frame is a u32 big-endian length prefix per message (max frame enforced BEFORE allocation). The
//! [Framer] trait is the plug point for the codec-layer framing later; [LengthPrefix] is the built-in one.
//! Bounded memory: --max-frame, --max-datagram, --max-conns, --read-timeout, --conn-timeout, client --max-read.
use anyhow::{anyhow, bail, Context, Result};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::Policy;

pub const PLAINTEXT_WARNING: &str = "* plaintext transport: not post-quantum, not encrypted";
pub const DEFAULT_MAX_FRAME: usize = 1 << 20;
pub const DEFAULT_MAX_DATAGRAM: usize = 65507;
pub const DEFAULT_MAX_READ: usize = 1 << 20;

// ---------------------------------------------------------------- framing

/// Message framing. Implement this to plug the codec framing in later; read_frame/write_frame work with any Framer.
pub trait Framer: Send + Sync {
    /// Fixed header size in bytes.
    fn header_len(&self) -> usize;
    /// Payload length announced by a header (len == header_len()).
    fn payload_len(&self, header: &[u8]) -> Result<usize>;
    /// Header for a payload of this length.
    fn encode_header(&self, payload_len: usize) -> Result<Vec<u8>>;
    /// Largest payload accepted (checked before any payload allocation).
    fn max_frame(&self) -> usize;
}

/// u32 big-endian length prefix.
#[derive(Clone, Copy, Debug)]
pub struct LengthPrefix { pub max: usize }
impl Framer for LengthPrefix {
    fn header_len(&self) -> usize { 4 }
    fn payload_len(&self, h: &[u8]) -> Result<usize> { Ok(u32::from_be_bytes(h.try_into().map_err(|_| anyhow!("short frame header"))?) as usize) }
    fn encode_header(&self, n: usize) -> Result<Vec<u8>> { Ok(u32::try_from(n).map_err(|_| anyhow!("frame too large for u32"))?.to_be_bytes().to_vec()) }
    fn max_frame(&self) -> usize { self.max }
}

#[derive(Debug)]
pub struct FrameTooLarge { pub announced: usize, pub max: usize }
impl std::fmt::Display for FrameTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "frame of {} bytes exceeds max frame {}", self.announced, self.max) }
}
impl std::error::Error for FrameTooLarge {}

/// Read one frame. Ok(None) = clean EOF before the first header byte. The announced length is checked against
/// max_frame before any payload buffer exists; the payload buffer grows only as bytes actually arrive.
pub async fn read_frame<R: AsyncRead + Unpin>(r: &mut R, f: &dyn Framer) -> Result<Option<Vec<u8>>> {
    let mut h = vec![0u8; f.header_len()];
    let mut got = 0;
    while got < h.len() {
        let n = r.read(&mut h[got..]).await?;
        if n == 0 { if got == 0 { return Ok(None) } else { bail!("connection closed inside a frame header") } }
        got += n;
    }
    let len = f.payload_len(&h)?;
    if len > f.max_frame() { return Err(FrameTooLarge { announced: len, max: f.max_frame() }.into()); }
    let mut buf = Vec::new();
    let n = r.take(len as u64).read_to_end(&mut buf).await?;
    if n != len { bail!("connection closed inside a frame ({n} of {len} bytes)"); }
    Ok(Some(buf))
}

pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, f: &dyn Framer, payload: &[u8]) -> Result<()> {
    if payload.len() > f.max_frame() { return Err(FrameTooLarge { announced: payload.len(), max: f.max_frame() }.into()); }
    let mut out = f.encode_header(payload.len())?;
    out.extend_from_slice(payload);
    w.write_all(&out).await?;
    w.flush().await?;
    Ok(())
}

// ---------------------------------------------------------------- endpoints

#[derive(Clone, Debug, PartialEq)]
pub enum Endpoint {
    Tcp(String), Tls(String), Udp(String), Unix(String), Npipe(String),
    Stdio { cmd: Option<String>, args: Vec<String> },
}

fn pct(s: &str) -> String {
    let b = s.as_bytes();
    let mut o = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 3 <= b.len() && s.is_char_boundary(i + 1) && s.is_char_boundary(i + 3) {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) { o.push(v); i += 3; continue; }
        }
        o.push(b[i]); i += 1;
    }
    String::from_utf8_lossy(&o).into_owned()
}

fn check_hostport(s: &str, what: &str) -> Result<String> {
    let (h, p) = s.rsplit_once(':').ok_or_else(|| anyhow!("{what} endpoint needs host:port, got '{s}'"))?;
    if h.is_empty() { bail!("{what} endpoint has an empty host: '{s}'"); }
    p.parse::<u16>().map_err(|_| anyhow!("{what} endpoint has a bad port: '{s}'"))?;
    Ok(s.to_string())
}

impl Endpoint {
    pub fn parse(s: &str) -> Result<Endpoint> {
        let (scheme, rest) = s.split_once("://").ok_or_else(|| anyhow!("endpoint '{s}' needs a scheme: tcp:// tls:// udp:// unix:// npipe:// stdio://"))?;
        Ok(match scheme.to_ascii_lowercase().as_str() {
            "tcp" => Endpoint::Tcp(check_hostport(rest, "tcp")?),
            "tls" => Endpoint::Tls(check_hostport(rest, "tls")?),
            "udp" => Endpoint::Udp(check_hostport(rest, "udp")?),
            "unix" => { if rest.is_empty() { bail!("unix endpoint needs a path: unix:///path.sock") } Endpoint::Unix(pct(rest)) }
            "npipe" => {
                let name = rest.strip_prefix("./pipe/").or_else(|| rest.strip_prefix(".\\pipe\\")).ok_or_else(|| anyhow!("npipe endpoint looks like npipe://./pipe/name"))?;
                Endpoint::Npipe(format!(r"\\.\pipe\{}", pct(name)))
            }
            "stdio" => {
                let (c, q) = rest.split_once('?').unwrap_or((rest, ""));
                let args = q.split('&').filter_map(|kv| kv.strip_prefix("arg=")).map(pct).collect();
                Endpoint::Stdio { cmd: if c.is_empty() { None } else { Some(pct(c)) }, args }
            }
            o => bail!("unknown endpoint scheme '{o}' (tcp, tls, udp, unix, npipe, stdio)"),
        })
    }
    pub fn is_tls(&self) -> bool { matches!(self, Endpoint::Tls(_)) }
    pub fn name(&self) -> &'static str {
        match self { Endpoint::Tcp(_) => "tcp", Endpoint::Tls(_) => "tls", Endpoint::Udp(_) => "udp", Endpoint::Unix(_) => "unix", Endpoint::Npipe(_) => "npipe", Endpoint::Stdio { .. } => "stdio" }
    }
}

/// Plaintext transports: one-line warning, and a hard refusal under a PQ policy.
fn plaintext_gate(ep: &Endpoint, policy: Policy) -> Result<()> {
    if ep.is_tls() { return Ok(()); }
    if policy.requires_pq() {
        bail!("refused: {}:// is a plaintext transport (no cryptography) and policy {} requires post-quantum TLS; use tls://", ep.name(), policy.name());
    }
    eprintln!("{PLAINTEXT_WARNING}");
    Ok(())
}

// ---------------------------------------------------------------- streams

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// A connected stream; for stdio it also owns the child (killed on drop).
pub struct Conn { pub io: Box<dyn Stream>, pub peer: String, _child: Option<tokio::process::Child> }

#[derive(Clone, Debug)]
pub struct Opts {
    pub policy: Policy,
    pub cacert: Option<String>,
    pub frame: bool,
    pub max_frame: usize,
    pub timeout: Duration,
    pub exec: Option<String>,
    /// None = write, half-close, read to EOF (capped by max_read); Some(0) = do not read; Some(n) = read up to n bytes.
    pub read: Option<usize>,
    pub max_read: usize,
}
impl Default for Opts {
    fn default() -> Self {
        Opts { policy: Policy::Hybrid, cacert: None, frame: false, max_frame: DEFAULT_MAX_FRAME, timeout: Duration::from_secs(10), exec: None, read: None, max_read: DEFAULT_MAX_READ }
    }
}
impl Opts { fn framer(&self) -> LengthPrefix { LengthPrefix { max: self.max_frame } } }

fn host_of(hp: &str) -> &str { hp.rsplit_once(':').map(|x| x.0).unwrap_or(hp).trim_matches(|c| c == '[' || c == ']') }

fn split_cmd(s: &str) -> Vec<String> { s.split_whitespace().map(String::from).collect() }

fn spawn_child(cmd: &str, args: &[String]) -> Result<tokio::process::Child> {
    tokio::process::Command::new(cmd).args(args)
        .stdin(std::process::Stdio::piped()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::inherit())
        .kill_on_drop(true).spawn().with_context(|| format!("cannot start '{cmd}'"))
}

pub async fn connect(ep: &Endpoint, o: &Opts) -> Result<Conn> {
    plaintext_gate(ep, o.policy)?;
    let t = o.timeout;
    match ep {
        Endpoint::Tcp(hp) => {
            let s = timeout(t, TcpStream::connect(hp.as_str())).await.map_err(|_| anyhow!("connect to {hp} timed out"))?.with_context(|| format!("connect {hp}"))?;
            Ok(Conn { io: Box::new(s), peer: hp.clone(), _child: None })
        }
        Endpoint::Tls(hp) => {
            let tcp = timeout(t, TcpStream::connect(hp.as_str())).await.map_err(|_| anyhow!("connect to {hp} timed out"))?.with_context(|| format!("connect {hp}"))?;
            let ca = o.cacert.clone().or_else(|| { let p = format!("{}/ca.pem", crate::server::cert_dir()); std::path::Path::new(&p).exists().then_some(p) });
            let cfg = crate::client_tls(o.policy.kx(), ca.as_deref(), true, &[])?;
            let name = rustls::pki_types::ServerName::try_from(host_of(hp).to_string())?;
            let s = timeout(t, tokio_rustls::TlsConnector::from(cfg).connect(name, tcp)).await
                .map_err(|_| anyhow!("tls handshake with {hp} timed out"))?
                .map_err(|e| anyhow!("tls handshake with {hp} failed under policy {}: {e}", o.policy.name()))?;
            let group = s.get_ref().1.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or_else(|| "none".into());
            let pq = crate::is_pq(&group);
            eprintln!("* tls key_exchange={group} post_quantum={pq} policy={}", o.policy.name());
            if o.policy.requires_pq() && !pq { bail!("PQ_REQUIRED: negotiated {group}, policy {} needs a post-quantum key exchange", o.policy.name()); }
            Ok(Conn { io: Box::new(s), peer: hp.clone(), _child: None })
        }
        Endpoint::Unix(p) => {
            #[cfg(unix)]
            { let s = timeout(t, tokio::net::UnixStream::connect(p)).await.map_err(|_| anyhow!("connect to {p} timed out"))?.with_context(|| format!("connect {p}"))?;
              Ok(Conn { io: Box::new(s), peer: p.clone(), _child: None }) }
            #[cfg(not(unix))]
            { let _ = p; bail!("unix:// sockets are not available on this platform") }
        }
        Endpoint::Npipe(p) => {
            #[cfg(windows)]
            { let s = tokio::net::windows::named_pipe::ClientOptions::new().open(p).with_context(|| format!("open {p}"))?;
              Ok(Conn { io: Box::new(s), peer: p.clone(), _child: None }) }
            #[cfg(not(windows))]
            { let _ = p; bail!("npipe:// is Windows only") }
        }
        Endpoint::Stdio { cmd, args } => {
            let (c, a) = match (&o.exec, cmd) {
                (Some(e), _) => { let mut v = split_cmd(e); if v.is_empty() { bail!("--exec is empty") } let c = v.remove(0); (c, v) }
                (None, Some(c)) => (c.clone(), args.clone()),
                _ => bail!("stdio:// needs a command: stdio://cmd?arg=x or --exec \"cmd args\""),
            };
            let mut child = spawn_child(&c, &a)?;
            let io = tokio::io::join(child.stdout.take().unwrap(), child.stdin.take().unwrap());
            Ok(Conn { io: Box::new(io), peer: c, _child: Some(child) })
        }
        Endpoint::Udp(_) => bail!("udp:// is datagram based; it has no stream connection"),
    }
}

// ---------------------------------------------------------------- send / ping

/// Send one message and return the reply (empty when --read 0).
pub async fn send(ep: &Endpoint, o: &Opts, data: &[u8]) -> Result<Vec<u8>> {
    if let Endpoint::Udp(hp) = ep { return udp_send(hp, o, data).await; }
    let mut c = connect(ep, o).await?;
    let t = o.timeout;
    if o.frame {
        let f = o.framer();
        timeout(t, write_frame(&mut c.io, &f, data)).await.map_err(|_| anyhow!("write timed out"))??;
        if o.read == Some(0) { return Ok(Vec::new()); }
        let r = timeout(t, read_frame(&mut c.io, &f)).await.map_err(|_| anyhow!("timed out waiting for a reply frame"))??;
        return r.ok_or_else(|| anyhow!("peer closed without a reply frame"));
    }
    timeout(t, c.io.write_all(data)).await.map_err(|_| anyhow!("write timed out"))??;
    c.io.flush().await?;
    let limit = match o.read { Some(n) => n, None => o.max_read };
    if limit == 0 { return Ok(Vec::new()); }
    if o.read.is_none() { let _ = timeout(t, c.io.shutdown()).await; }
    let mut out = Vec::new();
    let mut buf = vec![0u8; 16 * 1024];
    while out.len() < limit {
        // with an explicit --read N the peer may legitimately stay open: once data arrived, only wait a short settle time
        let wait = if o.read.is_some() && !out.is_empty() { t.min(Duration::from_millis(250)) } else { t };
        let want = buf.len().min(limit - out.len());
        match timeout(wait, c.io.read(&mut buf[..want])).await {
            Err(_) => { if out.is_empty() { bail!("timed out waiting for a reply") } break }
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => out.extend_from_slice(&buf[..n]),
            Ok(Err(e)) => { if out.is_empty() { return Err(e.into()) } break }
        }
    }
    Ok(out)
}

async fn udp_sock(hp: &str) -> Result<UdpSocket> {
    let addr = tokio::net::lookup_host(hp).await?.next().ok_or_else(|| anyhow!("cannot resolve {hp}"))?;
    let s = UdpSocket::bind(if addr.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" }).await?;
    s.connect(addr).await?;
    Ok(s)
}

async fn udp_send(hp: &str, o: &Opts, data: &[u8]) -> Result<Vec<u8>> {
    plaintext_gate(&Endpoint::Udp(hp.into()), o.policy)?;
    if o.frame { bail!("--frame does not apply to udp: a datagram is already a message") }
    if data.len() > DEFAULT_MAX_DATAGRAM { bail!("datagram of {} bytes exceeds the UDP limit {}", data.len(), DEFAULT_MAX_DATAGRAM) }
    let s = udp_sock(hp).await?;
    s.send(data).await?;
    if o.read == Some(0) { return Ok(Vec::new()); }
    let cap = o.read.unwrap_or(DEFAULT_MAX_DATAGRAM).min(DEFAULT_MAX_DATAGRAM);
    let mut buf = vec![0u8; cap.max(1)];
    let n = timeout(o.timeout, s.recv(&mut buf)).await.map_err(|_| anyhow!("timed out waiting for a reply datagram"))??;
    buf.truncate(n);
    Ok(buf)
}

pub struct PingStats { pub sent: usize, pub received: usize, pub min_ms: f64, pub avg_ms: f64, pub max_ms: f64 }

/// Round-trip timing against an echo listener. Prints one line per probe to stdout.
pub async fn ping(ep: &Endpoint, o: &Opts, count: usize, size: usize) -> Result<PingStats> {
    let size = size.max(8);
    let mk = |seq: u64| { let mut p = vec![0xA5u8; size]; p[..8].copy_from_slice(&seq.to_be_bytes()); p };
    let mut rtts: Vec<f64> = Vec::new();
    if let Endpoint::Udp(hp) = ep {
        plaintext_gate(ep, o.policy)?;
        let s = udp_sock(hp).await?;
        let mut buf = vec![0u8; DEFAULT_MAX_DATAGRAM];
        for seq in 0..count as u64 {
            let t0 = Instant::now();
            s.send(&mk(seq)).await?;
            match timeout(o.timeout, s.recv(&mut buf)).await {
                Ok(Ok(n)) if n >= 8 && buf[..8] == seq.to_be_bytes() => { let ms = t0.elapsed().as_secs_f64() * 1e3; rtts.push(ms); println!("reply from {hp}: seq={seq} bytes={n} time={ms:.3}ms"); }
                _ => println!("no reply from {hp}: seq={seq} (timeout {}s)", o.timeout.as_secs_f64()),
            }
        }
    } else {
        let t0 = Instant::now();
        let mut c = connect(ep, o).await?;
        println!("connected to {} in {:.3}ms", c.peer, t0.elapsed().as_secs_f64() * 1e3);
        let f = o.framer();
        for seq in 0..count as u64 {
            let p = mk(seq);
            let t0 = Instant::now();
            let r: Result<Vec<u8>> = async {
                if o.frame {
                    write_frame(&mut c.io, &f, &p).await?;
                    read_frame(&mut c.io, &f).await?.ok_or_else(|| anyhow!("peer closed"))
                } else {
                    c.io.write_all(&p).await?; c.io.flush().await?;
                    let mut b = vec![0u8; size]; c.io.read_exact(&mut b).await?; Ok(b)
                }
            }.await;
            let r = match timeout(o.timeout, async { r }).await { Ok(r) => r, Err(_) => Err(anyhow!("timeout")) };
            match r {
                Ok(b) if b == p => { let ms = t0.elapsed().as_secs_f64() * 1e3; rtts.push(ms); println!("reply from {}: seq={seq} bytes={} time={ms:.3}ms", c.peer, b.len()); }
                Ok(_) => println!("mismatched reply from {}: seq={seq}", c.peer),
                Err(e) => { println!("no reply from {}: seq={seq} ({e})", c.peer); break }
            }
        }
    }
    let st = PingStats {
        sent: count, received: rtts.len(),
        min_ms: rtts.iter().cloned().fold(f64::INFINITY, f64::min),
        avg_ms: if rtts.is_empty() { 0.0 } else { rtts.iter().sum::<f64>() / rtts.len() as f64 },
        max_ms: rtts.iter().cloned().fold(0.0, f64::max),
    };
    if st.received > 0 { println!("{} sent, {} received, rtt min/avg/max = {:.3}/{:.3}/{:.3} ms", st.sent, st.received, st.min_ms, st.avg_ms, st.max_ms); }
    else { println!("{} sent, 0 received", st.sent); bail!("no replies (is the peer an echo listener? try: unicomm net listen <endpoint> --echo)") }
    Ok(st)
}

// ---------------------------------------------------------------- listen

#[derive(Clone, Debug)]
pub struct ListenOpts {
    pub policy: Policy,
    pub cert: Option<String>,
    pub key: Option<String>,
    pub cert_dir: Option<String>,
    pub echo: bool,
    pub frame: bool,
    pub once: bool,
    pub exec: Option<String>,
    pub max_frame: usize,
    pub max_datagram: usize,
    pub max_conns: usize,
    pub read_timeout: Duration,
    pub conn_timeout: Duration,
}
impl Default for ListenOpts {
    fn default() -> Self {
        ListenOpts { policy: Policy::Hybrid, cert: None, key: None, cert_dir: None, echo: false, frame: false, once: false, exec: None,
            max_frame: DEFAULT_MAX_FRAME, max_datagram: DEFAULT_MAX_DATAGRAM, max_conns: 64, read_timeout: Duration::from_secs(30), conn_timeout: Duration::from_secs(300) }
    }
}

enum Listener { Tcp(TcpListener), #[cfg(unix)] Unix(tokio::net::UnixListener) }
impl Listener {
    async fn accept(&self) -> std::io::Result<(Box<dyn Stream>, String)> {
        match self {
            Listener::Tcp(l) => { let (s, a) = l.accept().await?; Ok((Box::new(s), a.to_string())) }
            #[cfg(unix)]
            Listener::Unix(l) => { let (s, _) = l.accept().await?; Ok((Box::new(s), "unix-peer".into())) }
        }
    }
}

/// Serve until cancelled (or after the first connection/datagram with --once). The bound endpoint
/// (e.g. tcp://127.0.0.1:41234 when port 0 was asked) is sent on bound once listening.
pub async fn serve(ep: &Endpoint, o: ListenOpts, bound: Option<tokio::sync::oneshot::Sender<String>>) -> Result<()> {
    plaintext_gate(ep, o.policy)?;
    let note = |s: String| { if let Some(b) = bound { let _ = b.send(s); } };
    if let Endpoint::Udp(hp) = ep { return serve_udp(hp, &o, note).await; }
    let (listener, acceptor, shown): (Listener, Option<tokio_rustls::TlsAcceptor>, String) = match ep {
        Endpoint::Tcp(hp) | Endpoint::Tls(hp) => {
            let l = TcpListener::bind(hp.as_str()).await.with_context(|| format!("bind {hp}"))?;
            let addr = l.local_addr()?;
            let acc = if ep.is_tls() { Some(tls_acceptor(&o)?) } else { None };
            (Listener::Tcp(l), acc, format!("{}://{addr}", ep.name()))
        }
        Endpoint::Unix(p) => {
            #[cfg(unix)]
            { let _ = std::fs::remove_file(p); (Listener::Unix(tokio::net::UnixListener::bind(p).with_context(|| format!("bind {p}"))?), None, format!("unix://{p}")) }
            #[cfg(not(unix))]
            { let _ = p; bail!("unix:// sockets are not available on this platform") }
        }
        Endpoint::Npipe(_) => bail!("net listen does not support npipe:// (connect-only)"),
        Endpoint::Stdio { .. } => bail!("net listen does not support stdio:// (use tcp/tls/udp/unix with --exec to bridge a command)"),
        Endpoint::Udp(_) => unreachable!(),
    };
    eprintln!("* listening on {shown} policy={} frame={} max_conns={} read_timeout={}s", o.policy.name(), o.frame, o.max_conns, o.read_timeout.as_secs_f64());
    note(shown);
    let sem = std::sync::Arc::new(tokio::sync::Semaphore::new(o.max_conns.max(1)));
    let o = std::sync::Arc::new(o);
    loop {
        let permit = sem.clone().acquire_owned().await?; // at the limit we stop accepting: backpressure, bounded memory
        let (s, peer) = match listener.accept().await { Ok(x) => x, Err(e) => { eprintln!("* accept error: {e}"); continue } };
        let (o2, acc) = (o.clone(), acceptor.clone());
        let job = async move {
            let _p = permit;
            let r = timeout(o2.conn_timeout, conn_task(s, peer.clone(), acc, &o2)).await;
            match r { Ok(Ok(())) => {} Ok(Err(e)) => eprintln!("* {peer}: {e:#}"), Err(_) => eprintln!("* {peer}: connection lifetime limit ({}s) reached, closed", o2.conn_timeout.as_secs_f64()) }
        };
        if o.once { job.await; return Ok(()); }
        tokio::spawn(job);
    }
}

fn tls_acceptor(o: &ListenOpts) -> Result<tokio_rustls::TlsAcceptor> {
    if let Some(d) = &o.cert_dir { crate::server::set_cert_dir(d); }
    let ck = match (&o.cert, &o.key) {
        (Some(c), Some(k)) => Some((c.clone(), k.clone())),
        (None, None) => {
            static PKI: std::sync::Mutex<()> = std::sync::Mutex::new(()); // ensure_certs is not safe to race (two listeners would reissue the CA)
            let _g = PKI.lock().unwrap_or_else(|e| e.into_inner());
            crate::server::ensure_certs()?;
            None
        }
        _ => bail!("--cert and --key go together"),
    };
    let cfg = crate::server::server_config_with(o.policy.kx(), &[], ck.as_ref().map(|(c, k)| (c.as_str(), k.as_str())))?;
    Ok(tokio_rustls::TlsAcceptor::from(std::sync::Arc::new(cfg)))
}

async fn conn_task(s: Box<dyn Stream>, peer: String, acc: Option<tokio_rustls::TlsAcceptor>, o: &ListenOpts) -> Result<()> {
    let s: Box<dyn Stream> = match acc {
        None => s,
        Some(a) => {
            let t = timeout(o.read_timeout, a.accept(s)).await.map_err(|_| anyhow!("tls handshake timed out"))?
                .map_err(|e| anyhow!("tls handshake refused under policy {}: {e}", o.policy.name()))?;
            let g = t.get_ref().1.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or_else(|| "none".into());
            eprintln!("* tls peer={peer} key_exchange={g} post_quantum={} policy={}", crate::is_pq(&g), o.policy.name());
            Box::new(t)
        }
    };
    handle(s, o).await
}

fn out_write(b: &[u8], nl: bool) { use std::io::Write; let mut so = std::io::stdout().lock(); let _ = so.write_all(b); if nl { let _ = so.write_all(b"\n"); } let _ = so.flush(); }

async fn handle(mut s: Box<dyn Stream>, o: &ListenOpts) -> Result<()> {
    let f = LengthPrefix { max: o.max_frame };
    let rt = o.read_timeout;
    if let Some(cmd) = &o.exec { return exec_bridge(s, cmd, o).await; }
    if o.frame {
        loop {
            // one timeout around the WHOLE frame: trickling bytes cannot hold the connection open (slow loris)
            let fr = timeout(rt, read_frame(&mut s, &f)).await.map_err(|_| anyhow!("read timeout ({}s) waiting for a frame, closed", rt.as_secs_f64()))??;
            let Some(fr) = fr else { return Ok(()) };
            if o.echo { write_frame(&mut s, &f, &fr).await?; } else { out_write(&fr, true); }
        }
    }
    let mut buf = vec![0u8; 16 * 1024];
    loop {
        let n = timeout(rt, s.read(&mut buf)).await.map_err(|_| anyhow!("read timeout ({}s), closed", rt.as_secs_f64()))??;
        if n == 0 { let _ = s.shutdown().await; return Ok(()); }
        if o.echo { s.write_all(&buf[..n]).await?; s.flush().await?; } else { out_write(&buf[..n], false); }
    }
}

async fn exec_bridge(s: Box<dyn Stream>, cmd: &str, o: &ListenOpts) -> Result<()> {
    let mut v = split_cmd(cmd);
    if v.is_empty() { bail!("--exec is empty") }
    let c = v.remove(0);
    let mut child = spawn_child(&c, &v)?;
    let (mut cin, mut cout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
    let (mut r, mut w) = tokio::io::split(s);
    let (frame, f, rt) = (o.frame, LengthPrefix { max: o.max_frame }, o.read_timeout);
    let up = async move {
        let res: Result<()> = async {
            if frame { loop { match timeout(rt, read_frame(&mut r, &f)).await.map_err(|_| anyhow!("read timeout"))?? { Some(p) => cin.write_all(&p).await?, None => break } } }
            else { let mut b = vec![0u8; 16 * 1024]; loop { let n = timeout(rt, r.read(&mut b)).await.map_err(|_| anyhow!("read timeout"))??; if n == 0 { break } cin.write_all(&b[..n]).await?; } }
            Ok(())
        }.await;
        drop(cin); // child sees EOF
        res
    };
    let down = async move {
        let mut b = vec![0u8; o.max_frame.min(16 * 1024).max(1)];
        loop {
            let n = cout.read(&mut b).await?;
            if n == 0 { break }
            if frame { write_frame(&mut w, &f, &b[..n]).await?; } else { w.write_all(&b[..n]).await?; w.flush().await?; }
        }
        let _ = w.shutdown().await;
        Ok::<(), anyhow::Error>(())
    };
    let (a, b) = tokio::join!(up, down);
    a?; b?;
    let _ = child.wait().await;
    Ok(())
}

async fn serve_udp(hp: &str, o: &ListenOpts, note: impl FnOnce(String)) -> Result<()> {
    let s = UdpSocket::bind(hp).await.with_context(|| format!("bind {hp}"))?;
    let shown = format!("udp://{}", s.local_addr()?);
    eprintln!("* listening on {shown} max_datagram={}", o.max_datagram);
    note(shown);
    let cap = o.max_datagram.min(DEFAULT_MAX_DATAGRAM);
    let mut buf = vec![0u8; cap + 1]; // one spare byte: a datagram longer than the cap is detected, not silently truncated
    loop {
        let (n, peer) = s.recv_from(&mut buf).await?;
        if n > cap { eprintln!("* udp from {peer}: datagram over {cap} bytes dropped"); continue }
        eprintln!("* udp from {peer}: {n} bytes");
        if o.echo { s.send_to(&buf[..n], peer).await?; } else { out_write(&buf[..n], false); }
        if o.once { return Ok(()); }
    }
}

// ---------------------------------------------------------------- CLI

const HELP: &str = "unicomm net: raw byte transports (tcp tls udp unix npipe stdio)

  unicomm net send   <endpoint> [-d data | -f file | -] [--frame] [--read N] [--timeout s] [--hex|--base64]
  unicomm net listen <endpoint> [--echo] [--frame] [--once] [--exec cmd]
  unicomm net ping   <endpoint> [-c N] [--size N] [--frame]

endpoints:
  tcp://host:port   tls://host:port   udp://host:port   unix:///path.sock
  npipe://./pipe/name (Windows, send/ping only)   stdio://cmd?arg=a&arg=b  or  stdio:// with --exec \"cmd args\"

options:
  --policy hybrid|pq-required|cnsa2|classical   tls policy (default hybrid); pq-required/cnsa2 refuse plaintext transports
  --cacert FILE        extra CA for tls (default <cert-dir>/ca.pem when present, plus OS roots)
  --cert F --key F     listener certificate (default: local dev CA in --cert-dir, default ./certs)
  --frame              u32 big-endian length-prefixed messages
  --read N             send: read up to N bytes (0 = do not read); default: half-close and read to EOF
  --timeout s          send/ping: connect, handshake and reply timeout (default 10)
  --max-frame N        largest frame accepted (default 1048576), checked before allocating
  --max-datagram N     udp listener datagram cap (default 65507)
  --max-conns N        listener concurrent connections (default 64)
  --read-timeout s     listener idle / per-frame read timeout (default 30)
  --conn-timeout s     listener connection lifetime cap (default 300)
  --max-read N         send: cap on bytes read when reading to EOF (default 1048576)
  --echo  --once  --exec cmd      listener: echo back | stop after one connection/datagram | bridge each connection to a command
  --hex | --base64     send: print the reply encoded instead of raw

only tls:// is encrypted. tcp, udp, unix, npipe and stdio have no cryptography and print:
  * plaintext transport: not post-quantum, not encrypted
";

fn b64(d: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in d.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 { if i <= c.len() { o.push(T[(n >> (18 - 6 * i) & 63) as usize] as char) } else { o.push('=') } }
    }
    o
}

struct Parsed { ep: Option<String>, o: Opts, l: ListenOpts, data: Option<String>, file: Option<String>, stdin: bool, hex: bool, b64: bool, count: usize, size: usize }

fn parse(args: &[String]) -> Result<Parsed> {
    let mut p = Parsed { ep: None, o: Opts::default(), l: ListenOpts::default(), data: None, file: None, stdin: false, hex: false, b64: false, count: 4, size: 32 };
    let mut it = args.iter();
    fn val<'a>(it: &mut std::slice::Iter<'a, String>, f: &str) -> Result<&'a String> { it.next().ok_or_else(|| anyhow!("{f} needs a value")) }
    fn num(s: &str, f: &str) -> Result<usize> { s.parse().map_err(|_| anyhow!("{f} needs a number, got '{s}'")) }
    fn secs(s: &str, f: &str) -> Result<Duration> { let v: f64 = s.parse().map_err(|_| anyhow!("{f} needs seconds, got '{s}'"))?; if !(v > 0.0) { bail!("{f} must be > 0") } Ok(Duration::from_secs_f64(v)) }
    while let Some(a) = it.next() {
        match a.as_str() {
            "-d" | "--data" => p.data = Some(val(&mut it, a)?.clone()),
            "-f" | "--file" => p.file = Some(val(&mut it, a)?.clone()),
            "-" => p.stdin = true,
            "--frame" => { p.o.frame = true; p.l.frame = true }
            "--read" => p.o.read = Some(num(val(&mut it, a)?, a)?),
            "--max-read" => p.o.max_read = num(val(&mut it, a)?, a)?,
            "--timeout" => p.o.timeout = secs(val(&mut it, a)?, a)?,
            "--policy" | "--profile" => { let v = val(&mut it, a)?; let pol = Policy::parse(v).ok_or_else(|| anyhow!("unknown policy '{v}' (hybrid, pq-required, cnsa2, classical)"))?; p.o.policy = pol; p.l.policy = pol }
            "--require-pq" => { p.o.policy = Policy::PqRequired; p.l.policy = Policy::PqRequired }
            "--cacert" => p.o.cacert = Some(val(&mut it, a)?.clone()),
            "--cert" => p.l.cert = Some(val(&mut it, a)?.clone()),
            "--key" => p.l.key = Some(val(&mut it, a)?.clone()),
            "--cert-dir" => p.l.cert_dir = Some(val(&mut it, a)?.clone()),
            "--max-frame" => { let n = num(val(&mut it, a)?, a)?; p.o.max_frame = n; p.l.max_frame = n }
            "--max-datagram" => p.l.max_datagram = num(val(&mut it, a)?, a)?,
            "--max-conns" => p.l.max_conns = num(val(&mut it, a)?, a)?,
            "--read-timeout" => p.l.read_timeout = secs(val(&mut it, a)?, a)?,
            "--conn-timeout" => p.l.conn_timeout = secs(val(&mut it, a)?, a)?,
            "--echo" => p.l.echo = true,
            "--once" => p.l.once = true,
            "--exec" => { let v = val(&mut it, a)?.clone(); p.o.exec = Some(v.clone()); p.l.exec = Some(v) }
            "--hex" => p.hex = true,
            "--base64" => p.b64 = true,
            "-c" | "--count" => p.count = num(val(&mut it, a)?, a)?.max(1),
            "--size" => p.size = num(val(&mut it, a)?, a)?,
            f if f.starts_with('-') => bail!("unknown option '{f}' (see unicomm net --help)"),
            _ => { if p.ep.is_some() { bail!("unexpected argument '{a}'") } p.ep = Some(a.clone()) }
        }
    }
    Ok(p)
}

pub async fn run(args: Vec<String>) -> Result<()> {
    let mut args = args;
    if args.first().map(|a| a.starts_with("unicomm")).unwrap_or(false) { args.remove(0); }
    if args.first().map(|a| a == "net").unwrap_or(false) { args.remove(0); }
    let Some(sub) = args.first().cloned() else { print!("{HELP}"); return Ok(()) };
    if matches!(sub.as_str(), "-h" | "--help" | "help") || args.iter().any(|a| a == "-h" || a == "--help") { print!("{HELP}"); return Ok(()) }
    let p = parse(&args[1..])?;
    let ep = Endpoint::parse(p.ep.as_deref().ok_or_else(|| anyhow!("missing <endpoint> (see unicomm net --help)"))?)?;
    match sub.as_str() {
        "send" => {
            let mut data: Vec<u8> = Vec::new();
            if let Some(d) = &p.data { data = d.clone().into_bytes(); }
            else if let Some(f) = &p.file { data = std::fs::read(f).with_context(|| format!("read {f}"))?; }
            else if p.stdin { let cap = (p.o.max_frame.max(DEFAULT_MAX_FRAME) as u64) * 16; tokio::io::stdin().take(cap + 1).read_to_end(&mut data).await?; if data.len() as u64 > cap { bail!("stdin larger than {cap} bytes") } }
            let r = send(&ep, &p.o, &data).await?;
            if p.hex { println!("{}", r.iter().map(|b| format!("{b:02x}")).collect::<String>()); }
            else if p.b64 { println!("{}", b64(&r)); }
            else { out_write(&r, false); }
            Ok(())
        }
        "listen" => serve(&ep, p.l, None).await,
        "ping" => ping(&ep, &p.o, p.count, p.size).await.map(|_| ()),
        o => bail!("unknown net command '{o}' (send, listen, ping)"),
    }
}
