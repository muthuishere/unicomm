//! pqbench: reproducible handshake / bytes-on-wire / CPU / throughput benchmark for classical X25519 vs hybrid
//! X25519MLKEM768 vs MLKEM1024 key exchange, over TCP (TLS 1.3) and QUIC, on one machine over loopback.
//!
//!   cd mvp && cargo run --release --bin pqbench -- --iters 1000 --rounds 3 --bulk-mib 512 --out ../docs/benchmarks.json
//!   cargo run --release --bin pqbench -- --iters 20 --rounds 1 --bulk-mib 16       (smoke run, seconds)
//!
//! What it controls (so the key exchange is the only variable):
//!   * client and server both offer exactly ONE group (no negotiation, no HelloRetryRequest), TLS 1.3 only, same P-384 ECDSA
//!     leaf + CA chain (UniComm's local PKI) for the three kx rows, same cipher suite preference (server order, AES-256-GCM first);
//!   * every handshake is full: client resumption disabled, server sends no tickets and keeps no session storage;
//!   * the server runs in a SEPARATE PROCESS (this binary, 'serve' subcommand) so client and server CPU are measured
//!     separately with getrusage; the server counts its own completed handshakes;
//!   * a 'cnsa2 as shipped' row (MLKEM1024 + AES-256 only + ML-DSA-87 leaf) is TCP only: it changes the certificate and the
//!     signature, so it is NOT a clean key-exchange comparison. QUIC cannot run it (rustls QUIC needs AES-128-GCM negotiable).
//! Bytes on wire: TCP = bytes the client read/wrote at the socket until the handshake finished (TLS records only, no TCP/IP
//! headers); QUIC = quinn UDP payload bytes (stats().udp_tx/udp_rx) at handshake completion, incl. Initial padding to 1200.
//! Latency: client-side wall time of TlsConnector::connect / quinn connect (TCP connect time reported separately).
use anyhow::{anyhow, Result};
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::io::{BufRead, Read, Write};
use std::pin::Pin;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use unicomm_core::{quic_client, quic_initial_suite, server, Kx};

#[derive(Clone, Copy, PartialEq, Debug)]
enum Group { Classical, Hybrid, Mlkem1024, Cnsa2 }
impl Group {
    fn name(self) -> &'static str { match self { Group::Classical => "classical X25519", Group::Hybrid => "hybrid X25519MLKEM768", Group::Mlkem1024 => "MLKEM1024 (P-384 cert)", Group::Cnsa2 => "cnsa2 as shipped (MLKEM1024+ML-DSA-87)" } }
    fn arg(self) -> &'static str { match self { Group::Classical => "classical", Group::Hybrid => "hybrid", Group::Mlkem1024 => "mlkem1024", Group::Cnsa2 => "cnsa2" } }
    fn parse(s: &str) -> Group { match s { "classical" => Group::Classical, "hybrid" => Group::Hybrid, "mlkem1024" => Group::Mlkem1024, "cnsa2" => Group::Cnsa2, _ => panic!("bad group {s}") } }
}
#[derive(Clone, Copy, PartialEq, Debug)]
enum Transport { Tcp, Quic }
impl Transport { fn arg(self) -> &'static str { match self { Transport::Tcp => "tcp", Transport::Quic => "quic" } } }

fn provider(g: Group) -> Arc<CryptoProvider> {
    match g {
        Group::Cnsa2 => unicomm_core::provider(Kx::Cnsa2),
        _ => {
            let mut p = aws_lc_rs::default_provider();
            p.kx_groups = vec![match g { Group::Classical => aws_lc_rs::kx_group::X25519, Group::Hybrid => aws_lc_rs::kx_group::X25519MLKEM768, _ => aws_lc_rs::kx_group::MLKEM1024 }];
            Arc::new(p)
        }
    }
}

fn server_cfg(g: Group, certs: &str, alpn: &[u8]) -> Result<Arc<ServerConfig>> {
    let (c, k) = if g == Group::Cnsa2 { ("cnsa2-cert.pem", "cnsa2-key.pem") } else { ("cert.pem", "key.pem") };
    let chain = CertificateDer::pem_file_iter(format!("{certs}/{c}"))?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(format!("{certs}/{k}"))?;
    let mut cfg = ServerConfig::builder_with_provider(provider(g)).with_protocol_versions(&[&rustls::version::TLS13])?.with_no_client_auth().with_single_cert(chain, key)?;
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.ignore_client_order = true;
    cfg.send_tls13_tickets = 0;
    cfg.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(Arc::new(cfg))
}

fn client_cfg(g: Group, certs: &str, alpn: &[u8]) -> Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(format!("{certs}/ca.pem"))? { roots.add(c?)?; }
    let mut cfg = ClientConfig::builder_with_provider(provider(g)).with_protocol_versions(&[&rustls::version::TLS13])?.with_root_certificates(roots).with_no_client_auth();
    cfg.alpn_protocols = vec![alpn.to_vec()];
    cfg.resumption = rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg))
}

#[cfg(unix)]
fn cpu_us() -> u64 {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    let t = |v: libc::timeval| v.tv_sec as u64 * 1_000_000 + v.tv_usec as u64;
    t(ru.ru_utime) + t(ru.ru_stime)
}
/// Windows: CPU time is not measured (the CPU columns read 0); latency, bytes and throughput still work.
#[cfg(not(unix))]
fn cpu_us() -> u64 { 0 }

// ---------------- server process ----------------
async fn serve(t: Transport, g: Group, certs: String) -> Result<()> {
    let count = Arc::new(AtomicU64::new(0));
    let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();
    std::thread::spawn(move || { let mut b = [0u8; 64]; while std::io::stdin().read(&mut b).map(|n| n > 0).unwrap_or(false) {} let _ = stop_tx.send(()); });
    let zeros = Arc::new(vec![0u8; 64 * 1024]);
    let acceptor_task: tokio::task::JoinHandle<()>;
    match t {
        Transport::Tcp => {
            let acc = tokio_rustls::TlsAcceptor::from(server_cfg(g, &certs, b"bench")?);
            let l = TcpListener::bind("127.0.0.1:0").await?;
            println!("READY {} {}", l.local_addr()?.port(), cpu_us()); std::io::stdout().flush()?;
            let count = count.clone();
            acceptor_task = tokio::spawn(async move {
                loop {
                    let Ok((tcp, _)) = l.accept().await else { break };
                    let (acc, count, zeros) = (acc.clone(), count.clone(), zeros.clone());
                    tokio::spawn(async move {
                        let _ = tcp.set_nodelay(true);
                        let Ok(mut s) = acc.accept(tcp).await else { return };
                        count.fetch_add(1, Relaxed);
                        let mut n = [0u8; 8];
                        if s.read_exact(&mut n).await.is_err() { return }
                        let mut left = u64::from_be_bytes(n);
                        while left > 0 { let k = left.min(zeros.len() as u64) as usize; if s.write_all(&zeros[..k]).await.is_err() { return } left -= k as u64; }
                        let _ = s.shutdown().await;
                    });
                }
            });
        }
        Transport::Quic => {
            let q = quinn::crypto::rustls::QuicServerConfig::with_initial(server_cfg(g, &certs, b"bench")?, quic_initial_suite())?;
            let ep = quinn::Endpoint::server(quinn::ServerConfig::with_crypto(Arc::new(q)), "127.0.0.1:0".parse()?)?;
            println!("READY {} {}", ep.local_addr()?.port(), cpu_us()); std::io::stdout().flush()?;
            let count = count.clone();
            acceptor_task = tokio::spawn(async move {
                while let Some(inc) = ep.accept().await {
                    let (count, zeros) = (count.clone(), zeros.clone());
                    tokio::spawn(async move {
                        let Ok(conn) = inc.await else { return };
                        count.fetch_add(1, Relaxed);
                        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            let zeros = zeros.clone();
                            tokio::spawn(async move {
                                let mut n = [0u8; 8];
                                if recv.read_exact(&mut n).await.is_err() { return }
                                let mut left = u64::from_be_bytes(n);
                                while left > 0 { let k = left.min(zeros.len() as u64) as usize; if send.write_all(&zeros[..k]).await.is_err() { return } left -= k as u64; }
                                let _ = send.finish();
                                let _ = send.stopped().await;
                            });
                        }
                    });
                }
            });
        }
    }
    let _ = stop_rx.await;
    acceptor_task.abort();
    println!("DONE {} {}", count.load(Relaxed), cpu_us()); std::io::stdout().flush()?;
    Ok(())
}

struct Child { child: std::process::Child, out: std::io::BufReader<std::process::ChildStdout>, port: u16, cpu_ready: u64 }
fn spawn_server(t: Transport, g: Group, certs: &str) -> Result<Child> {
    let mut child = Command::new(std::env::current_exe()?).args(["serve", "--transport", t.arg(), "--group", g.arg(), "--certs", certs]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    out.read_line(&mut line)?;
    let p: Vec<&str> = line.split_whitespace().collect();
    if p.len() != 3 || p[0] != "READY" { return Err(anyhow!("server said {line:?}")); }
    Ok(Child { child, port: p[1].parse()?, cpu_ready: p[2].parse()?, out })
}
impl Child {
    /// Stops the server and returns (handshakes it completed, its CPU us since READY).
    fn finish(mut self) -> Result<(u64, u64)> {
        drop(self.child.stdin.take());
        let mut line = String::new();
        self.out.read_line(&mut line)?;
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() != 3 || p[0] != "DONE" { return Err(anyhow!("server said {line:?}")); }
        let _ = self.child.wait();
        Ok((p[1].parse()?, p[2].parse::<u64>()?.saturating_sub(self.cpu_ready)))
    }
}

// ---------------- client ----------------
struct Counted { inner: TcpStream, tx: Arc<AtomicU64>, rx: Arc<AtomicU64> }
impl AsyncRead for Counted {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &r { self.rx.fetch_add((buf.filled().len() - before) as u64, Relaxed); }
        r
    }
}
impl AsyncWrite for Counted {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<std::io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, b);
        if let Poll::Ready(Ok(n)) = &r { self.tx.fetch_add(*n as u64, Relaxed); }
        r
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> { Pin::new(&mut self.inner).poll_flush(cx) }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> { Pin::new(&mut self.inner).poll_shutdown(cx) }
}

#[derive(Default, Clone)]
struct Sample { hs_ns: u64, tx: u64, rx: u64 }

async fn tcp_once(port: u16, conn: &tokio_rustls::TlsConnector, bulk: u64) -> Result<(Sample, String, f64)> {
    let tcp = TcpStream::connect(("127.0.0.1", port)).await?;
    tcp.set_nodelay(true)?;
    let (tx, rx) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let t1 = Instant::now();
    let mut s = conn.connect(ServerName::try_from("localhost")?, Counted { inner: tcp, tx: tx.clone(), rx: rx.clone() }).await?;
    let t2 = Instant::now();
    let cipher = s.get_ref().1.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite())).unwrap_or_default();
    let smp = Sample { hs_ns: (t2 - t1).as_nanos() as u64, tx: tx.load(Relaxed), rx: rx.load(Relaxed) };
    // request 'bulk' bytes and read to EOF: orders the teardown (the server closes first, so no client TIME_WAIT pile-up)
    let t3 = Instant::now();
    s.write_all(&bulk.to_be_bytes()).await?;
    let mut buf = vec![0u8; 256 * 1024];
    let mut got = 0u64;
    loop { match s.read(&mut buf).await { Ok(0) => break, Ok(n) => got += n as u64, Err(_) => break } }
    if got != bulk { return Err(anyhow!("short read: {got} of {bulk}")); }
    Ok((smp, cipher, got as f64 / (1 << 20) as f64 / t3.elapsed().as_secs_f64().max(1e-9)))
}

async fn quic_once(ep: &quinn::Endpoint, port: u16, bulk: u64) -> Result<(Sample, f64)> {
    let t0 = Instant::now();
    let conn = ep.connect(([127, 0, 0, 1], port).into(), "localhost")?.await?;
    let hs = t0.elapsed();
    let st = conn.stats();
    let smp = Sample { hs_ns: hs.as_nanos() as u64, tx: st.udp_tx.bytes, rx: st.udp_rx.bytes };
    let mut mibs = 0.0;
    if bulk > 0 {
        let t3 = Instant::now();
        let (mut send, mut recv) = conn.open_bi().await?;
        send.write_all(&bulk.to_be_bytes()).await?;
        send.finish()?;
        let mut buf = vec![0u8; 256 * 1024];
        let mut got = 0u64;
        while let Some(n) = recv.read(&mut buf).await? { got += n as u64; }
        if got != bulk { return Err(anyhow!("short read: {got} of {bulk}")); }
        mibs = got as f64 / (1 << 20) as f64 / t3.elapsed().as_secs_f64().max(1e-9);
    }
    conn.close(0u32.into(), b"");
    Ok((smp, mibs))
}

struct Lat { samples: Vec<Sample>, cipher: String, client_cpu_us: f64, server_cpu_us: f64, server_hs: u64 }

fn run_latency(t: Transport, g: Group, certs: &str, iters: usize, warmup: usize) -> Result<Lat> {
    let srv = spawn_server(t, g, certs)?;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let port = srv.port;
    let (samples, cipher, cpu) = rt.block_on(async {
        let mut cipher = String::new();
        let mut v = Vec::with_capacity(iters);
        match t {
            Transport::Tcp => {
                let conn = tokio_rustls::TlsConnector::from(client_cfg(g, certs, b"bench")?);
                for _ in 0..warmup { tcp_once(port, &conn, 0).await?; }
                let c0 = cpu_us();
                for _ in 0..iters { let (s, c, _) = tcp_once(port, &conn, 0).await?; cipher = c; v.push(s); }
                Ok::<_, anyhow::Error>((v, cipher, cpu_us() - c0))
            }
            Transport::Quic => {
                let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
                ep.set_default_client_config(quic_client(client_cfg(g, certs, b"bench")?)?);
                for _ in 0..warmup { quic_once(&ep, port, 0).await?; }
                let c0 = cpu_us();
                for _ in 0..iters { let (s, _) = quic_once(&ep, port, 0).await?; v.push(s); }
                cipher = "not exposed by quinn (same provider and server order as TCP)".into();
                Ok((v, cipher, cpu_us() - c0))
            }
        }
    })?;
    let (server_hs, server_cpu) = srv.finish()?;
    Ok(Lat { samples, cipher, client_cpu_us: cpu as f64 / iters as f64, server_cpu_us: server_cpu as f64 / server_hs.max(1) as f64, server_hs })
}

fn run_bulk(t: Transport, g: Group, certs: &str, mib: u64, reps: usize) -> Result<Vec<f64>> {
    let srv = spawn_server(t, g, certs)?;
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
    let port = srv.port;
    let bytes = mib << 20;
    let out = rt.block_on(async {
        let mut v = vec![];
        match t {
            Transport::Tcp => {
                let conn = tokio_rustls::TlsConnector::from(client_cfg(g, certs, b"bench")?);
                tcp_once(port, &conn, 32 << 20).await?; // warm-up transfer
                for _ in 0..reps { v.push(tcp_once(port, &conn, bytes).await?.2); }
            }
            Transport::Quic => {
                let mut ep = quinn::Endpoint::client("127.0.0.1:0".parse()?)?;
                ep.set_default_client_config(quic_client(client_cfg(g, certs, b"bench")?)?);
                quic_once(&ep, port, 32 << 20).await?;
                for _ in 0..reps { v.push(quic_once(&ep, port, bytes).await?.1); }
            }
        }
        Ok::<_, anyhow::Error>(v)
    })?;
    let _ = srv.finish();
    Ok(out)
}

fn pct(sorted: &[u64], p: f64) -> f64 { let n = sorted.len(); sorted[(((p * n as f64).ceil() as usize).max(1) - 1).min(n - 1)] as f64 / 1e6 }
fn median(mut v: Vec<f64>) -> f64 { v.sort_by(|a, b| a.partial_cmp(b).unwrap()); v[v.len() / 2] }
fn sh(cmd: &str, args: &[&str]) -> String { Command::new(cmd).args(args).output().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).unwrap_or_default() }

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let flag = |n: &str| args.windows(2).find(|w| w[0] == n).map(|w| w[1].clone());
    if args.get(1).map(|s| s.as_str()) == Some("serve") {
        let t = if flag("--transport").as_deref() == Some("quic") { Transport::Quic } else { Transport::Tcp };
        let rt = tokio::runtime::Runtime::new()?;
        return rt.block_on(serve(t, Group::parse(&flag("--group").unwrap()), flag("--certs").unwrap()));
    }
    let iters: usize = flag("--iters").map(|s| s.parse().unwrap()).unwrap_or(1000);
    let warmup: usize = flag("--warmup").map(|s| s.parse().unwrap()).unwrap_or(100);
    let rounds: usize = flag("--rounds").map(|s| s.parse().unwrap()).unwrap_or(3);
    let bulk_mib: u64 = flag("--bulk-mib").map(|s| s.parse().unwrap()).unwrap_or(512);
    let out = flag("--out");
    if iters < 100 { eprintln!("note: --iters {iters} < 100: p99 is just the max-ish sample; use >= 1000 for a real p99"); }

    let dir = std::env::temp_dir().join(format!("pqbench-{}", std::process::id()));
    let certs = dir.join("certs").to_string_lossy().to_string();
    server::set_cert_dir(&certs);
    server::ensure_certs()?;

    let configs = |t: Transport| -> Vec<Group> { if t == Transport::Tcp { vec![Group::Classical, Group::Hybrid, Group::Mlkem1024, Group::Cnsa2] } else { vec![Group::Classical, Group::Hybrid, Group::Mlkem1024] } };
    let mut res: Vec<(Transport, Group, Vec<Lat>)> = vec![];
    for round in 0..rounds {
        for t in [Transport::Tcp, Transport::Quic] {
            for g in configs(t) {
                eprintln!("round {}/{rounds} {} {} ...", round + 1, t.arg(), g.arg());
                let l = run_latency(t, g, &certs, iters, warmup)?;
                match res.iter_mut().find(|(rt_, rg, _)| *rt_ == t && *rg == g) { Some((_, _, v)) => v.push(l), None => res.push((t, g, vec![l])) }
            }
        }
    }
    let mut bulk: Vec<(Transport, Group, f64, Vec<f64>)> = vec![];
    if bulk_mib > 0 {
        for t in [Transport::Tcp, Transport::Quic] {
            for g in configs(t) {
                eprintln!("bulk {} {} {bulk_mib} MiB ...", t.arg(), g.arg());
                let v = run_bulk(t, g, &certs, bulk_mib, 3)?;
                bulk.push((t, g, median(v.clone()), v));
            }
        }
    }
    let _ = std::fs::remove_dir_all(&dir);

    // ---------- report ----------
    let meta = serde_json::json!({
        "when_utc": sh("date", &["-u", "+%Y-%m-%d %H:%M:%S"]), "os": sh("uname", &["-srm"]), "cpu": sh("sysctl", &["-n", "machdep.cpu.brand_string"]),
        "ncpu": sh("sysctl", &["-n", "hw.ncpu"]), "rustc": sh("rustc", &["--version"]), "git": sh("git", &["rev-parse", "--short", "HEAD"]),
        "iters_per_round": iters, "warmup": warmup, "rounds": rounds, "bulk_mib": bulk_mib, "power": sh("pmset", &["-g", "batt"]).lines().next().unwrap_or("").to_string(),
    });
    let mut md = String::new();
    md += &format!("Run: {} | {} | {} ({} cores) | {} | git {} | {} handshakes per config per round, {} rounds, {} warm-up\n\n", meta["when_utc"].as_str().unwrap(), meta["os"].as_str().unwrap(), meta["cpu"].as_str().unwrap(), meta["ncpu"].as_str().unwrap(), meta["rustc"].as_str().unwrap(), meta["git"].as_str().unwrap(), iters, rounds, warmup);
    md += "### Handshake latency (client wall time of the TLS/QUIC handshake, loopback, full handshakes, ms; pooled over all rounds)\n\n| Transport | Key exchange | n | p50 | p90 | p99 | mean | max | p50 per round (min..max) | Cipher |\n|---|---|---|---|---|---|---|---|---|---|\n";
    let mut json_rows = vec![];
    for (t, g, v) in &res {
        let mut all: Vec<u64> = v.iter().flat_map(|l| l.samples.iter().map(|s| s.hs_ns)).collect();
        all.sort();
        let p50s: Vec<f64> = v.iter().map(|l| { let mut x: Vec<u64> = l.samples.iter().map(|s| s.hs_ns).collect(); x.sort(); pct(&x, 0.5) }).collect();
        let mean = all.iter().sum::<u64>() as f64 / all.len() as f64 / 1e6;
        md += &format!("| {} | {} | {} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3} | {:.3}..{:.3} | {} |\n", t.arg(), g.name(), all.len(), pct(&all, 0.5), pct(&all, 0.9), pct(&all, 0.99), mean, *all.last().unwrap() as f64 / 1e6,
            p50s.iter().cloned().fold(f64::MAX, f64::min), p50s.iter().cloned().fold(0.0, f64::max), v[0].cipher);
        json_rows.push(serde_json::json!({"transport": t.arg(), "group": g.arg(), "n": all.len(), "p50_ms": pct(&all, 0.5), "p90_ms": pct(&all, 0.9), "p99_ms": pct(&all, 0.99), "mean_ms": mean, "max_ms": *all.last().unwrap() as f64 / 1e6, "p50_per_round_ms": p50s, "cipher": v[0].cipher}));
    }
    md += "\n### Bytes on the wire for one full handshake (client's view, bytes)\n\nTCP: TLS record bytes the client wrote/read until the handshake finished (no TCP/IP headers, no TCP handshake). QUIC: UDP payload bytes (quinn stats) at handshake completion, including Initial padding to 1200 B. Server certificate chain = leaf + CA (2 certs) except the cnsa2 row (ML-DSA-87 leaf + CA).\n\n| Transport | Key exchange | client->server | server->client | total | vs classical |\n|---|---|---|---|---|---|\n";
    for (t, g, v) in &res {
        let med = |f: fn(&Sample) -> u64| median(v.iter().flat_map(|l| l.samples.iter().map(move |s| f(s) as f64)).collect());
        let (tx, rx) = (med(|s| s.tx), med(|s| s.rx));
        let base = res.iter().find(|(bt, bg, _)| bt == t && *bg == Group::Classical).map(|(_, _, bv)| { let m = |f: fn(&Sample) -> u64| median(bv.iter().flat_map(|l| l.samples.iter().map(move |s| f(s) as f64)).collect()); m(|s| s.tx) + m(|s| s.rx) }).unwrap_or(0.0);
        md += &format!("| {} | {} | {:.0} | {:.0} | {:.0} | {:+.0} |\n", t.arg(), g.name(), tx, rx, tx + rx, tx + rx - base);
        json_rows.push(serde_json::json!({"transport": t.arg(), "group": g.arg(), "bytes_c2s": tx, "bytes_s2c": rx}));
    }
    md += "\n### CPU per handshake (getrusage user+sys, microseconds; client = this process during the measured loop, server = the separate server process / its own handshake count)\n\n| Transport | Key exchange | client us/hs | server us/hs | client+server | server handshakes counted (all rounds, incl. warm-up) |\n|---|---|---|---|---|---|\n";
    for (t, g, v) in &res {
        let c = median(v.iter().map(|l| l.client_cpu_us).collect());
        let s = median(v.iter().map(|l| l.server_cpu_us).collect());
        md += &format!("| {} | {} | {:.0} | {:.0} | {:.0} | {} |\n", t.arg(), g.name(), c, s, c + s, v.iter().map(|l| l.server_hs).sum::<u64>());
        json_rows.push(serde_json::json!({"transport": t.arg(), "group": g.arg(), "client_cpu_us_per_hs": c, "server_cpu_us_per_hs": s}));
    }
    if !bulk.is_empty() {
        md += &format!("\n### Bulk throughput after the handshake (server -> client, {bulk_mib} MiB per run, 3 runs, loopback, MiB/s)\n\nThe key exchange only affects the handshake; the record/packet layer is the same AES-256-GCM, so differences here are noise or transport, not kx.\n\n| Transport | Key exchange | median | runs |\n|---|---|---|---|\n");
        for (t, g, m, v) in &bulk {
            md += &format!("| {} | {} | {:.0} | {} |\n", t.arg(), g.name(), m, v.iter().map(|x| format!("{x:.0}")).collect::<Vec<_>>().join(", "));
            json_rows.push(serde_json::json!({"transport": t.arg(), "group": g.arg(), "bulk_mib_s_median": m, "bulk_mib_s_runs": v}));
        }
    }
    println!("{md}");
    if let Some(p) = out { std::fs::write(&p, serde_json::to_string_pretty(&serde_json::json!({"meta": meta, "rows": json_rows}))?)?; eprintln!("wrote {p}"); }
    Ok(())
}
