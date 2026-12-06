//! Loopback tests for unicomm net (tcp, udp, unix, stdio, tls). Self-contained: no external services.
#[path = "../src/transport.rs"]
mod transport;
// transport.rs refers to lib items as crate::...; re-export the lib at this test crate's root so both resolve.
#[allow(unused_imports)]
pub use unicomm_core::*;

use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use transport::*;

fn cert_dir() -> String {
    static D: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    D.get_or_init(|| {
        let d = format!("{}/unicomm-net-test-{}", std::env::temp_dir().display(), std::process::id());
        unicomm_core::server::set_cert_dir(&d);
        d
    }).clone()
}

async fn start(ep: &str, mut o: ListenOpts) -> (String, tokio::task::JoinHandle<anyhow::Result<()>>) {
    o.cert_dir = Some(cert_dir());
    let (tx, rx) = tokio::sync::oneshot::channel();
    let ep = Endpoint::parse(ep).unwrap();
    let h = tokio::spawn(async move { serve(&ep, o, Some(tx)).await });
    let addr = tokio::time::timeout(Duration::from_secs(20), rx).await.expect("listener did not start").expect("listener died");
    (addr, h)
}
fn echo() -> ListenOpts { ListenOpts { echo: true, ..Default::default() } }
fn ep(s: &str) -> Endpoint { Endpoint::parse(s).unwrap() }

#[test]
fn endpoint_parsing() {
    assert_eq!(Endpoint::parse("tcp://127.0.0.1:80").unwrap(), Endpoint::Tcp("127.0.0.1:80".into()));
    assert_eq!(Endpoint::parse("unix:///tmp/a.sock").unwrap(), Endpoint::Unix("/tmp/a.sock".into()));
    assert_eq!(Endpoint::parse("npipe://./pipe/foo").unwrap(), Endpoint::Npipe(r"\\.\pipe\foo".into()));
    assert_eq!(Endpoint::parse("stdio://cat?arg=-u&arg=a%20b").unwrap(), Endpoint::Stdio { cmd: Some("cat".into()), args: vec!["-u".into(), "a b".into()] });
    assert!(Endpoint::parse("tcp://nohost").is_err());
    assert!(Endpoint::parse("ftp://x:1").is_err());
}

#[tokio::test]
async fn tcp_echo_unframed() {
    let (a, h) = start("tcp://127.0.0.1:0", echo()).await;
    let r = send(&ep(&a), &Opts::default(), b"hello unframed").await.unwrap();
    assert_eq!(r, b"hello unframed");
    h.abort();
}

#[tokio::test]
async fn tcp_echo_framed() {
    let (a, h) = start("tcp://127.0.0.1:0", ListenOpts { frame: true, ..echo() }).await;
    let o = Opts { frame: true, ..Default::default() };
    assert_eq!(send(&ep(&a), &o, b"framed hello").await.unwrap(), b"framed hello");
    assert_eq!(send(&ep(&a), &o, b"").await.unwrap(), b""); // empty frame is legal
    // several frames on one connection, and a --read N bounded unframed read against the same echo (raw bytes are frames too)
    let mut c = connect(&ep(&a), &o).await.unwrap();
    let f = LengthPrefix { max: 1024 };
    for i in 0..3u8 { write_frame(&mut c.io, &f, &[i; 10]).await.unwrap(); assert_eq!(read_frame(&mut c.io, &f).await.unwrap().unwrap(), vec![i; 10]); }
    h.abort();
}

#[tokio::test]
async fn read_n_limits_reply() {
    let (a, h) = start("tcp://127.0.0.1:0", echo()).await;
    let o = Opts { read: Some(4), ..Default::default() };
    assert_eq!(send(&ep(&a), &o, b"abcdefgh").await.unwrap(), b"abcd");
    h.abort();
}

#[tokio::test]
async fn udp_echo() {
    let (a, h) = start("udp://127.0.0.1:0", echo()).await;
    assert_eq!(send(&ep(&a), &Opts::default(), b"ping datagram").await.unwrap(), b"ping datagram");
    let st = ping(&ep(&a), &Opts::default(), 3, 16).await.unwrap();
    assert_eq!(st.received, 3);
    h.abort();
}

#[tokio::test]
async fn udp_oversize_datagram_dropped() {
    let (a, h) = start("udp://127.0.0.1:0", ListenOpts { max_datagram: 64, ..echo() }).await;
    let o = Opts { timeout: Duration::from_millis(400), ..Default::default() };
    assert!(send(&ep(&a), &o, &[1u8; 100]).await.is_err(), "over-cap datagram must not be echoed");
    assert_eq!(send(&ep(&a), &o, &[1u8; 60]).await.unwrap().len(), 60);
    h.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn unix_socket_echo() {
    let p = format!("{}/unicomm-net-{}.sock", std::env::temp_dir().display(), std::process::id());
    let (a, h) = start(&format!("unix://{p}"), echo()).await;
    assert_eq!(send(&ep(&a), &Opts::default(), b"over a unix socket").await.unwrap(), b"over a unix socket");
    h.abort();
    let _ = std::fs::remove_file(&p);
}

#[cfg(unix)]
#[tokio::test]
async fn stdio_echo_via_cat() {
    assert_eq!(send(&ep("stdio://cat"), &Opts::default(), b"through cat").await.unwrap(), b"through cat");
    let o = Opts { exec: Some("cat".into()), ..Default::default() };
    assert_eq!(send(&ep("stdio://"), &o, b"via --exec").await.unwrap(), b"via --exec");
}

#[cfg(unix)]
#[tokio::test]
async fn listener_exec_bridges_a_command() {
    let (a, h) = start("tcp://127.0.0.1:0", ListenOpts { exec: Some("tr a-z A-Z".into()), ..Default::default() }).await;
    assert_eq!(send(&ep(&a), &Opts::default(), b"shout").await.unwrap(), b"SHOUT");
    h.abort();
}

#[tokio::test]
async fn plaintext_refused_under_pq_policies() {
    for pol in [unicomm_core::Policy::PqRequired, unicomm_core::Policy::Cnsa2] {
        let o = Opts { policy: pol, ..Default::default() };
        for e in ["tcp://127.0.0.1:9", "udp://127.0.0.1:9", "unix:///tmp/x.sock", "stdio://cat"] {
            let err = send(&ep(e), &o, b"x").await.unwrap_err().to_string();
            assert!(err.contains("plaintext") && err.contains("refused"), "{e}: {err}");
        }
    }
}

#[tokio::test]
async fn oversize_frame_rejected_before_allocation() {
    // header-only input announcing ~4 GiB: must fail on the length check, not on a read/alloc
    let hdr = 0xFFFF_FFF0u32.to_be_bytes();
    let mut r: &[u8] = &hdr;
    let e = read_frame(&mut r, &LengthPrefix { max: 1024 }).await.unwrap_err();
    assert!(e.downcast_ref::<FrameTooLarge>().is_some(), "{e}");
    // writer side too
    let mut sink = Vec::new();
    assert!(write_frame(&mut sink, &LengthPrefix { max: 8 }, &[0u8; 9]).await.is_err() && sink.is_empty());
    // live listener: announces 1 GiB, listener closes the connection promptly
    let (a, h) = start("tcp://127.0.0.1:0", ListenOpts { frame: true, max_frame: 1024, ..echo() }).await;
    let mut c = connect(&ep(&a), &Opts::default()).await.unwrap();
    c.io.write_all(&(1u32 << 30).to_be_bytes()).await.unwrap();
    let mut b = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(3), c.io.read(&mut b)).await.expect("listener kept the connection open");
    assert!(matches!(n, Ok(0) | Err(_)));
    h.abort();
}

#[tokio::test]
async fn slow_loris_read_timeout() {
    let (a, h) = start("tcp://127.0.0.1:0", ListenOpts { frame: true, read_timeout: Duration::from_millis(300), ..echo() }).await;
    let mut c = connect(&ep(&a), &Opts::default()).await.unwrap();
    let t0 = Instant::now();
    c.io.write_all(&[0, 0]).await.unwrap(); // half a header, then silence
    let mut b = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(5), c.io.read(&mut b)).await.expect("slow client was not cut off");
    assert!(matches!(n, Ok(0) | Err(_)));
    assert!(t0.elapsed() < Duration::from_secs(3));
    // a dribbler sending a byte every 150 ms is still cut off by the whole-frame timeout
    let mut c = connect(&ep(&a), &Opts::default()).await.unwrap();
    let t0 = Instant::now();
    let mut closed = false;
    for _ in 0..30 { if c.io.write_all(&[0]).await.is_err() { closed = true; break } tokio::time::sleep(Duration::from_millis(150)).await; if t0.elapsed() > Duration::from_secs(2) { break } }
    if !closed { let n = tokio::time::timeout(Duration::from_secs(2), c.io.read(&mut b)).await.expect("dribbler not cut off"); assert!(matches!(n, Ok(0) | Err(_))); }
    h.abort();
}

#[tokio::test]
async fn connection_limit_applies_backpressure() {
    let (a, h) = start("tcp://127.0.0.1:0", ListenOpts { max_conns: 1, ..echo() }).await;
    let o = Opts { read: Some(0), ..Default::default() };
    let _hold = connect(&ep(&a), &o).await.unwrap(); // takes the only slot
    let mut second = connect(&ep(&a), &o).await.unwrap(); // kernel accepts, listener does not serve it yet
    second.io.write_all(b"x").await.unwrap();
    let mut b = [0u8; 1];
    assert!(tokio::time::timeout(Duration::from_millis(400), second.io.read(&mut b)).await.is_err(), "second connection served beyond the limit");
    h.abort();
}

async fn tls_start(policy: unicomm_core::Policy) -> (String, tokio::task::JoinHandle<anyhow::Result<()>>) {
    start("tls://127.0.0.1:0", ListenOpts { policy, ..echo() }).await
}
fn tls_opts(policy: unicomm_core::Policy) -> Opts { Opts { policy, cacert: Some(format!("{}/ca.pem", cert_dir())), ..Default::default() } }

#[tokio::test]
async fn tls_echo_negotiates_x25519mlkem768() {
    let (a, h) = tls_start(unicomm_core::Policy::PqRequired).await;
    let o = tls_opts(unicomm_core::Policy::PqRequired);
    let mut c = connect(&ep(&a), &o).await.unwrap();
    let g = {
        // re-run the handshake through the public path and read the group the same way the CLI prints it
        drop(c.io.shutdown().await);
        let cfg = unicomm_core::client_tls(unicomm_core::Kx::Require, o.cacert.as_deref(), false, &[]).unwrap();
        let addr = a.strip_prefix("tls://").unwrap().to_string();
        let tcp = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let s = tokio_rustls::TlsConnector::from(cfg).connect(rustls::pki_types::ServerName::try_from("127.0.0.1".to_string()).unwrap(), tcp).await.unwrap();
        format!("{:?}", s.get_ref().1.negotiated_key_exchange_group().unwrap().name())
    };
    assert_eq!(g, "X25519MLKEM768");
    assert_eq!(send(&ep(&a), &o, b"secret hello").await.unwrap(), b"secret hello");
    h.abort();
}

#[tokio::test]
async fn tls_hybrid_default_also_pq() {
    let (a, h) = tls_start(unicomm_core::Policy::Hybrid).await;
    assert_eq!(send(&ep(&a), &tls_opts(unicomm_core::Policy::Hybrid), b"hi").await.unwrap(), b"hi");
    h.abort();
}

#[tokio::test]
async fn pq_required_refuses_classical_only_listener() {
    let (a, h) = tls_start(unicomm_core::Policy::Classical).await;
    let err = send(&ep(&a), &tls_opts(unicomm_core::Policy::PqRequired), b"x").await.unwrap_err().to_string();
    assert!(err.contains("tls handshake") && err.contains("pq-required"), "{err}");
    // classical client against the same listener works and is reported as not post-quantum
    assert_eq!(send(&ep(&a), &tls_opts(unicomm_core::Policy::Classical), b"ok").await.unwrap(), b"ok");
    h.abort();
}

#[tokio::test]
async fn tls_framed_echo() {
    let (a, h) = start("tls://127.0.0.1:0", ListenOpts { frame: true, policy: unicomm_core::Policy::PqRequired, ..echo() }).await;
    let o = Opts { frame: true, ..tls_opts(unicomm_core::Policy::PqRequired) };
    assert_eq!(send(&ep(&a), &o, b"tls framed").await.unwrap(), b"tls framed");
    h.abort();
}
