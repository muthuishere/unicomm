//! Loopback tests for raw QUIC and WebTransport (unicomm quic ...). Real listeners and clients on 127.0.0.1, UDP port 0.
//! Not covered: interop with browsers / Go WebTransport clients (out of scope).
use std::sync::OnceLock;
use std::time::Duration;
use unicomm_core::quicraw::*;
use unicomm_core::{server, Policy};

fn setup() -> String {
    static DIR: OnceLock<String> = OnceLock::new();
    DIR.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("unicomm-quicraw-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let d = d.to_str().unwrap().to_string();
        server::set_cert_dir(&d);
        server::ensure_certs().unwrap();
        d
    }).clone()
}

fn listen(policy: Policy, wt: bool, f: impl FnOnce(&mut ListenOpts)) -> Listener {
    setup();
    let mut o = ListenOpts::new("127.0.0.1:0".parse().unwrap());
    o.policy = policy; o.echo = true; o.webtransport = wt;
    f(&mut o);
    start_listener(o).unwrap()
}

fn client(l: &Listener, policy: Policy) -> ClientOpts {
    let mut c = ClientOpts::new("127.0.0.1", l.addr.port());
    c.policy = policy;
    c.cacert = Some(format!("{}/ca.pem", setup()));
    c
}

#[tokio::test]
async fn echo_on_concurrent_streams() {
    let l = listen(Policy::Hybrid, false, |_| {});
    let s = connect(&client(&l, Policy::Hybrid)).await.unwrap();
    let mut payloads: Vec<Vec<u8>> = (0..32).map(|i| format!("stream-{i}-").repeat(i + 1).into_bytes()).collect();
    payloads.push(vec![7u8; 1 << 20]);
    let r = exchange(&s.conn, payloads.clone(), MAX_STREAM).await.unwrap();
    assert_eq!(r, payloads);
    s.close().await;
    l.shutdown().await;
}

#[tokio::test]
async fn datagram_echo() {
    let l = listen(Policy::Hybrid, false, |_| {});
    let s = connect(&client(&l, Policy::Hybrid)).await.unwrap();
    assert_eq!(datagram_roundtrip(&s.conn, b"dgram-1".to_vec()).await.unwrap(), b"dgram-1");
    let too_big = datagram_roundtrip(&s.conn, vec![0; 100_000]).await.unwrap_err().to_string();
    assert!(too_big.contains("exceeds"), "{too_big}");
    s.close().await;
    l.shutdown().await;
}

#[tokio::test]
async fn negotiates_x25519mlkem768() {
    for p in [Policy::Hybrid, Policy::PqRequired] {
        let l = listen(p, false, |_| {});
        let s = connect(&client(&l, p)).await.unwrap();
        assert_eq!(s.group, "X25519MLKEM768");
        assert!(s.post_quantum);
        let line = s.report();
        assert!(line.starts_with("* quic key_exchange=X25519MLKEM768 post_quantum=true policy="), "{line}");
        s.close().await;
        l.shutdown().await;
    }
}

#[tokio::test]
async fn pq_required_refuses_classical_listener() {
    let l = listen(Policy::Classical, false, |_| {});
    let e = connect(&client(&l, Policy::PqRequired)).await.err().expect("must be refused").to_string();
    assert!(e.contains("quic handshake failed"), "{e}");
    // a hybrid client still talks to it, classically, and says so
    let s = connect(&client(&l, Policy::Hybrid)).await.unwrap();
    assert!(!s.post_quantum, "{}", s.group);
    assert!(s.report().contains("post_quantum=false"));
    s.close().await;
    // and a pq-required listener refuses a classical client
    let l2 = listen(Policy::PqRequired, false, |_| {});
    assert!(connect(&client(&l2, Policy::Classical)).await.is_err());
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(l2.stats.refused.load(std::sync::atomic::Ordering::Relaxed) >= 1);
}

#[tokio::test]
async fn alpn_mismatch_is_reported() {
    let l = listen(Policy::Hybrid, false, |_| {});
    let mut c = client(&l, Policy::Hybrid);
    c.alpn = "other/9".into();
    let e = connect(&c).await.err().expect("must fail").to_string();
    assert!(e.contains("ALPN mismatch"), "{e}");
    // a custom ALPN works when both sides agree
    let l2 = listen(Policy::Hybrid, false, |o| o.alpn = "my/2".into());
    let mut c2 = client(&l2, Policy::Hybrid);
    c2.alpn = "my/2".into();
    connect(&c2).await.unwrap().close().await;
}

#[tokio::test]
async fn oversize_stream_is_reset_with_code_2() {
    let l = listen(Policy::Hybrid, false, |o| o.max_stream = 1000);
    let s = connect(&client(&l, Policy::Hybrid)).await.unwrap();
    let e = format!("{:#}", exchange(&s.conn, vec![vec![1; 5000]], MAX_STREAM).await.unwrap_err());
    assert!(e.contains("code 2") || e.to_lowercase().contains("stopped"), "{e}");
    // the connection survives and a small stream still works
    assert_eq!(exchange(&s.conn, vec![b"ok".to_vec()], MAX_STREAM).await.unwrap(), vec![b"ok".to_vec()]);
    s.close().await;
}

#[tokio::test]
async fn non_echo_listener_replies_with_byte_count() {
    let l = listen(Policy::Hybrid, false, |o| o.echo = false);
    let s = connect(&client(&l, Policy::Hybrid)).await.unwrap();
    assert_eq!(exchange(&s.conn, vec![vec![0; 10]], MAX_STREAM).await.unwrap(), vec![b"received 10 bytes\n".to_vec()]);
    s.close().await;
}

#[tokio::test]
async fn cnsa2_is_refused_clearly() {
    setup();
    let mut o = ListenOpts::new("127.0.0.1:0".parse().unwrap());
    o.policy = Policy::Cnsa2;
    let e = start_listener(o).err().expect("cnsa2 must be unsupported").to_string();
    assert!(e.contains("cnsa2") && e.contains("not supported over QUIC"), "{e}");
    let mut c = ClientOpts::new("127.0.0.1", 9);
    c.policy = Policy::Cnsa2;
    assert!(connect(&c).await.err().unwrap().to_string().contains("not supported over QUIC"));
}

#[tokio::test]
async fn cli_rejects_wrong_scheme() {
    let e = run(vec!["send".into(), "https://127.0.0.1:1/".into()]).await.unwrap_err().to_string();
    assert!(e.contains("quic://"), "{e}");
}

#[tokio::test]
async fn webtransport_session_echo() {
    let l = listen(Policy::Hybrid, true, |_| {});
    let mut c = client(&l, Policy::Hybrid);
    c.path = "/echo".into();
    let s = wt_connect(&c).await.unwrap();
    assert_eq!(s.group, "X25519MLKEM768");
    assert!(s.report().starts_with("* webtransport key_exchange=X25519MLKEM768 post_quantum=true"), "{}", s.report());
    let payloads: Vec<Vec<u8>> = (0..8).map(|i| format!("wt-{i}-").repeat(100).into_bytes()).collect();
    assert_eq!(wt_exchange(&s.conn, payloads.clone(), MAX_STREAM).await.unwrap(), payloads);
    assert_eq!(wt_datagram_roundtrip(&s.conn, b"wt-dgram".to_vec()).await.unwrap(), b"wt-dgram");
    s.close().await;
    l.shutdown().await;
}

#[tokio::test]
async fn webtransport_pq_required_refuses_classical_listener() {
    let l = listen(Policy::Classical, true, |_| {});
    let e = wt_connect(&client(&l, Policy::PqRequired)).await.err().expect("must be refused").to_string();
    assert!(e.contains("webtransport handshake failed"), "{e}");
}
