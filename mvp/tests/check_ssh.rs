//! unicomm check ssh://: a fake SSH server sends a canned banner + SSH_MSG_KEXINIT (no auth, no crypto).
use std::time::Duration;
use tokio::{io::{AsyncReadExt, AsyncWriteExt}, net::TcpListener};
use unicomm_core::check::{check_url, parse_kexinit, Guard, Opts};

fn name_list(v: &[&str]) -> Vec<u8> { let s = v.join(","); let mut o = (s.len() as u32).to_be_bytes().to_vec(); o.extend(s.as_bytes()); o }

/// A well-formed binary packet: length, padding_length, payload, padding.
fn kexinit_packet(kex: &[&str], host_keys: &[&str]) -> Vec<u8> {
    let mut p = vec![20u8]; p.extend([7u8; 16]);
    for l in [kex, host_keys, &["chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"][..], &["chacha20-poly1305@openssh.com"][..], &["hmac-sha2-256"][..], &["hmac-sha2-256"][..], &["none"][..], &["none"][..], &[][..], &[][..]] { p.extend(name_list(l)); }
    p.push(0); p.extend(0u32.to_be_bytes());
    let mut pad = 8 - ((p.len() + 5) % 8); if pad < 4 { pad += 8; }
    let mut body = vec![pad as u8]; body.extend(&p); body.extend(vec![0u8; pad]);
    let mut out = (body.len() as u32).to_be_bytes().to_vec(); out.extend(body); out
}

/// Serve one canned reply per connection forever; returns the port.
async fn fake(banner: &'static str, packet: Vec<u8>) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { loop {
        let Ok((mut s, _)) = l.accept().await else { return };
        let pk = packet.clone();
        tokio::spawn(async move {
            let mut b = [0u8; 64]; let _ = tokio::time::timeout(Duration::from_millis(500), s.read(&mut b)).await; // our banner
            let _ = s.write_all(banner.as_bytes()).await; let _ = s.write_all(&pk).await; let _ = s.flush().await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
    } });
    port
}
fn opts() -> Opts { Opts { guard: Guard::None, timeout: Duration::from_secs(5), ..Opts::default() } }
fn st(r: &unicomm_core::check::Report, id: &str) -> String { r.checks.iter().find(|c| c.id == id).map(|c| c.status.json().to_string()).unwrap_or_else(|| "missing".into()) }
const HK: &[&str] = &["ssh-ed25519", "rsa-sha2-512"];

#[tokio::test]
async fn pq_first_is_pass_level_3() {
    let port = fake("SSH-2.0-OpenSSH_10.0\r\n", kexinit_packet(&["mlkem768x25519-sha256", "sntrup761x25519-sha512", "curve25519-sha256", "ext-info-s", "kex-strict-s-v00@openssh.com"], HK)).await;
    let r = check_url(&format!("ssh://127.0.0.1:{port}"), &opts()).await.unwrap();
    assert_eq!(st(&r, "ssh-reachable"), "pass"); assert_eq!(st(&r, "ssh-kex-pq"), "pass"); assert_eq!(st(&r, "ssh-hostkey"), "pass");
    assert!(r.post_quantum);
    let j = r.json();
    assert_eq!(j["readiness"]["level"], 3); assert_eq!(j["readiness"]["score"], 100);
    assert_eq!(j["protocols"]["ssh"]["mlkem768x25519_offered"], true); assert_eq!(j["protocols"]["ssh"]["pq_preferred"], true);
    assert_eq!(j["protocols"]["ssh"]["banner"], "SSH-2.0-OpenSSH_10.0");
    assert_eq!(r.exit_code(), 0);
}
#[tokio::test]
async fn pq_offered_not_first_is_warn() {
    let port = fake("SSH-2.0-OpenSSH_9.9\r\n", kexinit_packet(&["curve25519-sha256", "mlkem768x25519-sha256"], HK)).await;
    let r = check_url(&format!("ssh://127.0.0.1:{port}"), &opts()).await.unwrap();
    assert_eq!(st(&r, "ssh-kex-pq"), "warn"); assert!(!r.post_quantum);
    assert_eq!(r.json()["readiness"]["level"], 2);
    assert_eq!(r.exit_code(), 0, "a warn is not a fail");
}
#[tokio::test]
async fn pq_absent_is_fail_and_exit_4() {
    let port = fake("SSH-2.0-OpenSSH_8.9\r\n", kexinit_packet(&["curve25519-sha256", "ecdh-sha2-nistp256"], HK)).await;
    let r = check_url(&format!("ssh://127.0.0.1:{port}"), &opts()).await.unwrap();
    assert_eq!(st(&r, "ssh-kex-pq"), "fail"); assert_eq!(r.json()["readiness"]["level"], 1); assert_eq!(r.exit_code(), 4);
    assert!(r.json()["readiness"]["score"].as_u64().unwrap() < 60);
}
#[tokio::test]
async fn weak_sha1_kex_and_legacy_hostkeys_warn() {
    let port = fake("SSH-2.0-old\r\n", kexinit_packet(&["diffie-hellman-group14-sha1", "curve25519-sha256"], &["ssh-rsa", "ssh-ed25519"])).await;
    let r = check_url(&format!("ssh://127.0.0.1:{port}"), &opts()).await.unwrap();
    assert_eq!(st(&r, "ssh-kex-weak"), "warn"); assert_eq!(st(&r, "ssh-hostkey"), "warn"); assert_eq!(r.json()["readiness"]["level"], 0);
}
#[tokio::test]
async fn banner_with_preamble_lines_is_accepted() {
    let port = fake("hello\r\nsecond line\r\nSSH-2.0-x\r\n", kexinit_packet(&["sntrup761x25519-sha512@openssh.com", "curve25519-sha256"], HK)).await;
    let r = check_url(&format!("ssh://127.0.0.1:{port}"), &opts()).await.unwrap();
    assert_eq!(st(&r, "ssh-kex-pq"), "pass");
}
#[tokio::test]
async fn oversize_length_is_rejected_without_allocating() {
    let mut p = 0x7fff_ffffu32.to_be_bytes().to_vec(); p.extend([0u8; 64]);
    let port = fake("SSH-2.0-evil\r\n", p).await;
    let r = check_url(&format!("ssh://127.0.0.1:{port}"), &opts()).await.unwrap();
    assert_eq!(st(&r, "ssh-reachable"), "fail"); assert!(r.checks[0].detail.contains("outside"), "{}", r.checks[0].detail);
}
#[tokio::test]
async fn malformed_and_truncated_kexinit_are_rejected() {
    // a name-list that claims more bytes than the packet holds
    let mut p = vec![20u8]; p.extend([0u8; 16]); p.extend(1_000_000u32.to_be_bytes()); p.extend(b"abc");
    let mut body = vec![4u8]; body.extend(&p); body.extend([0u8; 4]);
    let mut pkt = (body.len() as u32).to_be_bytes().to_vec(); pkt.extend(body);
    let port = fake("SSH-2.0-evil\r\n", pkt).await;
    let r = check_url(&format!("ssh://127.0.0.1:{port}"), &opts()).await.unwrap();
    assert_eq!(st(&r, "ssh-reachable"), "fail");
    // not SSH 2, not a banner at all, a wrong message type
    let port = fake("SSH-1.5-ancient\r\n", vec![]).await;
    assert_eq!(st(&check_url(&format!("ssh://127.0.0.1:{port}"), &opts()).await.unwrap(), "ssh-reachable"), "fail");
    let port = fake("HTTP/1.1 400 Bad Request\r\n\r\n", vec![]).await;
    assert_eq!(st(&check_url(&format!("ssh://127.0.0.1:{port}"), &opts()).await.unwrap(), "ssh-reachable"), "fail");
    let mut wrong = kexinit_packet(&["curve25519-sha256"], HK); wrong[5] = 21; // message type NEWKEYS
    let port = fake("SSH-2.0-x\r\n", wrong).await;
    assert_eq!(st(&check_url(&format!("ssh://127.0.0.1:{port}"), &opts()).await.unwrap(), "ssh-reachable"), "fail");
}
#[test]
fn parser_never_panics_on_garbage() {
    let good = kexinit_packet(&["curve25519-sha256"], HK);
    assert!(parse_kexinit(&good[4..]).is_ok());
    for cut in 0..good.len() - 4 { let _ = parse_kexinit(&good[4..4 + cut]); }              // every truncation
    for i in 0..good.len() - 4 { let mut b = good[4..].to_vec(); b[i] ^= 0xff; let _ = parse_kexinit(&b); } // every single-byte corruption
    let _ = parse_kexinit(&[]); let _ = parse_kexinit(&[255]); let _ = parse_kexinit(&[4, 20, 0, 0, 0, 0]);
}
#[tokio::test]
async fn public_guard_refuses_other_ports_and_private_addresses() {
    let strict = Opts { guard: Guard::Strict, timeout: Duration::from_secs(3), ..Opts::default() };
    let e = check_url("ssh://example.com:2222", &strict).await.unwrap_err().to_string();
    assert!(e.contains("22 only"), "{e}");
    let e = check_url("ssh://127.0.0.1", &strict).await.unwrap_err().to_string(); // port 22 allowed, but loopback is not public
    assert!(e.contains("non-public"), "{e}");
    let e = check_url("ssh://127.0.0.1:6379", &strict).await.unwrap_err().to_string();
    assert!(e.contains("22 only"), "{e}");
}
#[tokio::test]
async fn closed_port_is_a_fail_row_not_a_panic() {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); let port = l.local_addr().unwrap().port(); drop(l);
    let r = check_url(&format!("ssh://127.0.0.1:{port}"), &opts()).await.unwrap();
    assert_eq!(st(&r, "ssh-reachable"), "fail"); assert_eq!(r.json()["readiness"]["level"], 0);
}
