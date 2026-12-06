//! pqcurl: a small HTTP client (curl-like) that always shows the TLS key exchange and whether it is post-quantum.
//!   pqcurl https://localhost:8443/                        policy hybrid (default): X25519MLKEM768 first, classical fallback
//!   pqcurl --policy pq-required https://localhost:8446/   X25519MLKEM768 only; classical servers are refused (exit 1)
//!   pqcurl --require-pq https://localhost:8446/           same as --policy pq-required
//!   pqcurl --policy cnsa2 https://localhost:8445/         CNSA 2.0: MLKEM1024 + AES-256-GCM + ML-DSA-87/P-384 certs (TCP only, no --http3)
//!   pqcurl --policy classical https://localhost:8444/     classical only (legacy interop, benchmarking)
//!   pqcurl --http3 https://localhost:8443/                HTTP/3 over QUIC (any policy except cnsa2)
//!   pqcurl wss://localhost:8443/ws -d hello               WebSocket over TLS, send one message
//!   pqcurl http://localhost:8088/                         plaintext (warns; refused under pq-required/cnsa2)
//! Policies: hybrid (default) | pq-required | cnsa2 | classical. --profile default|cnsa2 is kept as an alias.
//! Trusts the OS roots plus --cacert (default certs/ca.pem if present).
//! Prints "* <proto> key_exchange=... cipher=... post_quantum=true|false policy=..." to stderr.
//! Exit codes: 0 ok (any policy; check post_quantum in the output) · 1 error/handshake refused (incl. PQ_REQUIRED)
//!             · 2 usage · 3 connected but the result does not meet a PQ policy (should not happen: refused first).
//! AI agents: see `unicomm agent` for full instructions.
use anyhow::{anyhow, bail, Context, Result};
use bytes::Buf;
use futures_util::{SinkExt, StreamExt};
use crate::*;
use rustls::pki_types::ServerName;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

struct Opts { url: http::Uri, kx: Kx, profile: Policy, h3: bool, data: Option<String>, cacert: Option<String>, verbose: bool }

fn parse(args: Vec<String>) -> Result<Opts> {
    let mut a = args.into_iter();
    let (mut url, mut profile, mut h3, mut data, mut cacert, mut verbose) = (None, Policy::DEFAULT, false, None, None, false);
    while let Some(x) = a.next() {
        match x.as_str() {
            "--http3" => h3 = true,
            "--policy" | "--profile" => { let p = a.next().unwrap_or_default(); profile = Policy::parse(&p).ok_or(anyhow!("unknown policy {p:?}: valid policies are hybrid (default), pq-required, cnsa2, classical"))?; }
            "--require-pq" => profile = Policy::PqRequired,
            "--classical" => profile = Policy::Classical,
            "-d" | "--data" => data = a.next(),
            "--cacert" => cacert = a.next(),
            "-v" => verbose = true,
            "-h" | "--help" => { println!("{}", include_str!("curl.rs").lines().take_while(|l| l.starts_with("//!")).map(|l| &l[3..]).collect::<Vec<_>>().join("\n")); std::process::exit(0) }
            u => url = Some(u.parse::<http::Uri>().context("bad url")?),
        }
    }
    if cacert.is_none() && std::path::Path::new("certs/ca.pem").exists() { cacert = Some("certs/ca.pem".into()); }
    Ok(Opts { url: url.ok_or(anyhow!("usage: unicomm curl [--http3] [--policy hybrid|pq-required|cnsa2|classical] [--require-pq] [-d msg] [--cacert f] [-v] URL"))?, kx: profile.kx(), profile, h3, data, cacert, verbose })
}

fn tls_config(o: &Opts, alpn: &[&[u8]]) -> Result<Arc<rustls::ClientConfig>> {
    client_tls(o.kx, o.cacert.as_deref(), true, alpn)
}

fn report(o: &Opts, proto: &str, group: &str, cipher: &str) -> bool {
    let pq = is_pq(group);
    eprintln!("* {proto} key_exchange={group} cipher={cipher} post_quantum={pq} policy={}", o.profile.name());
    pq || !o.profile.requires_pq()
}

fn host_port(o: &Opts, default: u16) -> (String, u16) {
    (o.url.host().unwrap_or("localhost").trim_matches(|c| c == '[' || c == ']').to_string(), o.url.port_u16().unwrap_or(default))
}

async fn http1<S: AsyncRead + AsyncWrite + Unpin>(o: &Opts, mut s: S) -> Result<()> {
    let path = o.url.path_and_query().map(|p| p.as_str()).unwrap_or("/");
    let host = o.url.host().unwrap_or("localhost");
    let req = match &o.data {
        Some(d) => format!("POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: pqcurl\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{d}", d.len()),
        None => format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: pqcurl\r\nConnection: close\r\n\r\n"),
    };
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new(); let _ = s.read_to_end(&mut buf).await;
    let t = String::from_utf8_lossy(&buf);
    let (head, body) = t.split_once("\r\n\r\n").unwrap_or((&t, ""));
    if o.verbose { eprintln!("{head}"); } else { eprintln!("* {}", head.lines().next().unwrap_or("")); }
    print!("{body}");
    Ok(())
}

async fn websocket<S: AsyncRead + AsyncWrite + Unpin>(o: &Opts, s: S) -> Result<()> {
    let (mut ws, _) = tokio_tungstenite::client_async(o.url.to_string(), s).await?;
    if let Some(d) = &o.data { ws.send(tokio_tungstenite::tungstenite::Message::Text(d.clone().into())).await?; }
    let n = if o.data.is_some() { 2 } else { 1 };
    for _ in 0..n { if let Some(m) = ws.next().await { println!("{}", m?); } }
    let _ = ws.close(None).await;
    Ok(())
}

async fn http3(o: &Opts) -> Result<bool> {
    let (host, port) = host_port(o, 443);
    let qc = quic_client(tls_config(o, &[b"h3"])?)?;
    let addrs: Vec<_> = tokio::net::lookup_host((host.as_str(), port)).await?.collect();
    // QUIC has no happy-eyeballs here: for localhost prefer IPv4 (the MVP binds 127.0.0.1).
    let addr = if host == "localhost" { addrs.iter().find(|a| a.is_ipv4()).or(addrs.first()) } else { addrs.first() }.copied().ok_or(anyhow!("no address"))?;
    let mut ep = quinn::Endpoint::client(if addr.is_ipv6() { "[::]:0".parse()? } else { "0.0.0.0:0".parse()? })?;
    ep.set_default_client_config(qc);
    let conn = ep.connect(addr, &host)?.await?;
    // group: read from quinn's handshake data; cipher: known only when the policy allows exactly one suite.
    let pq = report(o, "HTTP/3", &quic_conn_group(&conn, o.kx), &quic_cipher(o.kx));
    let (mut driver, mut send) = h3::client::new(h3_quinn::Connection::new(conn)).await?;
    tokio::spawn(async move { let _ = futures_util::future::poll_fn(|cx| driver.poll_close(cx)).await; });
    let mut req = send.send_request(http::Request::get(o.url.to_string()).header("user-agent", "pqcurl").body(())?).await?;
    req.finish().await?;
    let resp = req.recv_response().await?;
    eprintln!("* {:?} {}", resp.version(), resp.status());
    while let Some(mut c) = req.recv_data().await? { while c.has_remaining() { let b = c.chunk().to_vec(); c.advance(b.len()); print!("{}", String::from_utf8_lossy(&b)); } }
    Ok(pq)
}

async fn run(o: Opts) -> Result<bool> {
    let scheme = o.url.scheme_str().unwrap_or("https").to_string();
    if o.h3 {
        if scheme != "https" { bail!("--http3 needs an https:// URL"); }
        if o.profile == Policy::Cnsa2 { bail!("--http3 is not available with --policy cnsa2: rustls QUIC requires AES-128-GCM to be negotiable, CNSA 2.0 is AES-256 only (use HTTPS over TCP)"); }
        return http3(&o).await;
    }
    match scheme.as_str() {
        "http" | "ws" => {
            if o.profile.requires_pq() { eprintln!("* refused: plaintext {scheme}:// is not allowed by policy {}", o.profile.name()); std::process::exit(3) }
            eprintln!("* WARNING: plaintext {scheme}:// - no encryption, post_quantum=false");
            let (h, p) = host_port(&o, 80);
            let s = TcpStream::connect((h.as_str(), p)).await?;
            if scheme == "ws" { websocket(&o, s).await? } else { http1(&o, s).await? }
            Ok(true)
        }
        "https" | "wss" => {
            let (h, p) = host_port(&o, 443);
            let tcp = TcpStream::connect((h.as_str(), p)).await?;
            let s = tokio_rustls::TlsConnector::from(tls_config(&o, &[b"http/1.1"])?).connect(ServerName::try_from(h.clone())?, tcp).await?;
            let group = s.get_ref().1.negotiated_key_exchange_group().map(|g| format!("{:?}", g.name())).unwrap_or("none".into());
            let cipher = s.get_ref().1.negotiated_cipher_suite().map(|c| format!("{:?}", c.suite())).unwrap_or("none".into());
            let pq = report(&o, if scheme == "wss" { "WSS" } else { "HTTPS" }, &group, &cipher);
            if scheme == "wss" { websocket(&o, s).await? } else { http1(&o, s).await? }
            Ok(pq)
        }
        s => bail!("unsupported scheme {s}"),
    }
}

pub async fn main_with(args: Vec<String>) {
    let o = match parse(args) { Ok(o) => o, Err(e) => { eprintln!("{e}"); std::process::exit(2) } };
    match run(o).await {
        Ok(meets) => if !meets { eprintln!("* not post-quantum: policy {} not met", "pq-required/cnsa2"); std::process::exit(3) },
        Err(e) => { eprintln!("unicomm curl: {e:#}"); std::process::exit(1) }
    }
}
