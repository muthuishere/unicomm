//! unicomm: local CA, certificates, trust store and bundles for UniComm (any OS, any domain).
//!
//!   unicomm ca init                       create the local CA (once per dev/team; ECDSA P-384 / SHA-384)
//!   unicomm ca rotate                     back up the CA + certs, create a new P-384 CA, reissue every leaf (trust store untouched)
//!   unicomm cert issue localhost 127.0.0.1 ::1 api.dev.example.com --out ./certs
//!   unicomm trust install                 trust the CA in the OS store (+ NSS/Firefox if found); uses sudo/admin
//!   unicomm trust uninstall | status
//!   unicomm bundle export ./bundle  | s3://bucket/path   [--encrypt]   (key files encrypted with UNICOMM_BUNDLE_PASSPHRASE)
//!   unicomm bundle import ./bundle  | s3://bucket/path   --out ./certs
//!   unicomm doctor
//!
//! Home: $UNICOMM_HOME or ~/.unicomm   (ca/ca.pem, ca/ca-key.pem 0600, certs/<name>/)
//! Local CA certs only work where the CA is trusted (dev, staging, internal). Public domains: use ACME (Let's Encrypt).
use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Parser)]
#[command(name = "unicomm", version, about = "Local CA, certificates, trust store and bundles for UniComm (post-quantum TLS)",
  after_long_help = "AI agents: run `unicomm agent` for the full operating instructions (rules, decision table, verification, troubleshooting).\nNever run trust install/uninstall without the user's OK; never print key files; encrypt bundles that leave the machine.",
  after_help = "AI agents: run `unicomm agent` first.")]
struct Cli {
    /// Print the commands that would run, change nothing
    #[arg(long, global = true)]
    dry_run: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// (compat alias of `cert`) Local certificate authority
    #[command(hide = true)]
    Ca { #[command(subcommand)] op: CaOp },
    /// Local CA, certificates and OS/browser trust: setup, status, remove, issue, list, rotate, export, import
    Cert { #[command(subcommand)] op: CertOp },
    /// (compat alias of `cert setup|remove|status`) Install / remove the local CA in the OS trust stores
    #[command(hide = true)]
    Trust { #[command(subcommand)] op: TrustOp },
    /// (compat alias of `cert export|import`) Export / import a certificate bundle (folder or s3://)
    #[command(hide = true)]
    Bundle { #[command(subcommand)] op: BundleOp },
    /// Check CA, trust and certificates
    Doctor,
    /// Print instructions for AI agents (SKILL.md)
    Agent,
    /// Post-quantum curl: HTTP/HTTPS/WS/WSS client that reports the key exchange. Flags: --policy hybrid|pq-required|cnsa2|classical, --require-pq, --classical, --http3, --cacert, -d, -v
    #[command(disable_help_flag = true)]
    Curl { #[arg(trailing_var_arg = true, allow_hyphen_values = true)] args: Vec<String> },
    /// The UniComm demo/dev server (HTTPS+WSS+HTTP/3). Flags: --demo, --policy, --profile cnsa2, --public, --https-port, --http-port, --cert, --key, --domain, --cert-dir, --media-dir, --ui-port
    #[command(disable_help_flag = true)]
    Server { #[arg(trailing_var_arg = true, allow_hyphen_values = true)] args: Vec<String> },
    /// Shop relay data plane (and `relay tokens ...`). Run `unicomm relay --help`
    #[command(disable_help_flag = true)]
    Relay { #[arg(trailing_var_arg = true, allow_hyphen_values = true)] args: Vec<String> },
    /// gRPC client: call, list, describe (PQ TLS, h2, reflection, streaming)
    Grpc { #[arg(trailing_var_arg = true, allow_hyphen_values = true)] args: Vec<String> },
    /// Codecs: encode/decode json, protobuf, flatbuffers, msgpack, cbor and the UniComm wire envelope
    Codec { #[arg(trailing_var_arg = true, allow_hyphen_values = true)] args: Vec<String> },
    /// MCP gateway: expose gRPC, HTTP/OpenAPI and other MCP servers as MCP tools, with custom credentials
    Mcp { #[arg(trailing_var_arg = true, allow_hyphen_values = true)] args: Vec<String> },
    /// Raw transports: send/listen over tcp, udp, unix, npipe, stdio with optional framing
    Net { #[arg(trailing_var_arg = true, allow_hyphen_values = true)] args: Vec<String> },
    /// Raw quic:// streams and datagrams, and webtransport://
    Quic { #[arg(trailing_var_arg = true, allow_hyphen_values = true)] args: Vec<String> },
    /// API-to-API PQ proxy: `proxy 8080` wraps local port 8080 in PQ TLS; `proxy https://api.example:8446` lets a plain local app reach a PQ API
    Proxy {
        /// Local port, http://host:port (serve over PQ TLS) or https://remote (connect: plain local listener -> PQ TLS)
        target: String,
        /// Listen address (default 0.0.0.0:8443 when wrapping, 127.0.0.1:9000 when connecting)
        #[arg(long)] listen: Option<String>,
        /// hybrid | pq-required | cnsa2 (classical for connect only)
        #[arg(long, default_value = "hybrid")] policy: String,
        #[arg(long, requires = "key")] cert: Option<PathBuf>,
        #[arg(long, requires = "cert")] key: Option<PathBuf>,
        /// Local dev PKI directory used when --cert is not given (wrap mode)
        #[arg(long, default_value = "certs")] cert_dir: String,
        /// wrap mode: require client certificates signed by this CA PEM (mTLS)
        #[arg(long)] client_ca: Option<PathBuf>,
        /// wrap mode: also listen for HTTP/3 on the same UDP port
        #[arg(long)] http3: bool,
        /// Raw TCP (e.g. postgres) instead of HTTP; target is host:port
        #[arg(long)] tcp: bool,
        /// With --tcp: treat target as the remote and connect to it (default is to wrap a local service)
        #[arg(long)] connect: bool,
        #[arg(long)] metrics_path: Option<String>,
        /// connect mode: trust this CA PEM only
        #[arg(long)] cacert: Option<PathBuf>,
        /// connect mode: name to verify the server certificate against
        #[arg(long)] server_name: Option<String>,
    },
    /// Update this binary from GitHub Releases (muthuishere/unicomm), verifying SHA256
    Update {
        /// Only report the latest version
        #[arg(long)] check: bool,
        /// Install this version instead of the latest (e.g. 0.1.3)
        #[arg(long)] version: Option<String>,
    },
    /// Cryptographic inventory (CBOM): local certs + live TLS endpoints vs CNSA 2.0. Exit 4 if any HIGH finding.
    Cbom {
        /// CycloneDX 1.6 CBOM JSON instead of the table
        #[arg(long)] json: bool,
        /// TLS endpoint(s) to handshake with and inventory (host:port, repeatable)
        #[arg(long, num_args = 1..)] scan: Vec<String>,
        /// Extra certificate directories (always includes $UNICOMM_HOME or ~/.unicomm)
        #[arg(long, num_args = 1..)] dir: Vec<PathBuf>,
    },
    /// (compat alias of `proxy <port>`) Expose a plain-HTTP API (or any TCP service) over post-quantum TLS
    #[command(hide = true)]
    Serve {
        /// Address to listen on (TLS)
        #[arg(long, default_value = "0.0.0.0:8443")] listen: String,
        /// Plain upstream: http://127.0.0.1:8080 (with --tcp: host:port)
        #[arg(long)] upstream: String,
        /// hybrid | pq-required | cnsa2 (classical exists for legacy tests only)
        #[arg(long, default_value = "hybrid")] policy: String,
        /// Certificate chain PEM (default: the local dev PKI in --cert-dir)
        #[arg(long, requires = "key")] cert: Option<PathBuf>,
        #[arg(long, requires = "cert")] key: Option<PathBuf>,
        /// Local dev PKI directory used when --cert is not given (created if missing; same layout as pq-mvp)
        #[arg(long, default_value = "certs")] cert_dir: String,
        /// mTLS: require a client certificate signed by a CA in this PEM file
        #[arg(long)] client_ca: Option<PathBuf>,
        /// Also listen for HTTP/3 (QUIC) on the same port number (UDP); not with --tcp or cnsa2
        #[arg(long)] http3: bool,
        /// TLS-terminate a raw TCP service instead of HTTP
        #[arg(long)] tcp: bool,
        /// Serve Prometheus counters at this path (e.g. /_unicomm/metrics); shadows an upstream route of the same path
        #[arg(long)] metrics_path: Option<String>,
    },
    /// (compat alias of `proxy https://...`) Local plain-HTTP (or raw TCP) proxy that reaches a remote API over post-quantum TLS
    #[command(hide = true)]
    Connect {
        /// Local plain listener; a legacy app calls http://this-address
        #[arg(long, default_value = "127.0.0.1:9000")] listen: String,
        /// Remote: https://api.example:8446 (with --tcp: host:port)
        #[arg(long)] to: String,
        /// hybrid | pq-required | cnsa2 | classical
        #[arg(long, default_value = "hybrid")] policy: String,
        /// Trust this CA PEM only (default: the OS trust store)
        #[arg(long)] cacert: Option<PathBuf>,
        /// mTLS client certificate chain + key
        #[arg(long, requires = "key")] cert: Option<PathBuf>,
        #[arg(long, requires = "cert")] key: Option<PathBuf>,
        /// Name to verify the server certificate against (default: the host in --to)
        #[arg(long)] server_name: Option<String>,
        /// TLS-wrap a raw TCP stream (e.g. postgres) instead of HTTP
        #[arg(long)] tcp: bool,
    },
    /// Validate a target for post-quantum readiness: https/wss URL, host[:port], or a folder (repo, agent skill, MCP server). Exit 4 on any FAIL.
    Check {
        /// https:// or wss:// URL, host[:port], or a local directory
        target: String,
        #[arg(long)] json: bool,
        /// What counts as a failure: hybrid (default: no PQ = fail) or pq-required (accepting classical clients = fail too)
        #[arg(long, default_value = "hybrid")] policy: String,
        /// Also check a WebSocket upgrade on this path (wss:// URLs are always checked)
        #[arg(long)] ws: Option<String>,
        /// Folder mode: most endpoints to probe
        #[arg(long, default_value_t = 20)] max: usize,
        /// Overall seconds per endpoint
        #[arg(long, default_value_t = 10)] timeout: u64,
        /// Folder mode: also probe private/loopback addresses found in files
        #[arg(long)] allow_private: bool,
        /// Treat TARGET (host[:port]) as an SSH server: read the banner and KEXINIT, no login (same as ssh://host[:port])
        #[arg(long)] ssh: bool,
        /// CI gate: exit 4 when the readiness score (0-100) is below N
        #[arg(long)] min_score: Option<u32>,
        /// CI gate: exit 4 when the readiness level (0-4) is below N
        #[arg(long)] min_level: Option<u32>,
        /// Write a readiness badge (SVG) to this file
        #[arg(long)] badge: Option<PathBuf>,
    },
    /// ML-DSA-87 detached signatures for release artifacts
    Sign { #[command(subcommand)] op: SignOp },
    /// Post-quantum primitives on files (ML-KEM sealed box, ML-DSA signatures). Prototype, not audited
    Pqc { #[command(subcommand)] op: PqcOp },
}
#[derive(Subcommand)]
enum PqcOp {
    /// Create NAME.pub and NAME.key (0600). --alg: ml-kem-1024 (default), ml-kem-1024+x25519, ml-kem-768, ml-dsa-87, ml-dsa-65
    Keygen { #[arg(long, default_value = "ml-kem-1024")] alg: String, #[arg(long)] out: PathBuf, #[arg(long)] force: bool },
    /// Encrypt a file to a recipient PUBLIC key (sealed box: ML-KEM-1024 [+ X25519] -> HKDF-SHA384 -> AES-256-GCM); output is base64 text
    Encrypt { #[arg(long)] key: PathBuf, #[arg(long = "in")] input: PathBuf, #[arg(long)] out: PathBuf,
        /// Authenticated (not encrypted) context; must be given again to decrypt
        #[arg(long, default_value = "")] aad: String, #[arg(long)] alg: Option<String> },
    /// Decrypt a sealed box with the PRIVATE key
    Decrypt { #[arg(long)] key: PathBuf, #[arg(long = "in")] input: PathBuf, #[arg(long)] out: PathBuf,
        #[arg(long, default_value = "")] aad: String, #[arg(long)] alg: Option<String> },
    /// Sign a file with an ML-DSA private key, writing FILE.sig (or --out)
    Sign { #[arg(long)] key: PathBuf, #[arg(long = "in")] input: PathBuf, #[arg(long)] out: Option<PathBuf>, #[arg(long)] alg: Option<String> },
    /// Verify FILE against FILE.sig (or --sig) with an ML-DSA public key. Exit 1 when invalid
    Verify { #[arg(long)] key: PathBuf, #[arg(long = "in")] input: PathBuf, #[arg(long)] sig: Option<PathBuf>, #[arg(long)] alg: Option<String> },
}
#[derive(Subcommand)]
enum SignOp {
    /// Create the ML-DSA-87 signing key in $UNICOMM_HOME/signing (0600); prints the public key (base64)
    Keygen { #[arg(long)] force: bool },
    /// Print this machine's signing public key (base64)
    Pubkey,
    /// Sign a file, writing <file>.sig
    Sign { file: PathBuf, #[arg(long)] out: Option<PathBuf> },
    /// Verify <file> against <file>.sig. Exit 1 on any mismatch
    Verify {
        file: PathBuf,
        #[arg(long)] sig: Option<PathBuf>,
        /// Public key: base64 or a file holding it (default: this machine's key)
        #[arg(long)] pubkey: Option<String>,
    },
}
#[derive(Subcommand)]
enum CaOp {
    /// Create the CA (no-op if it exists)
    Init { #[arg(long)] name: Option<String> },
    /// Show where the CA lives and its name
    Show,
    /// Replace the CA: back up ca/ and certs/ to ca-backup-<ts>/, create a new P-384 CA, reissue every leaf (P-384).
    /// Never touches the trust store: run 'unicomm trust install' afterwards (and uninstall the old CA by its name).
    Rotate { #[arg(long)] name: Option<String> },
}
#[derive(Subcommand)]
enum CertOp {
    /// Issue a leaf for the given DNS names / IPs (wildcards ok: *.dev.example.com)
    Issue {
        #[arg(required = true)] names: Vec<String>,
        /// Also copy cert.pem, key.pem and ca.pem here (e.g. ./certs for the MVP server)
        #[arg(long)] out: Option<PathBuf>,
        #[arg(long, default_value_t = 397)] days: i64,
    },
    /// List issued certificates
    List,
    /// One step: create the local CA if missing, issue a localhost certificate, trust the CA in the OS + browser stores (sudo/UAC)
    Setup {
        /// CA name (only used when the CA is created)
        #[arg(long)] name: Option<String>,
        /// Create the CA and certificate but leave the OS trust store alone
        #[arg(long)] no_trust: bool,
    },
    /// Show the CA, where it is trusted, and the issued certificates (read-only)
    Status,
    /// Remove the local CA from the OS + browser trust stores (keeps the files in $UNICOMM_HOME)
    Remove,
    /// Replace the CA: back up, create a new P-384 CA, reissue every leaf. Trust store untouched; run `cert setup` afterwards
    Rotate { #[arg(long)] name: Option<String> },
    /// Export the CA + certificates as a bundle (folder or s3://)
    Export {
        dest: String,
        #[arg(long)] encrypt: bool,
        #[arg(long)] include_ca_key: bool,
    },
    /// Import a bundle created by `cert export`
    Import {
        src: String,
        #[arg(long)] out: Option<PathBuf>,
        #[arg(long)] name: Option<String>,
    },
}
#[derive(Subcommand)]
enum TrustOp {
    /// Trust the CA in the OS store (+NSS). Needs sudo/UAC. Agents: ask the user first, show --dry-run output.
    Install,
    /// Remove the CA from the trust stores. Needs sudo/UAC.
    Uninstall,
    /// Show where the CA is trusted (read-only, safe)
    Status,
}
#[derive(Subcommand)]
enum BundleOp {
    Export {
        dest: String,
        /// Encrypt private keys (AES-256-GCM, key from UNICOMM_BUNDLE_PASSPHRASE via PBKDF2-SHA256)
        #[arg(long)] encrypt: bool,
        /// Include the CA private key (only for a team CA you intend to share)
        #[arg(long)] include_ca_key: bool,
    },
    Import {
        src: String,
        /// Copy a certificate's cert.pem/key.pem/ca.pem here after import
        #[arg(long)] out: Option<PathBuf>,
        /// Which certificate to place in --out (default: first)
        #[arg(long)] name: Option<String>,
    },
}

fn home() -> PathBuf {
    std::env::var_os("UNICOMM_HOME").map(PathBuf::from).unwrap_or_else(|| {
        let h = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).unwrap_or_default();
        PathBuf::from(h).join(".unicomm")
    })
}
fn ca_dir() -> PathBuf { home().join("ca") }
fn ca_name() -> Result<String> {
    std::fs::read_to_string(ca_dir().join("name")).map(|s| s.trim().to_string()).context("no CA yet: run `unicomm ca init`")
}

#[cfg(unix)]
fn private(p: &Path) -> Result<()> { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o600))?; Ok(()) }
#[cfg(not(unix))]
fn private(_p: &Path) -> Result<()> { Ok(()) }

fn ca_init(name: Option<String>) -> Result<()> {
    let d = ca_dir();
    if d.join("ca.pem").exists() { println!("CA exists: {} ({})", d.display(), ca_name()?); return Ok(()); }
    use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair, KeyUsagePurpose};
    std::fs::create_dir_all(&d)?;
    let host = hostname();
    let user = std::env::var("USER").or_else(|_| std::env::var("USERNAME")).unwrap_or("dev".into());
    let cn = name.unwrap_or(format!("UniComm Local CA ({user}@{host})"));
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?; // CNSA 2.0 / NSA PP-26-4956: roots on P-384
    let mut p = CertificateParams::new(Vec::<String>::new())?;
    p.distinguished_name.push(DnType::CommonName, &cn);
    p.distinguished_name.push(DnType::OrganizationName, "UniComm development CA");
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
    p.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(3650);
    let cert = p.self_signed(&key)?;
    std::fs::write(d.join("ca.pem"), cert.pem())?;
    let kp = d.join("ca-key.pem"); std::fs::write(&kp, key.serialize_pem())?; private(&kp)?;
    std::fs::write(d.join("name"), &cn)?;
    println!("created CA \"{cn}\"\n  {}\n  key: {} (0600, never share)\nnext: unicomm trust install", d.join("ca.pem").display(), kp.display());
    Ok(())
}

fn ca_rotate(name: Option<String>) -> Result<()> {
    let d = ca_dir();
    let old_name = ca_name().ok();
    // leaves to reissue: every certs/<slug>/names
    let mut leaves: Vec<Vec<String>> = Vec::new();
    if let Ok(rd) = std::fs::read_dir(home().join("certs")) {
        for e in rd.flatten() { if let Ok(n) = std::fs::read_to_string(e.path().join("names")) {
            let v: Vec<String> = n.lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            if !v.is_empty() { leaves.push(v); } } }
    }
    let ts = time::OffsetDateTime::now_utc().unix_timestamp();
    let backup = home().join(format!("ca-backup-{ts}"));
    if d.exists() || home().join("certs").exists() {
        std::fs::create_dir_all(&backup)?;
        if d.exists() { std::fs::rename(&d, backup.join("ca"))?; }
        if home().join("certs").exists() { std::fs::rename(home().join("certs"), backup.join("certs"))?; }
        println!("backed up old CA and certificates to {}", backup.display());
    }
    let date = time::OffsetDateTime::now_utc().date();
    let new_name = name.or_else(|| old_name.as_ref().map(|n| format!("{} [rotated {date}]", n.split(" [rotated").next().unwrap_or(n))));
    ca_init(new_name)?;
    for names in &leaves { issue(names, None, 397)?; }
    if leaves.is_empty() { println!("no leaf certificates to reissue (issue one with: unicomm cert issue localhost 127.0.0.1 ::1)"); }
    println!("next: unicomm trust install   (trust store NOT changed by rotate)");
    if let Some(o) = old_name { println!("      then remove the old CA \"{o}\" from the trust store once every service uses the new certificates"); }
    println!("      re-copy certificates to services: unicomm cert issue <names> --out <dir>");
    Ok(())
}

fn hostname() -> String {
    Command::new("hostname").output().ok().map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).filter(|s| !s.is_empty()).unwrap_or("host".into())
}

fn issue(names: &[String], out: Option<PathBuf>, days: i64) -> Result<()> {
    use rcgen::{CertificateParams, DnType, ExtendedKeyUsagePurpose, Issuer, KeyPair, KeyUsagePurpose};
    let d = ca_dir();
    let ca_key = KeyPair::from_pem(&std::fs::read_to_string(d.join("ca-key.pem")).context("no CA: run `unicomm ca init`")?)?;
    let ca_pem = std::fs::read_to_string(d.join("ca.pem"))?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    ca_params.distinguished_name.push(DnType::CommonName, ca_name()?);
    ca_params.distinguished_name.push(DnType::OrganizationName, "UniComm development CA");
    let issuer = Issuer::new(ca_params, ca_key);
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)?;
    let mut p = CertificateParams::new(names.to_vec())?;
    p.distinguished_name.push(DnType::CommonName, &names[0]);
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth, ExtendedKeyUsagePurpose::ClientAuth];
    p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    p.not_after = time::OffsetDateTime::now_utc() + time::Duration::days(days.min(397));
    let leaf = p.signed_by(&key, &issuer)?;
    let slug = names[0].replace('*', "wildcard").replace([':', '/'], "_");
    let cd = home().join("certs").join(&slug);
    std::fs::create_dir_all(&cd)?;
    write_set(&cd, &format!("{}{}", leaf.pem(), ca_pem), &key.serialize_pem(), &ca_pem)?;
    std::fs::write(cd.join("names"), names.join("\n"))?;
    // verify with OpenSSL-independent check: rustls/webpki
    verify_chain(&cd)?;
    println!("issued {slug}: {}  ->  {}", names.join(", "), cd.display());
    if let Some(o) = out { std::fs::create_dir_all(&o)?; write_set(&o, &std::fs::read_to_string(cd.join("cert.pem"))?, &std::fs::read_to_string(cd.join("key.pem"))?, &ca_pem)?; println!("copied to {}", o.display()); }
    Ok(())
}

fn write_set(dir: &Path, chain: &str, key: &str, ca: &str) -> Result<()> {
    std::fs::write(dir.join("cert.pem"), chain)?;
    let k = dir.join("key.pem"); std::fs::write(&k, key)?; private(&k)?;
    std::fs::write(dir.join("ca.pem"), ca)?;
    Ok(())
}

fn verify_chain(dir: &Path) -> Result<()> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};
    let chain: Vec<CertificateDer> = CertificateDer::pem_file_iter(dir.join("cert.pem"))?.collect::<Result<_, _>>()?;
    let mut roots = rustls::RootCertStore::empty();
    for c in CertificateDer::pem_file_iter(dir.join("ca.pem"))? { roots.add(c?)?; }
    let v = rustls::client::WebPkiServerVerifier::builder_with_provider(roots.into(), unicomm_core::provider(unicomm_core::Kx::Prefer)).build()?;
    let names = std::fs::read_to_string(dir.join("names")).unwrap_or("localhost".into());
    let first = names.lines().next().unwrap_or("localhost").replace("*.", "x.");
    let sn = rustls::pki_types::ServerName::try_from(first.clone())?;
    use rustls::client::danger::ServerCertVerifier;
    v.verify_server_cert(&chain[0], &chain[1..], &sn, &[], rustls::pki_types::UnixTime::now())
        .map_err(|e| anyhow!("chain does not verify for {first}: {e}"))?;
    Ok(())
}

// ---------- trust store, per OS ----------
fn run(dry: bool, sudo: bool, args: &[&str]) -> Result<bool> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut v: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    #[cfg(unix)]
    if sudo && !is_root() { v.insert(0, "sudo".into()); }
    #[cfg(not(unix))]
    let _ = sudo;
    println!("  $ {}", v.join(" "));
    if dry { return Ok(true); }
    let st = Command::new(&v[0]).args(&v[1..]).status().with_context(|| format!("running {}", v[0]))?;
    Ok(st.success())
}
#[cfg(unix)]
fn is_root() -> bool { Command::new("id").arg("-u").output().map(|o| String::from_utf8_lossy(&o.stdout).trim() == "0").unwrap_or(false) }
fn have(bin: &str) -> bool {
    // Search PATH ourselves: minimal images (Fedora containers) have no `which`.
    let exts: &[&str] = if cfg!(windows) { &[".exe", ".cmd", ".bat", ""] } else { &[""] };
    std::env::var_os("PATH").map(|p| std::env::split_paths(&p).any(|d| exts.iter().any(|e| d.join(format!("{bin}{e}")).is_file()))).unwrap_or(false)
}
fn nssdbs() -> Vec<String> {
    let h = home().parent().map(Path::to_path_buf).unwrap_or_default();
    let mut v = vec![];
    let pki = h.join(".pki/nssdb"); if pki.exists() { v.push(format!("sql:{}", pki.display())); }
    for base in [h.join(".mozilla/firefox"), h.join("Library/Application Support/Firefox/Profiles"), h.join("snap/firefox/common/.mozilla/firefox")] {
        if let Ok(rd) = std::fs::read_dir(&base) { for e in rd.flatten() { if e.path().join("cert9.db").exists() { v.push(format!("sql:{}", e.path().display())); } } }
    }
    v
}
fn nss_certutil() -> Option<&'static str> {
    // NSS certutil (not the Windows one): on macOS via `brew install nss`, Linux libnss3-tools
    if cfg!(windows) { return None; }
    if have("certutil") { Some("certutil") } else { None }
}

fn trust(op: &TrustOp, dry: bool) -> Result<()> {
    let ca = ca_dir().join("ca.pem");
    let ca_s = ca.to_string_lossy().to_string();
    let name = ca_name()?;
    match op {
        TrustOp::Status => {
            println!("CA: {name}\n  {}", ca.display());
            if cfg!(target_os = "macos") {
                let ok = Command::new("security").args(["find-certificate", "-c", &name, "/Library/Keychains/System.keychain"]).output().map(|o| o.status.success()).unwrap_or(false);
                println!("  macOS System keychain: {}", if ok { "trusted" } else { "not installed" });
            } else if cfg!(windows) {
                let ok = Command::new("certutil").args(["-store", "Root", &name]).output().map(|o| o.status.success()).unwrap_or(false)
                    || Command::new("certutil").args(["-user", "-store", "Root", &name]).output().map(|o| o.status.success()).unwrap_or(false);
                println!("  Windows Root store: {}", if ok { "trusted" } else { "not installed" });
            } else {
                let p = linux_anchor_path().map(|(p, _)| p);
                println!("  system anchors: {}", match &p { Some(p) if Path::new(p).exists() => format!("installed ({p})"), Some(p) => format!("not installed ({p})"), None => "unknown distro".into() });
            }
            if let Some(cu) = nss_certutil() { for db in nssdbs() {
                let ok = Command::new(cu).args(["-L", "-d", &db, "-n", &name]).output().map(|o| o.status.success()).unwrap_or(false);
                println!("  NSS {db}: {}", if ok { "trusted" } else { "not installed" }); } }
            println!("  Java: keytool -importcert -cacerts -alias unicomm-local-ca -file {}  (manual, if needed)", ca.display());
        }
        TrustOp::Install | TrustOp::Uninstall => {
            let install = matches!(op, TrustOp::Install);
            println!("{} \"{name}\"", if install { "trusting" } else { "removing" });
            if cfg!(target_os = "macos") {
                if install { run(dry, true, &["security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", &ca_s])?; }
                else { run(dry, true, &["security", "delete-certificate", "-c", &name, "/Library/Keychains/System.keychain"])?; }
            } else if cfg!(windows) {
                // Machine store needs an elevated prompt; fall back to the current-user store (shows a confirmation dialog).
                if install {
                    if !run(dry, false, &["certutil", "-addstore", "-f", "Root", &ca_s])? { run(dry, false, &["certutil", "-user", "-addstore", "-f", "Root", &ca_s])?; }
                } else {
                    let _ = run(dry, false, &["certutil", "-delstore", "Root", &name]);
                    let _ = run(dry, false, &["certutil", "-user", "-delstore", "Root", &name]);
                }
            } else {
                let (anchor, refresh) = linux_anchor_path().ok_or(anyhow!("unsupported Linux distro: copy {} into your CA anchors manually", ca.display()))?;
                let step = if install { run(dry, true, &["cp", &ca_s, &anchor])? } else { run(dry, true, &["rm", "-f", &anchor])? };
                let parts: Vec<&str> = refresh.split(' ').collect();
                if !(step && run(dry, true, &parts)?) { bail!("trust store update failed"); }
            }
            match nss_certutil() {
                Some(cu) => for db in nssdbs() {
                    if install { let _ = run(dry, false, &[cu, "-A", "-d", &db, "-t", "C,,", "-n", &name, "-i", &ca_s]); }
                    else { let _ = run(dry, false, &[cu, "-D", "-d", &db, "-n", &name]); }
                },
                None => if !nssdbs().is_empty() { println!("  note: Firefox/NSS profiles found; install NSS certutil (brew install nss / apt install libnss3-tools) and re-run"); },
            }
            println!("done. Restart browsers.");
        }
    }
    Ok(())
}

fn linux_anchor_path() -> Option<(String, String)> {
    // Detect by the refresh TOOL, not the folder: Fedora also has /usr/local/share/ca-certificates.
    if have("update-ca-trust") && Path::new("/etc/pki/ca-trust/source/anchors").exists() {
        Some(("/etc/pki/ca-trust/source/anchors/unicomm-local-ca.pem".into(), "update-ca-trust extract".into()))
    } else if have("update-ca-certificates") {
        Some(("/usr/local/share/ca-certificates/unicomm-local-ca.crt".into(), "update-ca-certificates".into()))
    } else if have("trust") && Path::new("/etc/ca-certificates/trust-source/anchors").exists() {
        Some(("/etc/ca-certificates/trust-source/anchors/unicomm-local-ca.crt".into(), "trust extract-compat".into()))
    } else { None }
}

// ---------- bundles ----------
const MAGIC: &[u8] = b"UNICOMM-ENC1";
fn passphrase() -> Result<Vec<u8>> {
    let p = std::env::var("UNICOMM_BUNDLE_PASSPHRASE").context("set UNICOMM_BUNDLE_PASSPHRASE (e.g. via sec) to encrypt/decrypt keys")?;
    if p.len() < 16 { bail!("UNICOMM_BUNDLE_PASSPHRASE must be at least 16 characters"); }
    Ok(p.into_bytes())
}
fn derive(pass: &[u8], salt: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 32];
    aws_lc_rs::pbkdf2::derive(aws_lc_rs::pbkdf2::PBKDF2_HMAC_SHA256, std::num::NonZeroU32::new(600_000).unwrap(), salt, pass, &mut k);
    k
}
fn encrypt(data: &[u8]) -> Result<Vec<u8>> {
    use aws_lc_rs::{aead, rand::{SecureRandom, SystemRandom}};
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16]; let mut nonce = [0u8; 12];
    rng.fill(&mut salt).map_err(|_| anyhow!("rng"))?; rng.fill(&mut nonce).map_err(|_| anyhow!("rng"))?;
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &derive(&passphrase()?, &salt)).map_err(|_| anyhow!("key"))?);
    let mut buf = data.to_vec();
    key.seal_in_place_append_tag(aead::Nonce::assume_unique_for_key(nonce), aead::Aad::from(MAGIC), &mut buf).map_err(|_| anyhow!("encrypt"))?;
    Ok([MAGIC, &salt, &nonce, &buf].concat())
}
fn decrypt(data: &[u8]) -> Result<Vec<u8>> {
    use aws_lc_rs::aead;
    if !data.starts_with(MAGIC) { return Ok(data.to_vec()); }
    let r = &data[MAGIC.len()..]; let (salt, r) = r.split_at(16); let (nonce, ct) = r.split_at(12);
    let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &derive(&passphrase()?, salt)).map_err(|_| anyhow!("key"))?);
    let mut buf = ct.to_vec();
    let pt = key.open_in_place(aead::Nonce::try_assume_unique_for_key(nonce).unwrap(), aead::Aad::from(MAGIC), &mut buf).map_err(|_| anyhow!("wrong passphrase or corrupted bundle"))?;
    Ok(pt.to_vec())
}

fn copy_tree(src: &Path, dst: &Path, f: &dyn Fn(&Path, Vec<u8>) -> Result<(String, Vec<u8>)>) -> Result<()> {
    std::fs::create_dir_all(dst)?;
    for e in std::fs::read_dir(src)? {
        let e = e?; let p = e.path();
        if p.is_dir() { copy_tree(&p, &dst.join(e.file_name()), f)?; continue; }
        let (name, bytes) = f(&p, std::fs::read(&p)?)?;
        let out = dst.join(name); std::fs::write(&out, bytes)?;
        if out.to_string_lossy().contains("key") { private(&out)?; }
    }
    Ok(())
}

fn bundle_export(dest: &str, enc: bool, include_ca_key: bool) -> Result<()> {
    let stage = if dest.starts_with("s3://") { std::env::temp_dir().join(format!("unicomm-bundle-{}", std::process::id())) } else { PathBuf::from(dest) };
    if enc { passphrase()?; }
    std::fs::create_dir_all(stage.join("ca"))?;
    std::fs::copy(ca_dir().join("ca.pem"), stage.join("ca/ca.pem"))?;
    std::fs::copy(ca_dir().join("name"), stage.join("ca/name"))?;
    if include_ca_key {
        let k = std::fs::read(ca_dir().join("ca-key.pem"))?;
        let (n, b) = if enc { ("ca-key.pem.enc", encrypt(&k)?) } else { ("ca-key.pem", k) };
        let o = stage.join("ca").join(n); std::fs::write(&o, b)?; private(&o)?;
    }
    if home().join("certs").exists() {
        copy_tree(&home().join("certs"), &stage.join("certs"), &|p, b| {
            let n = p.file_name().unwrap().to_string_lossy().to_string();
            if enc && n == "key.pem" { Ok(("key.pem.enc".into(), encrypt(&b)?)) } else { Ok((n, b)) }
        })?;
    }
    std::fs::write(stage.join("MANIFEST"), format!("unicomm bundle v1\nencrypted_keys={enc}\nca_key_included={include_ca_key}\ncreated_by={}\n", hostname()))?;
    if !enc { eprintln!("warning: private keys are NOT encrypted in this bundle (use --encrypt for anything leaving this machine)"); }
    if dest.starts_with("s3://") {
        if !have("aws") { bail!("aws CLI not found (needed for s3://). Export to a folder and upload it your way."); }
        let ok = Command::new("aws").args(["s3", "cp", "--recursive", "--sse", "AES256", &stage.to_string_lossy(), dest]).status()?.success();
        let _ = std::fs::remove_dir_all(&stage);
        if !ok { bail!("aws s3 cp failed"); }
    }
    println!("exported bundle -> {dest}");
    Ok(())
}

fn bundle_import(src: &str, out: Option<PathBuf>, name: Option<String>) -> Result<()> {
    let stage = if src.starts_with("s3://") {
        if !have("aws") { bail!("aws CLI not found (needed for s3://)"); }
        let t = std::env::temp_dir().join(format!("unicomm-import-{}", std::process::id()));
        if !Command::new("aws").args(["s3", "cp", "--recursive", src, &t.to_string_lossy()]).status()?.success() { bail!("aws s3 cp failed"); }
        t
    } else { PathBuf::from(src) };
    let dec = |p: &Path, b: Vec<u8>| -> Result<(String, Vec<u8>)> {
        let n = p.file_name().unwrap().to_string_lossy().to_string();
        match n.strip_suffix(".enc") { Some(base) => Ok((base.to_string(), decrypt(&b)?)), None => Ok((n, b)) }
    };
    std::fs::create_dir_all(ca_dir())?;
    if ca_dir().join("ca.pem").exists() && std::fs::read(ca_dir().join("ca.pem"))? != std::fs::read(stage.join("ca/ca.pem"))? {
        bail!("a different CA already exists in {}. Set UNICOMM_HOME to import into a separate home", home().display());
    }
    copy_tree(&stage.join("ca"), &ca_dir(), &dec)?;
    if stage.join("certs").exists() { copy_tree(&stage.join("certs"), &home().join("certs"), &dec)?; }
    if src.starts_with("s3://") { let _ = std::fs::remove_dir_all(&stage); }
    println!("imported into {}", home().display());
    if let Some(o) = out {
        let certs = home().join("certs");
        let pick = match name { Some(n) => certs.join(n), None => std::fs::read_dir(&certs)?.flatten().map(|e| e.path()).find(|p| p.is_dir()).ok_or(anyhow!("no certs in bundle"))? };
        verify_chain(&pick)?;
        std::fs::create_dir_all(&o)?;
        write_set(&o, &std::fs::read_to_string(pick.join("cert.pem"))?, &std::fs::read_to_string(pick.join("key.pem"))?, &std::fs::read_to_string(pick.join("ca.pem"))?)?;
        println!("placed {} -> {}", pick.file_name().unwrap().to_string_lossy(), o.display());
    }
    Ok(())
}

fn list() -> Result<()> {
    let d = home().join("certs");
    if !d.exists() { println!("no certificates yet"); return Ok(()); }
    for e in std::fs::read_dir(d)?.flatten() {
        let names = std::fs::read_to_string(e.path().join("names")).unwrap_or_default().replace('\n', ", ");
        let ok = verify_chain(&e.path()).map(|_| "valid").unwrap_or("INVALID");
        println!("{:<28} {ok:<8} {names}", e.file_name().to_string_lossy());
    }
    Ok(())
}

fn doctor() -> Result<()> {
    println!("home: {}", home().display());
    match ca_name() { Ok(n) => println!("CA:   {n}"), Err(_) => { println!("CA:   missing -> unicomm ca init"); return Ok(()); } }
    let _ = trust(&TrustOp::Status, true);
    list()?;
    for p in unicomm_core::Policy::ALL { println!("TLS:  rustls + aws-lc-rs, policy {}{} groups {:?}", p.name(), if p == unicomm_core::Policy::DEFAULT { " (default)" } else { "" }, unicomm_core::group_names(&unicomm_core::provider(p.kx()))); }
    Ok(())
}

fn cert_setup(name: Option<String>, no_trust: bool, dry: bool) -> Result<()> {
    if ca_dir().join("ca.pem").exists() { println!("CA already exists: {}", ca_name()?); } else { ca_init(name)?; }
    if !home().join("certs/localhost").exists() { issue(&["localhost".into(), "127.0.0.1".into(), "::1".into()], None, 397)?; }
    if no_trust { println!("trust store untouched (--no-trust). Later: unicomm cert setup"); return Ok(()); }
    trust(&TrustOp::Install, dry)
}

fn cert_status() -> Result<()> {
    println!("home: {}", home().display());
    match ca_name() { Ok(n) => println!("CA:   {n}"), Err(_) => { println!("CA:   missing -> unicomm cert setup"); return Ok(()); } }
    trust(&TrustOp::Status, true)?;
    list()
}

// ---------- self-update from GitHub Releases ----------
fn curl_bytes(url: &str) -> Result<Vec<u8>> {
    let o = Command::new("curl").args(["-fsSL", "--proto", "=https", "--tlsv1.2", "-H", "Accept: application/vnd.github+json", url]).output().context("running curl (needed for unicomm update)")?;
    if !o.status.success() { bail!("download failed: {url}: {}", String::from_utf8_lossy(&o.stderr).trim()); }
    Ok(o.stdout)
}

fn release_platform() -> Result<&'static str> {
    Ok(match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "macos-arm64", ("linux", "x86_64") => "linux-x64", ("linux", "aarch64") => "linux-arm64", ("windows", "x86_64") => "windows-x64",
        (os, arch) => bail!("no release build for {os}/{arch}"),
    })
}

fn sha256_hex(data: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, data).as_ref().iter().map(|b| format!("{b:02x}")).collect()
}

fn update(check: bool, version: Option<String>, dry: bool) -> Result<()> {
    const REPO: &str = "muthuishere/unicomm";
    let cur = env!("CARGO_PKG_VERSION");
    let explicit = version.is_some();
    let ver = match version {
        Some(v) => v.trim_start_matches('v').to_string(),
        None => {
            let j: serde_json::Value = serde_json::from_slice(&curl_bytes(&format!("https://api.github.com/repos/{REPO}/releases/latest"))?)?;
            j["tag_name"].as_str().ok_or_else(|| anyhow!("no tag_name in the latest release"))?.trim_start_matches('v').to_string()
        }
    };
    if ver.is_empty() || !ver.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') { bail!("bad version {ver:?}"); }
    println!("installed {cur}, target {ver}");
    if check { return Ok(()); }
    if ver == cur && !explicit { println!("already up to date"); return Ok(()); }
    let plat = release_platform()?;
    let ext = if cfg!(windows) { "zip" } else { "tar.gz" };
    let stem = format!("unicomm-v{ver}-{plat}");
    let base = format!("https://github.com/{REPO}/releases/download/v{ver}");
    let exe = std::env::current_exe()?;
    if dry { println!("would download {base}/{stem}.{ext} + SHA256SUMS, verify SHA256, replace {}", exe.display()); return Ok(()); }
    let sums = String::from_utf8(curl_bytes(&format!("{base}/SHA256SUMS"))?)?;
    let want = sums.lines().filter_map(|l| { let mut p = l.split_whitespace(); let h = p.next()?; let f = p.next()?; (f.trim_start_matches('*') == format!("{stem}.{ext}")).then(|| h.to_lowercase()) }).next()
        .ok_or_else(|| anyhow!("{stem}.{ext} not listed in SHA256SUMS"))?;
    let data = curl_bytes(&format!("{base}/{stem}.{ext}"))?;
    let got = sha256_hex(&data);
    if got != want { bail!("SHA256 mismatch for {stem}.{ext}: expected {want}, got {got}. Nothing installed"); }
    println!("sha256 ok: {got}");
    let tmp = std::env::temp_dir().join(format!("unicomm-update-{}", std::process::id()));
    std::fs::create_dir_all(&tmp)?;
    let arc = tmp.join(format!("a.{ext}"));
    std::fs::write(&arc, &data)?;
    let st = Command::new("tar").args(if cfg!(windows) { ["-xf"] } else { ["-xzf"] }).arg(&arc).arg("-C").arg(&tmp).status().context("running tar")?;
    if !st.success() { bail!("could not extract the archive"); }
    let newbin = tmp.join(&stem).join(if cfg!(windows) { "unicomm.exe" } else { "unicomm" });
    if !newbin.is_file() { bail!("{} not found in the archive", newbin.display()); }
    let staged = exe.with_extension("new");
    std::fs::copy(&newbin, &staged)?;
    #[cfg(unix)]
    { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))?; }
    #[cfg(windows)]
    { let old = exe.with_extension("old"); let _ = std::fs::remove_file(&old); std::fs::rename(&exe, &old)?; }
    std::fs::rename(&staged, &exe).with_context(|| format!("replacing {} (permissions? re-run with sudo)", exe.display()))?;
    let _ = std::fs::remove_dir_all(&tmp);
    println!("updated {cur} -> {ver}: {}", exe.display());
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Ca { op: CaOp::Init { name } } => ca_init(name),
        Cmd::Ca { op: CaOp::Rotate { name } } => ca_rotate(name),
        Cmd::Ca { op: CaOp::Show } => { println!("{}  ({})", ca_dir().join("ca.pem").display(), ca_name()?); Ok(()) }
        Cmd::Cert { op: CertOp::Issue { names, out, days } } => issue(&names, out, days),
        Cmd::Cert { op: CertOp::List } => list(),
        Cmd::Cert { op: CertOp::Setup { name, no_trust } } => cert_setup(name, no_trust, cli.dry_run),
        Cmd::Cert { op: CertOp::Status } => cert_status(),
        Cmd::Cert { op: CertOp::Remove } => trust(&TrustOp::Uninstall, cli.dry_run),
        Cmd::Cert { op: CertOp::Rotate { name } } => ca_rotate(name),
        Cmd::Cert { op: CertOp::Export { dest, encrypt, include_ca_key } } => bundle_export(&dest, encrypt, include_ca_key),
        Cmd::Cert { op: CertOp::Import { src, out, name } } => bundle_import(&src, out, name),
        Cmd::Curl { args } => { tokio::runtime::Runtime::new()?.block_on(unicomm_core::curl::main_with(args)); Ok(()) }
        Cmd::Server { args } => { if args.iter().any(|x| x == "--help" || x == "-h") { println!("unicomm server: the demo/dev server (HTTPS+WSS+HTTP/3)\n\nFlags: --demo, --policy hybrid|pq-required|cnsa2|classical, --profile cnsa2, --public, --https-port, --http-port, --cert, --key, --domain, --cert-dir, --media-dir, --ui-port"); return Ok(()); } let mut a = vec!["unicomm server".to_string()]; a.extend(args); tokio::runtime::Runtime::new()?.block_on(unicomm_core::server::run(a)) }
        Cmd::Grpc { args } => tokio::runtime::Runtime::new()?.block_on(unicomm_core::grpc::run(args)),
        Cmd::Codec { args } => tokio::runtime::Runtime::new()?.block_on(unicomm_core::codec::run(args)),
        Cmd::Mcp { args } => tokio::runtime::Runtime::new()?.block_on(unicomm_core::mcp::run(args)),
        Cmd::Net { args } => tokio::runtime::Runtime::new()?.block_on(unicomm_core::transport::run(args)),
        Cmd::Quic { args } => tokio::runtime::Runtime::new()?.block_on(unicomm_core::quicraw::run(args)),
        Cmd::Relay { args } => { let mut a = vec!["unicomm relay".to_string()]; a.extend(args); tokio::runtime::Runtime::new()?.block_on(unicomm_core::relay_cli::run(a)) }
        Cmd::Update { check, version } => update(check, version, cli.dry_run),
        Cmd::Proxy { target, listen, policy, cert, key, cert_dir, client_ca, http3, tcp, connect, metrics_path, cacert, server_name } => {
            let policy = unicomm_core::Policy::parse(&policy).ok_or_else(|| anyhow!("unknown --policy {policy:?}: hybrid, pq-required, cnsa2, classical"))?;
            let p = |x: PathBuf| x.to_string_lossy().to_string();
            let remote = if tcp { connect } else { target.starts_with("https://") };
            let rt = tokio::runtime::Runtime::new()?;
            if remote {
                let o = unicomm_core::proxy::ConnectOpts { listen: listen.unwrap_or("127.0.0.1:9000".into()), to: target, policy, cacert: cacert.map(p), client: cert.zip(key).map(|(c, k)| (p(c), p(k))), server_name, tcp };
                rt.block_on(unicomm_core::proxy::connect(o))
            } else {
                let upstream = if target.chars().all(|c| c.is_ascii_digit()) { format!("{}127.0.0.1:{target}", if tcp { "" } else { "http://" }) } else { target };
                let o = unicomm_core::proxy::ServeOpts { listen: listen.unwrap_or("0.0.0.0:8443".into()), upstream, policy, cert: cert.zip(key).map(|(c, k)| (p(c), p(k))), cert_dir: Some(cert_dir),
                    client_ca: client_ca.map(p), http3, tcp, metrics_path };
                rt.block_on(unicomm_core::proxy::serve(o))
            }
        }
        Cmd::Trust { op } => trust(&op, cli.dry_run),
        Cmd::Bundle { op: BundleOp::Export { dest, encrypt, include_ca_key } } => bundle_export(&dest, encrypt, include_ca_key),
        Cmd::Bundle { op: BundleOp::Import { src, out, name } } => bundle_import(&src, out, name),
        Cmd::Doctor => doctor(),
        Cmd::Cbom { json, scan, dir } => { let code = unicomm_core::cbom::run(json, &scan, &dir)?; if code != 0 { std::process::exit(code); } Ok(()) }
        Cmd::Check { target, json, policy, ws, max, timeout, allow_private, ssh, min_score, min_level, badge } => {
            use unicomm_core::check::{check_dir, check_url, Guard, Opts};
            let policy = match unicomm_core::Policy::parse(&policy) { Some(p @ (unicomm_core::Policy::Hybrid | unicomm_core::Policy::PqRequired)) => p, _ => bail!("--policy must be hybrid or pq-required") };
            let o = Opts { policy, ws_path: ws, timeout: std::time::Duration::from_secs(timeout.clamp(1, 120)), guard: if allow_private { Guard::None } else { Guard::PrivateIps } };
            let rt = tokio::runtime::Runtime::new()?;
            let rep = if Path::new(&target).is_dir() { rt.block_on(check_dir(Path::new(&target), &o, max))? }
                else { let t = if ssh && !target.contains("://") { format!("ssh://{target}") } else { target.clone() }; rt.block_on(check_url(&t, &Opts { guard: Guard::None, ..o.clone() }))? };
            if json { println!("{}", serde_json::to_string_pretty(&rep.json())?); } else { print!("{}", rep.table(policy)); }
            if let Some(f) = badge { std::fs::write(&f, unicomm_core::check::BadgeVal::from_report(&rep).svg())?; eprintln!("badge written to {}", f.display()); }
            let (code, why) = unicomm_core::check::gate(&rep, min_score, min_level);
            for w in &why { eprintln!("gate: {w}"); }
            if code != 0 { std::process::exit(code); }
            Ok(())
        }
        Cmd::Sign { op: SignOp::Keygen { force } } => { let pk = unicomm_core::signing::keygen(force)?; println!("created ML-DSA-87 signing key in {} (private key 0600, never share)
public key (base64):
{pk}", unicomm_core::signing::signing_dir().display()); Ok(()) }
        Cmd::Sign { op: SignOp::Pubkey } => { println!("{}", unicomm_core::signing::public_key()?); Ok(()) }
        Cmd::Sign { op: SignOp::Sign { file, out } } => { let p = unicomm_core::signing::sign(&file, out)?; println!("signed {} -> {} (ML-DSA-87)", file.display(), p.display()); Ok(()) }
        Cmd::Sign { op: SignOp::Verify { file, sig, pubkey } } => { unicomm_core::signing::verify(&file, sig, pubkey)?; println!("OK: {} signature valid (ML-DSA-87)", file.display()); Ok(()) }
        Cmd::Serve { listen, upstream, policy, cert, key, cert_dir, client_ca, http3, tcp, metrics_path } => {
            let policy = unicomm_core::Policy::parse(&policy).ok_or_else(|| anyhow!("unknown --policy {policy:?}: hybrid, pq-required, cnsa2"))?;
            let p = |x: PathBuf| x.to_string_lossy().to_string();
            let o = unicomm_core::proxy::ServeOpts { listen, upstream, policy, cert: cert.zip(key).map(|(c, k)| (p(c), p(k))), cert_dir: Some(cert_dir),
                client_ca: client_ca.map(p), http3, tcp, metrics_path };
            tokio::runtime::Runtime::new()?.block_on(unicomm_core::proxy::serve(o))
        }
        Cmd::Connect { listen, to, policy, cacert, cert, key, server_name, tcp } => {
            let policy = unicomm_core::Policy::parse(&policy).ok_or_else(|| anyhow!("unknown --policy {policy:?}: hybrid, pq-required, cnsa2, classical"))?;
            let p = |x: PathBuf| x.to_string_lossy().to_string();
            let o = unicomm_core::proxy::ConnectOpts { listen, to, policy, cacert: cacert.map(p), client: cert.zip(key).map(|(c, k)| (p(c), p(k))), server_name, tcp };
            tokio::runtime::Runtime::new()?.block_on(unicomm_core::proxy::connect(o))
        }
        Cmd::Pqc { op } => {
            use unicomm_core::pqc_cli as p;
            let msg = match op {
                PqcOp::Keygen { alg, out, force } => p::keygen(&alg, &out, force)?,
                PqcOp::Encrypt { key, input, out, aad, alg } => p::encrypt(&key, &input, &out, &aad, alg.as_deref())?,
                PqcOp::Decrypt { key, input, out, aad, alg } => p::decrypt(&key, &input, &out, &aad, alg.as_deref())?,
                PqcOp::Sign { key, input, out, alg } => p::sign(&key, &input, out.as_deref(), alg.as_deref())?,
                PqcOp::Verify { key, input, sig, alg } => p::verify(&key, &input, sig.as_deref(), alg.as_deref())?,
            };
            eprintln!("{msg}"); Ok(())
        }
        Cmd::Agent => { use std::io::Write; let _ = std::io::stdout().write_all(include_str!("../../skills/unicomm/SKILL.md").as_bytes()); Ok(()) }
    }
}
