//! Implementation of `unicomm pqc keygen|encrypt|decrypt|sign|verify` (files, base64). Thin glue over pqc.rs.
//! Every file is text: a header line "unicomm-pqc v1 <alg> <kind>" then one base64 line.
//!   NAME.pub  "unicomm-pqc v1 ml-kem-1024+x25519 public"        NAME.key  "... private" (mode 0600)
//!   sealed    "unicomm-pqc v1 sealed-box ml-kem-1024+x25519"     sig       "unicomm-pqc v1 signature ml-dsa-87"
//! "-" as --in / --out means stdin / stdout. Files are read whole into memory. Prototype, not audited.
use crate::pqc::{self, Alg, BoxAlg, SigAlg};
use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const MAGIC: &str = "unicomm-pqc v1";

fn read_in(p: &Path) -> Result<Vec<u8>> {
    if p == Path::new("-") { let mut b = Vec::new(); std::io::stdin().read_to_end(&mut b)?; return Ok(b); }
    std::fs::read(p).with_context(|| format!("cannot read {}", p.display()))
}
fn write_out(p: &Path, data: &[u8]) -> Result<()> {
    if p == Path::new("-") { std::io::stdout().write_all(data)?; return Ok(()); }
    std::fs::write(p, data).with_context(|| format!("cannot write {}", p.display()))
}
#[cfg(unix)]
fn write_private(p: &Path, data: &[u8], force: bool) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut o = std::fs::OpenOptions::new();
    o.write(true).mode(0o600);
    if force { o.create(true).truncate(true); } else { o.create_new(true); }
    let mut f = o.open(p).with_context(|| format!("cannot create {} (exists? use --force)", p.display()))?;
    f.write_all(data)?;
    Ok(())
}
#[cfg(not(unix))]
fn write_private(p: &Path, data: &[u8], force: bool) -> Result<()> {
    if p.exists() && !force { bail!("{} exists (use --force)", p.display()); }
    std::fs::write(p, data)?; Ok(())
}

fn wrap(label: &str, bytes: &[u8]) -> String { format!("{MAGIC} {label}\n{}\n", B64.encode(bytes)) }

/// Parses a text file; returns (header words after the magic, decoded bytes).
fn unwrap(data: &[u8], what: &str) -> Result<(Vec<String>, zeroize::Zeroizing<Vec<u8>>)> {
    let t = std::str::from_utf8(data).map_err(|_| anyhow!("{what} is not a unicomm-pqc text file"))?;
    let mut lines = t.lines();
    let head = lines.next().unwrap_or("");
    let rest = head.strip_prefix(MAGIC).ok_or_else(|| anyhow!("{what} is not a unicomm-pqc v1 file (header should start with \"{MAGIC}\")"))?;
    let body: String = lines.collect::<Vec<_>>().join("");
    let bytes = B64.decode(body.trim()).map_err(|_| anyhow!("{what}: the base64 body is damaged"))?;
    Ok((rest.split_whitespace().map(String::from).collect(), zeroize::Zeroizing::new(bytes)))
}

fn key_file(path: &Path, want_private: bool, alg_flag: Option<&str>) -> Result<(Alg, zeroize::Zeroizing<Vec<u8>>)> {
    let (h, bytes) = unwrap(&read_in(path)?, &path.display().to_string())?;
    if h.len() != 2 { bail!("{} has an unexpected header", path.display()); }
    let kind = if want_private { "private" } else { "public" };
    if h[1] != kind { bail!("{} is a {} key; this command needs the {kind} key", path.display(), h[1]); }
    let alg = Alg::parse(&h[0])?;
    if let Some(a) = alg_flag { let want = Alg::parse(a)?; if want != alg { bail!("--alg {} does not match the key file ({})", want.name(), alg.name()); } }
    Ok((alg, bytes))
}

fn fingerprint(public: &[u8]) -> String {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, public);
    d.as_ref().iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// Writes NAME.pub and NAME.key (0600). Returns a one-line summary.
pub fn keygen(alg: &str, out: &Path, force: bool) -> Result<String> {
    let a = Alg::parse(alg)?;
    let kp = match a { Alg::Kem(k) => pqc::kem_keygen(k)?, Alg::Sig(d) => pqc::dsa_keygen(d)?, Alg::Box(b) => pqc::box_keygen(b)? };
    let (pubp, keyp) = (PathBuf::from(format!("{}.pub", out.display())), PathBuf::from(format!("{}.key", out.display())));
    if !force && pubp.exists() { bail!("{} exists (use --force)", pubp.display()); }
    write_private(&keyp, wrap(&format!("{} private", a.name()), &kp.private).as_bytes(), force)?;
    std::fs::write(&pubp, wrap(&format!("{} public", a.name()), &kp.public))?;
    Ok(format!("{}: public key {} ({} bytes, fingerprint sha256:{}), private key {} (0600, never share it)", a.name(), pubp.display(), kp.public.len(), fingerprint(&kp.public), keyp.display()))
}

fn box_alg_of(a: Alg) -> Result<BoxAlg> {
    match a {
        Alg::Box(b) => Ok(b), Alg::Kem(crate::pqc::KemAlg::MlKem1024) => Ok(BoxAlg::MlKem1024),
        other => bail!("encrypt/decrypt need an ml-kem-1024 or ml-kem-1024+x25519 key (got {})", other.name()),
    }
}

pub fn encrypt(key: &Path, input: &Path, out: &Path, aad: &str, alg: Option<&str>) -> Result<String> {
    let (a, pk) = key_file(key, false, alg)?;
    let b = box_alg_of(a)?;
    let sealed = pqc::box_encrypt(b, &pk, &read_in(input)?, aad.as_bytes())?;
    write_out(out, wrap(&format!("sealed-box {}", b.name()), &sealed).as_bytes())?;
    Ok(format!("encrypted {} -> {} ({}, ML-KEM-1024 + HKDF-SHA384 + AES-256-GCM)", input.display(), out.display(), b.name()))
}

pub fn decrypt(key: &Path, input: &Path, out: &Path, aad: &str, alg: Option<&str>) -> Result<String> {
    let (a, sk) = key_file(key, true, alg)?;
    box_alg_of(a)?;
    let (h, sealed) = unwrap(&read_in(input)?, &input.display().to_string())?;
    if h.first().map(|s| s.as_str()) != Some("sealed-box") { bail!("{} is not a sealed box made by unicomm pqc encrypt", input.display()); }
    let pt = pqc::box_decrypt(&sk, &sealed, aad.as_bytes())?;
    write_out(out, &pt)?;
    Ok(format!("decrypted {} -> {}", input.display(), out.display()))
}

fn sig_alg_of(a: Alg) -> Result<SigAlg> { match a { Alg::Sig(d) => Ok(d), o => bail!("sign/verify need an ml-dsa-65 or ml-dsa-87 key (got {})", o.name()) } }

pub fn sign(key: &Path, input: &Path, out: Option<&Path>, alg: Option<&str>) -> Result<String> {
    let (a, sk) = key_file(key, true, alg)?;
    let d = sig_alg_of(a)?;
    let sig = pqc::dsa_sign(d, &sk, &read_in(input)?)?;
    let out = out.map(PathBuf::from).unwrap_or_else(|| PathBuf::from(format!("{}.sig", input.display())));
    write_out(&out, wrap(&format!("signature {}", d.name()), &sig).as_bytes())?;
    Ok(format!("signed {} -> {} ({}, FIPS 204, empty context)", input.display(), out.display(), d.name()))
}

/// Ok(summary) when valid; Err when the signature does not verify (so the process exits non-zero).
pub fn verify(key: &Path, input: &Path, sig: Option<&Path>, alg: Option<&str>) -> Result<String> {
    let (a, pk) = key_file(key, false, alg)?;
    let d = sig_alg_of(a)?;
    let sigp = sig.map(PathBuf::from).unwrap_or_else(|| PathBuf::from(format!("{}.sig", input.display())));
    let (h, s) = unwrap(&read_in(&sigp)?, &sigp.display().to_string())?;
    if h.first().map(|x| x.as_str()) != Some("signature") { bail!("{} is not a signature made by unicomm pqc sign", sigp.display()); }
    if h.get(1).map(|x| x.as_str()) != Some(d.name()) { bail!("signature is {}, key is {}", h.get(1).map(|x| x.as_str()).unwrap_or("?"), d.name()); }
    if pqc::dsa_verify(d, &pk, &read_in(input)?, &s)? { Ok(format!("OK: {} signature valid ({})", input.display(), d.name())) }
    else { bail!("INVALID: {} does not match the signature (wrong file, wrong key, or modified)", input.display()) }
}
