//! ML-DSA-87 (FIPS 204, CNSA 2.0) detached signatures for release artifacts.
//! Key: $UNICOMM_HOME/signing/mldsa87.key (PKCS#8, base64, 0600) + mldsa87.pub (raw public key, base64).
//! Signed message = "unicomm-sign-v1\0" || SHA-512(file), so large files stream and the context is bound.
//! Signature file (<file>.sig): "unicomm-sig v1 ML-DSA-87\n<base64 signature>\n".
use anyhow::{anyhow, bail, Context, Result};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::signature::{KeyPair, UnparsedPublicKey};
use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_87, ML_DSA_87_SIGNING}; // stable in aws-lc-rs 1.19 (no `unstable` feature)
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const SIG_HEADER: &str = "unicomm-sig v1 ML-DSA-87";
const CONTEXT: &[u8] = b"unicomm-sign-v1\0";

pub fn signing_dir() -> PathBuf {
    std::env::var_os("UNICOMM_HOME").map(PathBuf::from).unwrap_or_else(|| {
        let h = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).unwrap_or_default();
        PathBuf::from(h).join(".unicomm")
    }).join("signing")
}
fn key_path() -> PathBuf { signing_dir().join("mldsa87.key") }
fn pub_path() -> PathBuf { signing_dir().join("mldsa87.pub") }

#[cfg(unix)]
fn write_private(p: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(p)?;
    f.write_all(data)?; Ok(())
}
#[cfg(not(unix))]
fn write_private(p: &Path, data: &[u8]) -> Result<()> { std::fs::write(p, data)?; Ok(()) }

/// Creates the signing key (refuses to overwrite). Returns the base64 public key.
pub fn keygen(force: bool) -> Result<String> {
    let (k, p) = (key_path(), pub_path());
    if k.exists() && !force { bail!("signing key already exists at {} (public key: {}; print it with `unicomm sign pubkey`). Use --force to replace it (old signatures stop verifying)", k.display(), p.display()); }
    std::fs::create_dir_all(signing_dir())?;
    if force { let _ = std::fs::remove_file(&k); }
    let kp = PqdsaKeyPair::generate(&ML_DSA_87_SIGNING).map_err(|_| anyhow!("ML-DSA-87 key generation failed"))?;
    let der = kp.private_key().as_der().map_err(|_| anyhow!("key serialization failed"))?;
    write_private(&k, B64.encode(der.as_ref()).as_bytes())?;
    let pk = B64.encode(kp.public_key().as_ref());
    std::fs::write(&p, format!("{pk}\n"))?;
    Ok(pk)
}

pub fn public_key() -> Result<String> {
    Ok(std::fs::read_to_string(pub_path()).with_context(|| format!("no signing key: run `unicomm sign keygen` (looked in {})", signing_dir().display()))?.trim().to_string())
}

fn load_key() -> Result<PqdsaKeyPair> {
    let b = std::fs::read_to_string(key_path()).with_context(|| format!("no signing key at {}: run `unicomm sign keygen`", key_path().display()))?;
    let der = B64.decode(b.trim()).context("signing key file is corrupt (not base64)")?;
    PqdsaKeyPair::from_pkcs8(&ML_DSA_87_SIGNING, &der).map_err(|_| anyhow!("signing key file is not an ML-DSA-87 PKCS#8 key"))
}

fn message(file: &Path) -> Result<Vec<u8>> {
    let mut f = std::fs::File::open(file).with_context(|| format!("cannot open {}", file.display()))?;
    let mut ctx = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA512);
    let mut buf = vec![0u8; 1 << 16];
    loop { let n = f.read(&mut buf)?; if n == 0 { break; } ctx.update(&buf[..n]); }
    let mut m = CONTEXT.to_vec(); m.extend_from_slice(ctx.finish().as_ref()); Ok(m)
}

pub fn default_sig_path(file: &Path) -> PathBuf { let mut s = file.as_os_str().to_owned(); s.push(".sig"); PathBuf::from(s) }

/// Signs file, writes the detached signature, returns its path.
pub fn sign(file: &Path, out: Option<PathBuf>) -> Result<PathBuf> {
    let kp = load_key()?;
    let mut sig = vec![0u8; ML_DSA_87_SIGNING.signature_len()];
    let n = kp.sign(&message(file)?, &mut sig).map_err(|_| anyhow!("signing failed"))?;
    let out = out.unwrap_or_else(|| default_sig_path(file));
    std::fs::write(&out, format!("{SIG_HEADER}
{}
", B64.encode(&sig[..n])))?;
    Ok(out)
}

/// pubkey: base64 string, a path to a file holding it, or None for this machine's own key.
pub fn verify(file: &Path, sig: Option<PathBuf>, pubkey: Option<String>) -> Result<()> {
    let pk_b64 = match pubkey {
        Some(p) if Path::new(&p).is_file() => std::fs::read_to_string(&p)?.trim().to_string(),
        Some(p) => p.trim().to_string(),
        None => public_key()?,
    };
    let pk = B64.decode(&pk_b64).context("public key is not base64")?;
    if pk.len() != ML_DSA_87_SIGNING.public_key_len() { bail!("public key is {} bytes; an ML-DSA-87 public key is {}", pk.len(), ML_DSA_87_SIGNING.public_key_len()); }
    let sp = sig.unwrap_or_else(|| default_sig_path(file));
    let st = std::fs::read_to_string(&sp).with_context(|| format!("no signature file {}", sp.display()))?;
    let mut lines = st.lines();
    if lines.next().map(str::trim) != Some(SIG_HEADER) { bail!("{} is not a unicomm ML-DSA-87 signature (expected header '{SIG_HEADER}')", sp.display()); }
    let sig = B64.decode(lines.next().unwrap_or("").trim()).context("signature is not base64")?;
    UnparsedPublicKey::new(&ML_DSA_87, &pk).verify(&message(file)?, &sig)
        .map_err(|_| anyhow!("SIGNATURE INVALID: {} does not match {} for this public key (tampered file, wrong key, or wrong .sig)", file.display(), sp.display()))
}
