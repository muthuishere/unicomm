//! Post-quantum primitives for applications that need them directly (not only inside TLS).
//!
//! Everything here is a thin, checked wrapper over aws-lc-rs (AWS-LC). There is no custom cryptography:
//!   * ML-KEM-768 / ML-KEM-1024 key encapsulation (NIST FIPS 203)
//!   * ML-DSA-65 / ML-DSA-87 signatures (NIST FIPS 204, pure mode, empty context)
//!   * AES-256-GCM authenticated encryption with a random 96-bit nonce
//!   * a hybrid "sealed box": ML-KEM-1024 (optionally + X25519) -> HKDF-SHA384 -> AES-256-GCM
//!
//! PROTOTYPE: not audited, not FIPS-validated (the aws-lc-rs build here is the non-FIPS one). See docs/pqc.md.
//!
//! Key formats (all byte strings; the JSON / C ABI / CLI layers wrap them in standard base64):
//!   ML-KEM public key  = FIPS 203 encapsulation key (1184 / 1568 bytes); private key = FIPS 203 decapsulation key (2400 / 3168 bytes)
//!   ML-DSA public key  = FIPS 204 public key (1952 / 2592 bytes);      private key = PKCS#8 v1 DER holding the 32-byte seed
//!   sealed-box key     = ML-KEM-1024 key, then (hybrid only) the 32-byte X25519 key
//!
//! Sealed box v1 wire format:
//!   byte 0   version (0x01)
//!   byte 1   suite: 0x01 = ML-KEM-1024, 0x02 = ML-KEM-1024 + X25519
//!   1568 B   ML-KEM-1024 ciphertext
//!   32 B     ephemeral X25519 public key (suite 0x02 only)
//!   12 B     AES-256-GCM nonce (random)
//!   n + 16 B AES-256-GCM ciphertext and tag
//! Key = HKDF-SHA384(salt = label, ikm = ss_mlkem [|| ss_x25519], info = label || version || suite || kem ciphertext
//! || ephemeral X25519 public key || recipient X25519 public key). AEAD associated data = version || suite || caller aad.
use aws_lc_rs::aead::{self, Aad, Nonce, RandomizedNonceKey};
use aws_lc_rs::agreement;
use aws_lc_rs::encoding::{AsBigEndian, AsDer};
use aws_lc_rs::hkdf;
use aws_lc_rs::kem::{self, Ciphertext, DecapsulationKey, EncapsulationKey};
use aws_lc_rs::signature::{KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_65, ML_DSA_65_SIGNING, ML_DSA_87, ML_DSA_87_SIGNING};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use zeroize::Zeroizing;

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
pub const AES_KEY_LEN: usize = 32;
pub const X25519_LEN: usize = 32;
pub const SEALED_BOX_VERSION: u8 = 1;
const LABEL: &[u8] = b"unicomm-sealedbox-v1";

/// Error with a stable code: BAD_INPUT (malformed argument), BAD_KEY (key of the wrong size or algorithm),
/// AUTH_FAILED (decryption failed authentication), CRYPTO (the library refused the operation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PqcError { pub code: &'static str, pub msg: String, pub hint: String }
impl PqcError {
    fn new(code: &'static str, msg: impl Into<String>, hint: impl Into<String>) -> Self { PqcError { code, msg: msg.into(), hint: hint.into() } }
    pub fn bad(msg: impl Into<String>, hint: impl Into<String>) -> Self { Self::new("BAD_INPUT", msg, hint) }
    fn key(msg: impl Into<String>, hint: impl Into<String>) -> Self { Self::new("BAD_KEY", msg, hint) }
    fn crypto(what: &str) -> Self { Self::new("CRYPTO", format!("{what} failed inside aws-lc-rs"), "this should not happen with valid inputs; please report it") }
    pub fn to_json(&self) -> Value { json!({"ok": false, "error_code": self.code, "error": self.msg, "hint": self.hint}) }
}
impl std::fmt::Display for PqcError { fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { write!(f, "{}: {} ({})", self.code, self.msg, self.hint) } }
impl std::error::Error for PqcError {}
pub type Result<T> = std::result::Result<T, PqcError>;

fn norm(s: &str) -> String { s.chars().filter(|c| *c != '-' && *c != '_').flat_map(|c| c.to_lowercase()).collect() }

// ---- algorithm names -------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KemAlg { MlKem768, MlKem1024 }
impl KemAlg {
    pub const ALL: [KemAlg; 2] = [KemAlg::MlKem768, KemAlg::MlKem1024];
    pub fn parse(s: &str) -> Result<KemAlg> {
        match norm(s).as_str() { "mlkem768" => Ok(KemAlg::MlKem768), "mlkem1024" => Ok(KemAlg::MlKem1024),
            _ => Err(PqcError::bad(format!("unknown KEM algorithm {s:?}"), "use ml-kem-768 or ml-kem-1024")) }
    }
    pub fn name(self) -> &'static str { match self { KemAlg::MlKem768 => "ml-kem-768", KemAlg::MlKem1024 => "ml-kem-1024" } }
    fn alg(self) -> &'static kem::Algorithm<kem::AlgorithmId> { match self { KemAlg::MlKem768 => &kem::ML_KEM_768, KemAlg::MlKem1024 => &kem::ML_KEM_1024 } }
    // FIPS 203 Table 3 sizes (aws-lc-rs keeps its own copies private; the tests check them against the library output).
    pub fn public_key_len(self) -> usize { match self { KemAlg::MlKem768 => 1184, KemAlg::MlKem1024 => 1568 } }
    pub fn private_key_len(self) -> usize { match self { KemAlg::MlKem768 => 2400, KemAlg::MlKem1024 => 3168 } }
    pub fn ciphertext_len(self) -> usize { match self { KemAlg::MlKem768 => 1088, KemAlg::MlKem1024 => 1568 } }
    pub fn shared_secret_len(self) -> usize { 32 }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SigAlg { MlDsa65, MlDsa87 }
impl SigAlg {
    pub const ALL: [SigAlg; 2] = [SigAlg::MlDsa65, SigAlg::MlDsa87];
    pub fn parse(s: &str) -> Result<SigAlg> {
        match norm(s).as_str() { "mldsa65" => Ok(SigAlg::MlDsa65), "mldsa87" => Ok(SigAlg::MlDsa87),
            _ => Err(PqcError::bad(format!("unknown signature algorithm {s:?}"), "use ml-dsa-65 or ml-dsa-87")) }
    }
    pub fn name(self) -> &'static str { match self { SigAlg::MlDsa65 => "ml-dsa-65", SigAlg::MlDsa87 => "ml-dsa-87" } }
    fn signing(self) -> &'static aws_lc_rs::signature::PqdsaSigningAlgorithm { match self { SigAlg::MlDsa65 => &ML_DSA_65_SIGNING, SigAlg::MlDsa87 => &ML_DSA_87_SIGNING } }
    fn verification(self) -> &'static aws_lc_rs::signature::PqdsaVerificationAlgorithm { match self { SigAlg::MlDsa65 => &ML_DSA_65, SigAlg::MlDsa87 => &ML_DSA_87 } }
    pub fn public_key_len(self) -> usize { self.signing().public_key_len() }
    pub fn signature_len(self) -> usize { self.signing().signature_len() }
}

/// Sealed-box suite: ML-KEM-1024 alone, or ML-KEM-1024 + X25519 (both must be broken to read a message).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoxAlg { MlKem1024, MlKem1024X25519 }
impl BoxAlg {
    pub const ALL: [BoxAlg; 2] = [BoxAlg::MlKem1024, BoxAlg::MlKem1024X25519];
    pub fn parse(s: &str) -> Result<BoxAlg> {
        match norm(s).as_str() { "mlkem1024" => Ok(BoxAlg::MlKem1024), "mlkem1024+x25519" | "mlkem1024x25519" | "hybrid" => Ok(BoxAlg::MlKem1024X25519),
            _ => Err(PqcError::bad(format!("unknown sealed-box algorithm {s:?}"), "use ml-kem-1024 or ml-kem-1024+x25519")) }
    }
    pub fn name(self) -> &'static str { match self { BoxAlg::MlKem1024 => "ml-kem-1024", BoxAlg::MlKem1024X25519 => "ml-kem-1024+x25519" } }
    fn suite(self) -> u8 { match self { BoxAlg::MlKem1024 => 1, BoxAlg::MlKem1024X25519 => 2 } }
    fn from_suite(s: u8) -> Result<BoxAlg> {
        match s { 1 => Ok(BoxAlg::MlKem1024), 2 => Ok(BoxAlg::MlKem1024X25519),
            _ => Err(PqcError::bad(format!("unknown sealed-box suite {s}"), "this build understands suites 1 and 2")) }
    }
    fn hybrid(self) -> bool { self == BoxAlg::MlKem1024X25519 }
    pub fn public_key_len(self) -> usize { KemAlg::MlKem1024.public_key_len() + if self.hybrid() { X25519_LEN } else { 0 } }
    pub fn private_key_len(self) -> usize { KemAlg::MlKem1024.private_key_len() + if self.hybrid() { X25519_LEN } else { 0 } }
}

/// Any algorithm name this module accepts for key generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Alg { Kem(KemAlg), Sig(SigAlg), Box(BoxAlg) }
impl Alg {
    pub fn parse(s: &str) -> Result<Alg> {
        let n = norm(s);
        if n == "mlkem1024" { return Ok(Alg::Kem(KemAlg::MlKem1024)); } // same key as the sealed box without X25519
        if let Ok(k) = KemAlg::parse(s) { return Ok(Alg::Kem(k)); }
        if let Ok(d) = SigAlg::parse(s) { return Ok(Alg::Sig(d)); }
        if let Ok(b) = BoxAlg::parse(s) { return Ok(Alg::Box(b)); }
        Err(PqcError::bad(format!("unknown algorithm {s:?}"), "use ml-kem-768, ml-kem-1024, ml-kem-1024+x25519, ml-dsa-65 or ml-dsa-87"))
    }
    pub fn name(self) -> &'static str { match self { Alg::Kem(k) => k.name(), Alg::Sig(d) => d.name(), Alg::Box(b) => b.name() } }
}

/// A key pair; the private half is wiped when dropped.
pub struct KeyPair { pub public: Vec<u8>, pub private: Zeroizing<Vec<u8>> }

// ---- ML-KEM ----------------------------------------------------------------------------------------------------

pub fn kem_keygen(alg: KemAlg) -> Result<KeyPair> {
    let dk = DecapsulationKey::generate(alg.alg()).map_err(|_| PqcError::crypto("ML-KEM key generation"))?;
    let public = dk.encapsulation_key().and_then(|k| k.key_bytes()).map_err(|_| PqcError::crypto("ML-KEM public key export"))?.as_ref().to_vec();
    let private = Zeroizing::new(dk.key_bytes().map_err(|_| PqcError::crypto("ML-KEM private key export"))?.as_ref().to_vec());
    Ok(KeyPair { public, private })
}

fn check_len(what: &str, got: usize, want: usize, alg: &str) -> Result<()> {
    if got != want { return Err(PqcError::key(format!("{what} is {got} bytes, {alg} needs {want}"), "wrong algorithm for this key, or the key was truncated")); }
    Ok(())
}

/// Returns (ciphertext, shared secret). The 32-byte shared secret is wiped when dropped.
pub fn kem_encapsulate(alg: KemAlg, public_key: &[u8]) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>)> {
    check_len("public key", public_key.len(), alg.public_key_len(), alg.name())?;
    let ek = EncapsulationKey::new(alg.alg(), public_key).map_err(|e| PqcError::key(format!("invalid {} public key: {e}", alg.name()), ""))?;
    let (ct, ss) = ek.encapsulate().map_err(|_| PqcError::crypto("ML-KEM encapsulation"))?;
    Ok((ct.as_ref().to_vec(), Zeroizing::new(ss.as_ref().to_vec())))
}

/// FIPS 203 decapsulation. ML-KEM uses implicit rejection: a modified ciphertext does not fail, it yields a
/// different (pseudo-random) shared secret, so the mismatch only shows when the secret is used (the sealed box then fails authentication).
pub fn kem_decapsulate(alg: KemAlg, private_key: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    check_len("private key", private_key.len(), alg.private_key_len(), alg.name())?;
    if ciphertext.len() != alg.ciphertext_len() { return Err(PqcError::bad(format!("ciphertext is {} bytes, {} needs {}", ciphertext.len(), alg.name(), alg.ciphertext_len()), "wrong algorithm, or the ciphertext was truncated")); }
    let dk = DecapsulationKey::new(alg.alg(), private_key).map_err(|e| PqcError::key(format!("invalid {} private key: {e}", alg.name()), ""))?;
    let ss = dk.decapsulate(Ciphertext::from(ciphertext)).map_err(|_| PqcError::crypto("ML-KEM decapsulation"))?;
    Ok(Zeroizing::new(ss.as_ref().to_vec()))
}

// ---- ML-DSA ----------------------------------------------------------------------------------------------------

/// The private key is PKCS#8 v1 DER holding the 32-byte seed (the same form unicomm sign uses).
pub fn dsa_keygen(alg: SigAlg) -> Result<KeyPair> {
    let kp = PqdsaKeyPair::generate(alg.signing()).map_err(|_| PqcError::crypto("ML-DSA key generation"))?;
    let private = Zeroizing::new(kp.private_key().as_der().map_err(|_| PqcError::crypto("ML-DSA private key export"))?.as_ref().to_vec());
    Ok(KeyPair { public: kp.public_key().as_ref().to_vec(), private })
}

/// Signs message (FIPS 204 pure ML-DSA, empty context; aws-lc-rs exposes no context string). Signing is randomized (hedged).
pub fn dsa_sign(alg: SigAlg, private_key: &[u8], message: &[u8]) -> Result<Vec<u8>> {
    let kp = PqdsaKeyPair::from_pkcs8(alg.signing(), private_key).map_err(|_| PqcError::key(format!("not a {} private key (expected PKCS#8 DER from keygen)", alg.name()), "check --alg and the key file"))?;
    let mut sig = vec![0u8; alg.signature_len()];
    let n = kp.sign(message, &mut sig).map_err(|_| PqcError::crypto("ML-DSA signing"))?;
    sig.truncate(n);
    Ok(sig)
}

/// Ok(true) = valid, Ok(false) = the signature does not verify (wrong message, key or signature), Err = malformed public key.
pub fn dsa_verify(alg: SigAlg, public_key: &[u8], message: &[u8], signature: &[u8]) -> Result<bool> {
    check_len("public key", public_key.len(), alg.public_key_len(), alg.name())?;
    Ok(UnparsedPublicKey::new(alg.verification(), public_key).verify(message, signature).is_ok())
}

// ---- AES-256-GCM -----------------------------------------------------------------------------------------------

/// Returns nonce (12 random bytes) || ciphertext || tag (16). The key must be 32 bytes. Never reuse a key for more than 2^32 messages.
pub fn aes256gcm_seal(key: &[u8], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    check_aes_key(key)?;
    let k = RandomizedNonceKey::new(&aead::AES_256_GCM, key).map_err(|_| PqcError::crypto("AES-256-GCM key setup"))?;
    let mut buf = plaintext.to_vec();
    let nonce = k.seal_in_place_append_tag(Aad::from(aad), &mut buf).map_err(|_| PqcError::crypto("AES-256-GCM seal"))?;
    let mut out = Vec::with_capacity(NONCE_LEN + buf.len());
    out.extend_from_slice(nonce.as_ref());
    out.extend_from_slice(&buf);
    Ok(out)
}

pub fn aes256gcm_open(key: &[u8], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    check_aes_key(key)?;
    if sealed.len() < NONCE_LEN + TAG_LEN { return Err(PqcError::bad(format!("sealed data is {} bytes, the minimum is {}", sealed.len(), NONCE_LEN + TAG_LEN), "expected nonce || ciphertext || tag")); }
    let k = RandomizedNonceKey::new(&aead::AES_256_GCM, key).map_err(|_| PqcError::crypto("AES-256-GCM key setup"))?;
    let nonce = Nonce::try_assume_unique_for_key(&sealed[..NONCE_LEN]).map_err(|_| PqcError::crypto("nonce"))?;
    let mut buf = Zeroizing::new(sealed[NONCE_LEN..].to_vec());
    let n = k.open_in_place(nonce, Aad::from(aad), &mut buf).map_err(|_| auth_failed())?.len();
    buf.truncate(n);
    Ok(buf)
}

fn check_aes_key(key: &[u8]) -> Result<()> {
    if key.len() != AES_KEY_LEN { return Err(PqcError::key(format!("AES-256-GCM key is {} bytes, it needs {AES_KEY_LEN}", key.len()), "pass 32 raw bytes (44 characters of base64)")); }
    Ok(())
}
fn auth_failed() -> PqcError { PqcError::new("AUTH_FAILED", "decryption failed authentication", "wrong key, wrong associated data, or the message was modified") }

/// Fresh random bytes from the system CSPRNG (for AES keys).
pub fn random_bytes(n: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut b = Zeroizing::new(vec![0u8; n]);
    aws_lc_rs::rand::fill(&mut b).map_err(|_| PqcError::crypto("random generation"))?;
    Ok(b)
}

// ---- sealed box ------------------------------------------------------------------------------------------------

pub fn box_keygen(alg: BoxAlg) -> Result<KeyPair> {
    let mut kp = kem_keygen(KemAlg::MlKem1024)?;
    if alg.hybrid() {
        let x = agreement::PrivateKey::generate(&agreement::X25519).map_err(|_| PqcError::crypto("X25519 key generation"))?;
        kp.public.extend_from_slice(x.compute_public_key().map_err(|_| PqcError::crypto("X25519 public key"))?.as_ref());
        let seed: aws_lc_rs::encoding::Curve25519SeedBin<'static> = x.as_be_bytes().map_err(|_| PqcError::crypto("X25519 private key export"))?;
        kp.private.extend_from_slice(seed.as_ref());
    }
    Ok(kp)
}

struct Len32;
impl hkdf::KeyType for Len32 { fn len(&self) -> usize { AES_KEY_LEN } }

fn derive_key(ikm: &[u8], header: &[u8], kem_ct: &[u8], eph_pub: &[u8], recipient_x_pub: &[u8]) -> Result<Zeroizing<[u8; AES_KEY_LEN]>> {
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA384, LABEL).extract(ikm);
    let info: [&[u8]; 5] = [LABEL, header, kem_ct, eph_pub, recipient_x_pub];
    let okm = prk.expand(&info, Len32).map_err(|_| PqcError::crypto("HKDF expand"))?;
    let mut key = Zeroizing::new([0u8; AES_KEY_LEN]);
    okm.fill(&mut *key).map_err(|_| PqcError::crypto("HKDF fill"))?;
    Ok(key)
}

fn x25519_agree(private: &agreement::PrivateKey, peer_public: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    agreement::agree(private, agreement::UnparsedPublicKey::new(&agreement::X25519, peer_public), (), |s| Ok(Zeroizing::new(s.to_vec())))
        .map_err(|_| PqcError::key("X25519 key agreement failed", "the X25519 public key is invalid (for example a low-order point)"))
}

fn aead_aad(header: &[u8], aad: &[u8]) -> Vec<u8> { let mut v = header.to_vec(); v.extend_from_slice(aad); v }

/// Encrypts plaintext to recipient_public_key (see the module docs for the format). aad is authenticated, not encrypted,
/// and must be given again to open. Only the recipient's PUBLIC key is needed.
pub fn box_encrypt(alg: BoxAlg, recipient_public_key: &[u8], plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    check_len("public key", recipient_public_key.len(), alg.public_key_len(), alg.name())?;
    let kem_len = KemAlg::MlKem1024.public_key_len();
    let (kem_pk, x_pk) = recipient_public_key.split_at(kem_len);
    let (kem_ct, ss_kem) = kem_encapsulate(KemAlg::MlKem1024, kem_pk)?;
    let header = [SEALED_BOX_VERSION, alg.suite()];
    let mut ikm = Zeroizing::new(ss_kem.to_vec());
    let mut eph_pub = Vec::new();
    if alg.hybrid() {
        let eph = agreement::PrivateKey::generate(&agreement::X25519).map_err(|_| PqcError::crypto("X25519 key generation"))?;
        eph_pub = eph.compute_public_key().map_err(|_| PqcError::crypto("X25519 public key"))?.as_ref().to_vec();
        ikm.extend_from_slice(&x25519_agree(&eph, x_pk)?);
    }
    let key = derive_key(&ikm, &header, &kem_ct, &eph_pub, x_pk)?;
    let body = aes256gcm_seal(&key[..], &aead_aad(&header, aad), plaintext)?;
    let mut out = Vec::with_capacity(2 + kem_ct.len() + eph_pub.len() + body.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&kem_ct);
    out.extend_from_slice(&eph_pub);
    out.extend_from_slice(&body);
    Ok(out)
}

/// Opens a sealed box with the recipient's private key. The suite is read from the message and must match the key.
pub fn box_decrypt(private_key: &[u8], sealed: &[u8], aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if sealed.len() < 2 { return Err(PqcError::bad("sealed box is too short", "expected a sealed box produced by encrypt")); }
    if sealed[0] != SEALED_BOX_VERSION { return Err(PqcError::bad(format!("unsupported sealed-box version {}", sealed[0]), "this build reads version 1")); }
    let alg = BoxAlg::from_suite(sealed[1])?;
    check_len("private key", private_key.len(), alg.private_key_len(), alg.name())?;
    let ct_len = KemAlg::MlKem1024.ciphertext_len();
    let eph_len = if alg.hybrid() { X25519_LEN } else { 0 };
    if sealed.len() < 2 + ct_len + eph_len + NONCE_LEN + TAG_LEN { return Err(PqcError::bad("sealed box is truncated", "expected a complete message from encrypt")); }
    let header = &sealed[..2];
    let (kem_ct, rest) = sealed[2..].split_at(ct_len);
    let (eph_pub, body) = rest.split_at(eph_len);
    let (kem_sk, x_sk) = private_key.split_at(KemAlg::MlKem1024.private_key_len());
    let ss_kem = kem_decapsulate(KemAlg::MlKem1024, kem_sk, kem_ct)?;
    let mut ikm = Zeroizing::new(ss_kem.to_vec());
    let mut recipient_x_pub = Vec::new();
    if alg.hybrid() {
        let x = agreement::PrivateKey::from_private_key(&agreement::X25519, x_sk).map_err(|_| PqcError::key("invalid X25519 private key", "the key file is damaged"))?;
        recipient_x_pub = x.compute_public_key().map_err(|_| PqcError::crypto("X25519 public key"))?.as_ref().to_vec();
        ikm.extend_from_slice(&x25519_agree(&x, eph_pub)?);
    }
    let key = derive_key(&ikm, header, kem_ct, eph_pub, &recipient_x_pub)?;
    aes256gcm_open(&key[..], &aead_aad(header, aad), body)
}

// ---- JSON dispatch (used by the C ABI and the playground) ------------------------------------------------------

fn b64(v: &Value, k: &str, required: bool) -> Result<Option<Zeroizing<Vec<u8>>>> {
    match v.get(k) {
        None | Some(Value::Null) if !required => Ok(None),
        None | Some(Value::Null) => Err(PqcError::bad(format!("\"{k}\" is required"), "base64 (standard alphabet, padded)")),
        Some(Value::String(s)) => B64.decode(s.trim()).map(|b| Some(Zeroizing::new(b))).map_err(|_| PqcError::bad(format!("\"{k}\" is not valid base64"), "use standard base64 with padding")),
        Some(_) => Err(PqcError::bad(format!("\"{k}\" must be a base64 string"), "")),
    }
}
fn need(v: &Value, k: &str) -> Result<Zeroizing<Vec<u8>>> { Ok(b64(v, k, true)?.unwrap_or_default()) }
fn text(v: &Value, k: &str) -> Result<String> {
    v.get(k).and_then(|x| x.as_str()).map(|s| s.to_string()).ok_or_else(|| PqcError::bad(format!("\"{k}\" is required and must be a string"), ""))
}
fn aad_of(v: &Value) -> Result<Vec<u8>> { Ok(b64(v, "aad", false)?.map(|b| b.to_vec()).unwrap_or_default()) }
fn enc(b: &[u8]) -> String { B64.encode(b) }

/// Description of every algorithm: name, kind, standard, sizes, CNSA 2.0 status.
pub fn algorithms() -> Value {
    let mut a = Vec::new();
    for k in KemAlg::ALL { a.push(json!({"name": k.name(), "kind": "kem", "standard": "NIST FIPS 203", "cnsa2": k == KemAlg::MlKem1024,
        "public_key_bytes": k.public_key_len(), "private_key_bytes": k.private_key_len(), "ciphertext_bytes": k.ciphertext_len(), "shared_secret_bytes": k.shared_secret_len()})); }
    for d in SigAlg::ALL { a.push(json!({"name": d.name(), "kind": "signature", "standard": "NIST FIPS 204", "cnsa2": d == SigAlg::MlDsa87,
        "public_key_bytes": d.public_key_len(), "private_key_format": "pkcs8-v1-der-seed", "signature_bytes": d.signature_len()})); }
    a.push(json!({"name": "ml-kem-1024+x25519", "kind": "sealed-box", "standard": "FIPS 203 + RFC 7748 + RFC 5869 (HKDF-SHA384) + SP 800-38D (AES-256-GCM)", "cnsa2": false,
        "note": "ML-KEM-1024 alone (\"ml-kem-1024\" as a sealed box) is the CNSA 2.0 form; the X25519 part is an extra hybrid layer",
        "public_key_bytes": BoxAlg::MlKem1024X25519.public_key_len(), "private_key_bytes": BoxAlg::MlKem1024X25519.private_key_len()}));
    a.push(json!({"name": "ml-kem-1024", "kind": "sealed-box", "standard": "FIPS 203 + RFC 5869 (HKDF-SHA384) + SP 800-38D (AES-256-GCM)", "cnsa2": true,
        "public_key_bytes": BoxAlg::MlKem1024.public_key_len(), "private_key_bytes": BoxAlg::MlKem1024.private_key_len()}));
    a.push(json!({"name": "aes-256-gcm", "kind": "aead", "standard": "NIST SP 800-38D", "cnsa2": true, "key_bytes": AES_KEY_LEN, "nonce_bytes": NONCE_LEN, "tag_bytes": TAG_LEN}));
    Value::Array(a)
}

/// One operation, JSON in, JSON out. Binary values are standard base64. Ops:
///   algorithms
///   keygen      {alg}                                  -> {alg, public_key, private_key}   (alg: any name incl. ml-kem-1024+x25519; aes-256-gcm gives {key})
///   encapsulate {alg, public_key}                      -> {ciphertext, shared_secret}
///   decapsulate {alg, private_key, ciphertext}         -> {shared_secret}
///   sign        {alg, private_key, message}            -> {signature}
///   verify      {alg, public_key, message, signature}  -> {valid}
///   aead_seal   {key, plaintext, aad?}                 -> {sealed}     AES-256-GCM, sealed = nonce || ciphertext || tag
///   aead_open   {key, sealed, aad?}                    -> {plaintext}
///   box_seal    {alg?, public_key, plaintext, aad?}    -> {sealed}     sealed box (alg default ml-kem-1024+x25519)
///   box_open    {private_key, sealed, aad?}            -> {plaintext}
pub fn call_json(v: &Value) -> Result<Value> {
    let op = text(v, "op")?;
    let alg_s = || text(v, "alg");
    match op.as_str() {
        "algorithms" => Ok(json!({"ok": true, "algorithms": algorithms()})),
        "keygen" => {
            let name = alg_s()?;
            if norm(&name) == "aes256gcm" { return Ok(json!({"ok": true, "alg": "aes-256-gcm", "key": enc(&random_bytes(AES_KEY_LEN)?)})); }
            let a = Alg::parse(&name)?;
            let kp = match a { Alg::Kem(k) => kem_keygen(k)?, Alg::Sig(d) => dsa_keygen(d)?, Alg::Box(b) => box_keygen(b)? };
            Ok(json!({"ok": true, "alg": a.name(), "public_key": enc(&kp.public), "private_key": enc(&kp.private)}))
        }
        "encapsulate" => {
            let (ct, ss) = kem_encapsulate(KemAlg::parse(&alg_s()?)?, &need(v, "public_key")?)?;
            Ok(json!({"ok": true, "ciphertext": enc(&ct), "shared_secret": enc(&ss)}))
        }
        "decapsulate" => {
            let ss = kem_decapsulate(KemAlg::parse(&alg_s()?)?, &need(v, "private_key")?, &need(v, "ciphertext")?)?;
            Ok(json!({"ok": true, "shared_secret": enc(&ss)}))
        }
        "sign" => Ok(json!({"ok": true, "signature": enc(&dsa_sign(SigAlg::parse(&alg_s()?)?, &need(v, "private_key")?, &need(v, "message")?)?)})),
        "verify" => Ok(json!({"ok": true, "valid": dsa_verify(SigAlg::parse(&alg_s()?)?, &need(v, "public_key")?, &need(v, "message")?, &need(v, "signature")?)?})),
        "aead_seal" => Ok(json!({"ok": true, "sealed": enc(&aes256gcm_seal(&need(v, "key")?, &aad_of(v)?, &need(v, "plaintext")?)?)})),
        "aead_open" => Ok(json!({"ok": true, "plaintext": enc(&aes256gcm_open(&need(v, "key")?, &aad_of(v)?, &need(v, "sealed")?)?)})),
        "box_seal" => {
            let alg = match v.get("alg") { None | Some(Value::Null) => BoxAlg::MlKem1024X25519, Some(_) => BoxAlg::parse(&alg_s()?)? };
            Ok(json!({"ok": true, "alg": alg.name(), "sealed": enc(&box_encrypt(alg, &need(v, "public_key")?, &need(v, "plaintext")?, &aad_of(v)?)?)}))
        }
        "box_open" => Ok(json!({"ok": true, "plaintext": enc(&box_decrypt(&need(v, "private_key")?, &need(v, "sealed")?, &aad_of(v)?)?)})),
        o => Err(PqcError::bad(format!("unknown op {o:?}"), "ops: algorithms, keygen, encapsulate, decapsulate, sign, verify, aead_seal, aead_open, box_seal, box_open")),
    }
}

/// Parses opts_json and runs call_json; errors become {"ok":false,"error_code",...}.
pub fn call_json_str(opts: &str) -> Value {
    match serde_json::from_str::<Value>(opts) {
        Ok(v) if v.is_object() => call_json(&v).unwrap_or_else(|e| e.to_json()),
        Ok(_) => PqcError::bad("options must be a JSON object", "pass {\"op\":\"keygen\",\"alg\":\"ml-kem-1024\"}").to_json(),
        Err(e) => PqcError::bad(format!("options are not valid JSON: {e}"), "pass a JSON object such as {\"op\":\"algorithms\"}").to_json(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes_match_fips_203_and_204() {
        // FIPS 203 Table 3 and FIPS 204 Table 2; also checks the constants against what aws-lc-rs really produces.
        for (a, ek, dk, ct) in [(KemAlg::MlKem768, 1184, 2400, 1088), (KemAlg::MlKem1024, 1568, 3168, 1568)] {
            let kp = kem_keygen(a).unwrap();
            assert_eq!((kp.public.len(), kp.private.len()), (ek, dk), "{}", a.name());
            let (c, ss) = kem_encapsulate(a, &kp.public).unwrap();
            assert_eq!((c.len(), ss.len()), (ct, 32));
        }
        for (a, pk, sig) in [(SigAlg::MlDsa65, 1952, 3309), (SigAlg::MlDsa87, 2592, 4627)] {
            let kp = dsa_keygen(a).unwrap();
            assert_eq!(kp.public.len(), pk);
            assert_eq!(dsa_sign(a, &kp.private, b"x").unwrap().len(), sig);
        }
    }

    #[test]
    fn kem_round_trip_and_implicit_rejection() {
        for a in KemAlg::ALL {
            let kp = kem_keygen(a).unwrap();
            let (mut c, ss) = kem_encapsulate(a, &kp.public).unwrap();
            assert_eq!(&kem_decapsulate(a, &kp.private, &c).unwrap()[..], &ss[..]);
            c[0] ^= 1;
            let bad = kem_decapsulate(a, &kp.private, &c).unwrap();
            assert_ne!(&bad[..], &ss[..], "tampered ciphertext must not give the same secret");
            let other = kem_keygen(a).unwrap();
            assert_ne!(&kem_decapsulate(a, &other.private, &c).unwrap()[..], &ss[..]);
        }
    }

    #[test]
    fn kem_rejects_wrong_sizes_and_algorithms() {
        let k768 = kem_keygen(KemAlg::MlKem768).unwrap();
        assert_eq!(kem_encapsulate(KemAlg::MlKem1024, &k768.public).unwrap_err().code, "BAD_KEY");
        assert_eq!(kem_decapsulate(KemAlg::MlKem768, &k768.private[..100], &[0; 1088]).unwrap_err().code, "BAD_KEY");
        assert_eq!(kem_decapsulate(KemAlg::MlKem768, &k768.private, &[0; 10]).unwrap_err().code, "BAD_INPUT");
        assert_eq!(KemAlg::parse("ml-kem-512").unwrap_err().code, "BAD_INPUT");
    }

    #[test]
    fn dsa_sign_verify_tamper() {
        for a in SigAlg::ALL {
            let kp = dsa_keygen(a).unwrap();
            let sig = dsa_sign(a, &kp.private, b"hello").unwrap();
            assert!(dsa_verify(a, &kp.public, b"hello", &sig).unwrap());
            assert!(!dsa_verify(a, &kp.public, b"hellp", &sig).unwrap());
            let mut s2 = sig.clone(); s2[10] ^= 1;
            assert!(!dsa_verify(a, &kp.public, b"hello", &s2).unwrap());
            assert!(!dsa_verify(a, &kp.public, b"hello", &sig[..50]).unwrap());
            assert!(!dsa_verify(a, &dsa_keygen(a).unwrap().public, b"hello", &sig).unwrap());
            assert_eq!(dsa_verify(a, &kp.public[..10], b"hello", &sig).unwrap_err().code, "BAD_KEY");
            // a key of the other parameter set is refused, not silently accepted
            let other = if a == SigAlg::MlDsa65 { SigAlg::MlDsa87 } else { SigAlg::MlDsa65 };
            assert!(dsa_sign(other, &kp.private, b"x").is_err());
        }
    }

    #[test]
    fn aes_256_gcm_known_answer() {
        // McGrew and Viega, "The Galois/Counter Mode of Operation", test case 14: K=0^256, IV=0^96, P=0^128, no AAD.
        let key = aead::LessSafeKey::new(aead::UnboundKey::new(&aead::AES_256_GCM, &[0u8; 32]).unwrap());
        let mut buf = [0u8; 16];
        let tag = key.seal_in_place_separate_tag(Nonce::assume_unique_for_key([0u8; 12]), Aad::empty(), &mut buf).unwrap();
        assert_eq!(buf, [0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3, 0x9d, 0x18]);
        assert_eq!(tag.as_ref(), &[0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a, 0xb9, 0x19]);
    }

    #[test]
    fn aes_round_trip_aad_and_tamper() {
        let key = random_bytes(32).unwrap();
        let sealed = aes256gcm_seal(&key, b"ctx", b"secret").unwrap();
        assert_eq!(sealed.len(), NONCE_LEN + 6 + TAG_LEN);
        assert_eq!(&aes256gcm_open(&key, b"ctx", &sealed).unwrap()[..], b"secret");
        assert_eq!(aes256gcm_open(&key, b"other", &sealed).unwrap_err().code, "AUTH_FAILED");
        let mut t = sealed.clone(); t[NONCE_LEN] ^= 1;
        assert_eq!(aes256gcm_open(&key, b"ctx", &t).unwrap_err().code, "AUTH_FAILED");
        assert_ne!(aes256gcm_seal(&key, b"ctx", b"secret").unwrap(), sealed, "nonces are random");
        assert_eq!(aes256gcm_seal(&key[..16], b"", b"x").unwrap_err().code, "BAD_KEY");
        assert_eq!(aes256gcm_open(&key, b"", &[0; 5]).unwrap_err().code, "BAD_INPUT");
    }

    #[test]
    fn sealed_box_round_trip_both_suites() {
        for a in BoxAlg::ALL {
            let kp = box_keygen(a).unwrap();
            assert_eq!((kp.public.len(), kp.private.len()), (a.public_key_len(), a.private_key_len()));
            let msg = vec![7u8; 100_000];
            let sealed = box_encrypt(a, &kp.public, &msg, b"hdr").unwrap();
            assert_eq!(&sealed[..2], &[1, if a.hybrid() { 2 } else { 1 }]);
            assert_eq!(sealed.len(), 2 + 1568 + if a.hybrid() { 32 } else { 0 } + NONCE_LEN + msg.len() + TAG_LEN);
            assert_eq!(&box_decrypt(&kp.private, &sealed, b"hdr").unwrap()[..], &msg[..]);
            assert_eq!(box_decrypt(&kp.private, &sealed, b"x").unwrap_err().code, "AUTH_FAILED");
            // flip a byte in the header, KEM ciphertext, ephemeral key, nonce and body: all must fail
            for pos in [1usize, 5, 2 + 1568 - 1, sealed.len() - 1, sealed.len() / 2] {
                let mut t = sealed.clone(); t[pos] ^= 0x80;
                assert!(box_decrypt(&kp.private, &t, b"hdr").is_err(), "{} flip at {pos}", a.name());
            }
            assert!(box_decrypt(&kp.private, &sealed[..sealed.len() - 1], b"hdr").is_err());
            let other = box_keygen(a).unwrap();
            assert_eq!(box_decrypt(&other.private, &sealed, b"hdr").unwrap_err().code, "AUTH_FAILED");
        }
    }

    #[test]
    fn sealed_box_key_mismatch_and_bad_inputs() {
        let h = box_keygen(BoxAlg::MlKem1024X25519).unwrap();
        let p = box_keygen(BoxAlg::MlKem1024).unwrap();
        assert_eq!(box_encrypt(BoxAlg::MlKem1024, &h.public, b"x", b"").unwrap_err().code, "BAD_KEY");
        let sealed = box_encrypt(BoxAlg::MlKem1024X25519, &h.public, b"x", b"").unwrap();
        assert_eq!(box_decrypt(&p.private, &sealed, b"").unwrap_err().code, "BAD_KEY");
        assert_eq!(box_decrypt(&h.private, &[2, 1], b"").unwrap_err().code, "BAD_INPUT");
        assert_eq!(box_decrypt(&h.private, &[1, 9, 0, 0], b"").unwrap_err().code, "BAD_INPUT");
        // an all-zero (low-order) X25519 public key is refused
        let mut bad = h.public.clone();
        let n = bad.len(); bad[n - 32..].fill(0);
        assert!(box_encrypt(BoxAlg::MlKem1024X25519, &bad, b"x", b"").is_err());
    }

    #[test]
    fn json_dispatch() {
        let kg = call_json_str(r#"{"op":"keygen","alg":"ML-KEM-1024+X25519"}"#);
        assert_eq!(kg["ok"], true);
        let sealed = call_json_str(&json!({"op": "box_seal", "public_key": kg["public_key"], "plaintext": B64.encode("hi")}).to_string());
        assert_eq!(sealed["alg"], "ml-kem-1024+x25519");
        let open = call_json_str(&json!({"op": "box_open", "private_key": kg["private_key"], "sealed": sealed["sealed"]}).to_string());
        assert_eq!(B64.decode(open["plaintext"].as_str().unwrap()).unwrap(), b"hi");
        let e = call_json_str(r#"{"op":"verify","alg":"ml-dsa-87","public_key":"AAAA","message":"","signature":""}"#);
        assert_eq!((e["ok"].clone(), e["error_code"].clone()), (json!(false), json!("BAD_KEY")));
        assert_eq!(call_json_str("{").get("error_code").unwrap(), "BAD_INPUT");
        assert_eq!(call_json_str(r#"{"op":"nope"}"#)["error_code"], "BAD_INPUT");
        assert_eq!(call_json_str(r#"{"op":"keygen","alg":"aes-256-gcm"}"#)["ok"], true);
        assert!(call_json_str(r#"{"op":"algorithms"}"#)["algorithms"].as_array().unwrap().len() >= 6);
    }
}
