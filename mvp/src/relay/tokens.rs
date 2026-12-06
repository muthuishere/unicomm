//! Tunnel-mode name registry: a JSON file {"<name>": {"sha256": "<hex of sha256(token)>", "created": <unix secs>}}.
//! No database. The relay re-reads the file when it changes (stat at most once a second), so the admin CLI
//! (`unicomm-relay tokens add|list|revoke|rotate`) needs no signal and a revoke reaches live sessions within seconds.
//! Only a hash is stored; the token itself is shown once, at add/rotate.
use anyhow::{anyhow, bail, Context, Result};
use aws_lc_rs::{constant_time::verify_slices_are_equal, digest, rand};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicU64, Ordering::Relaxed},
        RwLock,
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};

/// Names nobody may register: they are or may become infrastructure hosts.
pub const RESERVED: &[&str] = &["www", "admin", "api", "app", "tunnel", "tunnels", "connect", "relay", "up", "metrics", "status", "mail", "smtp", "ftp", "ns1", "ns2", "root", "dashboard", "login", "auth", "static", "cdn", "unitunnel", "unicomm"];

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub sha256: [u8; 32],
    pub created: u64,
}

pub type Table = BTreeMap<String, Entry>;

pub fn hash(token: &str) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, token.as_bytes());
    let mut o = [0u8; 32];
    o.copy_from_slice(d.as_ref());
    o
}

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn unhex(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 { return None; }
    let mut o = [0u8; 32];
    for (i, c) in s.as_bytes().chunks(2).enumerate() { o[i] = u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()?; }
    Some(o)
}

pub fn parse(text: &str) -> Result<Table> {
    let v: serde_json::Value = serde_json::from_str(text).context("tokens file is not JSON")?;
    let o = v.as_object().ok_or_else(|| anyhow!("tokens file must be a JSON object {{name: {{sha256, created}}}}"))?;
    let mut t = Table::new();
    for (name, e) in o {
        let h = e.get("sha256").and_then(|x| x.as_str()).and_then(unhex).ok_or_else(|| anyhow!("entry {name:?}: sha256 must be 64 hex chars"))?;
        t.insert(name.to_ascii_lowercase(), Entry { sha256: h, created: e.get("created").and_then(|c| c.as_u64()).unwrap_or(0) });
    }
    Ok(t)
}

pub fn render(t: &Table) -> String {
    let m: serde_json::Map<String, serde_json::Value> = t.iter().map(|(k, e)| (k.clone(), serde_json::json!({"sha256": hex(&e.sha256), "created": e.created}))).collect();
    serde_json::to_string_pretty(&serde_json::Value::Object(m)).unwrap() + "\n"
}

pub fn load(path: &Path) -> Result<Table> {
    match std::fs::read_to_string(path) {
        Ok(t) if t.trim().is_empty() => Ok(Table::new()),
        Ok(t) => parse(&t).with_context(|| format!("{}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Table::new()),
        Err(e) => Err(e).with_context(|| format!("cannot read {}", path.display())),
    }
}

/// temp file in the same directory, then rename: a reader never sees half a file. Mode 0600.
pub fn save(path: &Path, t: &Table) -> Result<()> {
    static N: AtomicU64 = AtomicU64::new(0);
    let tmp = path.with_extension(format!("tmp{}-{}", std::process::id(), N.fetch_add(1, Relaxed)));
    {
        use std::io::Write;
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
        let mut f = o.open(&tmp).with_context(|| format!("cannot write {}", tmp.display()))?;
        f.write_all(render(t).as_bytes())?;
        f.sync_all()?;
    }
    std::fs::rename(&tmp, path).with_context(|| format!("cannot replace {}", path.display()))
}

/// A name must be a DNS label we are willing to hand out.
pub fn check_new_name(name: &str) -> Result<()> {
    if !super::shop::valid_name(name) { bail!("name {name:?}: lowercase letters, digits and hyphen, 1 to 63 characters"); }
    if name.len() < 3 { bail!("name {name:?} is too short (minimum 3 characters)"); }
    if name.starts_with('-') || name.ends_with('-') { bail!("name {name:?} may not start or end with a hyphen"); }
    if name.contains("--") { bail!("name {name:?} may not contain '--' (punycode / lookalike labels)"); }
    if RESERVED.contains(&name) { bail!("name {name:?} is reserved"); }
    Ok(())
}

pub fn new_token() -> Result<String> {
    let mut b = [0u8; 32];
    rand::fill(&mut b).map_err(|_| anyhow!("no randomness"))?;
    Ok(format!("ut_{}", URL_SAFE_NO_PAD.encode(b)))
}

fn now_secs() -> u64 { SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) }

/// Admin operations used by the CLI. add refuses an existing or reserved name; the returned token is the only copy.
pub fn add(path: &Path, name: &str) -> Result<String> {
    let name = name.to_ascii_lowercase();
    check_new_name(&name)?;
    let mut t = load(path)?;
    if t.contains_key(&name) { bail!("name {name:?} already exists (use rotate to replace its token, revoke to free it)"); }
    let tok = new_token()?;
    t.insert(name, Entry { sha256: hash(&tok), created: now_secs() });
    save(path, &t)?;
    Ok(tok)
}
pub fn rotate(path: &Path, name: &str) -> Result<String> {
    let name = name.to_ascii_lowercase();
    let mut t = load(path)?;
    let e = t.get_mut(&name).ok_or_else(|| anyhow!("no such name {name:?}"))?;
    let tok = new_token()?;
    *e = Entry { sha256: hash(&tok), created: now_secs() };
    save(path, &t)?;
    Ok(tok)
}
pub fn revoke(path: &Path, name: &str) -> Result<()> {
    let name = name.to_ascii_lowercase();
    let mut t = load(path)?;
    if t.remove(&name).is_none() { bail!("no such name {name:?}"); }
    save(path, &t)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Check { Ok, UnknownName, BadToken }

/// The live registry. Cheap on the request path: one atomic compare, a stat at most once a second, a read lock.
pub struct TokenStore {
    path: PathBuf,
    table: RwLock<Table>,
    sig: RwLock<Option<(SystemTime, u64, u64)>>,
    born: Instant,
    last_ms: AtomicU64,
    min_interval_ms: u64,
}

impl TokenStore {
    pub fn open(path: impl Into<PathBuf>) -> Result<TokenStore> { Self::open_with(path, 1000) }
    pub fn open_with(path: impl Into<PathBuf>, min_interval_ms: u64) -> Result<TokenStore> {
        let path = path.into();
        let table = load(&path)?;
        let s = TokenStore { sig: RwLock::new(Self::sig_of(&path)), path, table: RwLock::new(table), born: Instant::now(), last_ms: AtomicU64::new(0), min_interval_ms };
        Ok(s)
    }
    fn sig_of(p: &Path) -> Option<(SystemTime, u64, u64)> {
        let m = std::fs::metadata(p).ok()?;
        #[cfg(unix)]
        let ino = std::os::unix::fs::MetadataExt::ino(&m);
        #[cfg(not(unix))]
        let ino = 0;
        Some((m.modified().ok()?, m.len(), ino))
    }
    /// Re-read the file if it changed. A file that does not parse keeps the old table (and says so on stderr).
    fn refresh(&self) {
        let now = self.born.elapsed().as_millis() as u64 + 1;
        let last = self.last_ms.load(Relaxed);
        if last != 0 && now.saturating_sub(last) < self.min_interval_ms { return; }
        if self.last_ms.compare_exchange(last, now, Relaxed, Relaxed).is_err() { return; }
        let s = Self::sig_of(&self.path);
        if s == *self.sig.read().unwrap() { return; }
        match load(&self.path) {
            Ok(t) => {
                super::shop::log("tokens_reloaded", serde_json::json!({"names": t.len()}));
                *self.table.write().unwrap() = t;
                *self.sig.write().unwrap() = s;
            }
            Err(e) => {
                eprintln!("[relay] tokens file not reloaded, keeping the previous table: {e:#}");
                *self.sig.write().unwrap() = s; // do not retry the same broken bytes every second
            }
        }
    }
    pub fn known(&self, name: &str) -> bool { self.refresh(); self.table.read().unwrap().contains_key(name) }
    pub fn check(&self, name: &str, token: &str) -> Check {
        self.refresh();
        let t = self.table.read().unwrap();
        match t.get(name) {
            None => Check::UnknownName,
            Some(e) if verify_slices_are_equal(&e.sha256, &hash(token)).is_ok() => Check::Ok,
            Some(_) => Check::BadToken,
        }
    }
    pub fn len(&self) -> usize { self.table.read().unwrap().len() }
    pub fn is_empty(&self) -> bool { self.len() == 0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("tokens-{tag}-{}-{}", std::process::id(), now_secs()));
        std::fs::create_dir_all(&d).unwrap();
        d.join("tokens.json")
    }

    #[test]
    fn add_list_revoke_and_only_a_hash_is_stored() {
        let p = tmp("a");
        let tok = add(&p, "Rosa-Shop").unwrap();
        assert!(tok.starts_with("ut_") && tok.len() > 40);
        let raw = std::fs::read_to_string(&p).unwrap();
        assert!(!raw.contains(&tok), "the token must not be on disk");
        assert!(raw.contains(&hex(&hash(&tok))));
        assert!(add(&p, "rosa-shop").is_err(), "existing name refused");
        let s = TokenStore::open_with(&p, 0).unwrap();
        assert_eq!(s.check("rosa-shop", &tok), Check::Ok);
        assert_eq!(s.check("rosa-shop", "ut_wrong"), Check::BadToken);
        assert_eq!(s.check("nobody", &tok), Check::UnknownName);
        let tok2 = rotate(&p, "rosa-shop").unwrap();
        assert_ne!(tok, tok2);
        assert_eq!(s.check("rosa-shop", &tok), Check::BadToken);
        assert_eq!(s.check("rosa-shop", &tok2), Check::Ok);
        revoke(&p, "rosa-shop").unwrap();
        assert!(!s.known("rosa-shop"));
        assert!(revoke(&p, "rosa-shop").is_err());
        #[cfg(unix)]
        assert_eq!(std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(&p).unwrap().permissions()) & 0o777, 0o600);
    }

    #[test]
    fn reserved_and_odd_names_are_refused() {
        let p = tmp("b");
        for n in ["www", "admin", "ab", "-abc", "abc-", "xn--abc", "a--b", "UP", "has_underscore", "has.dot", ""] {
            assert!(add(&p, n).is_err(), "{n:?}");
        }
        assert!(add(&p, "my-app-1").is_ok());
    }

    #[test]
    fn a_broken_file_keeps_the_old_table() {
        let p = tmp("c");
        let tok = add(&p, "keepme").unwrap();
        let s = TokenStore::open_with(&p, 0).unwrap();
        std::fs::write(&p, "{ not json").unwrap();
        assert_eq!(s.check("keepme", &tok), Check::Ok, "old table kept");
        std::fs::write(&p, "{}").unwrap();
        assert_eq!(s.check("keepme", &tok), Check::UnknownName, "valid empty file applies");
    }
}
