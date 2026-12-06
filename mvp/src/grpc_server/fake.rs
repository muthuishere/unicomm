//! Deterministic, field-name-aware fake data generated from a message descriptor (as proto3 JSON).
use base64::Engine as _;
use prost_reflect::{Kind, MessageDescriptor, FieldDescriptor};
use serde_json::{json, Map, Value};

/// splitmix64: tiny, seedable, no dependency.
pub struct Rng(u64);
impl Rng {
    pub fn new(seed: u64) -> Rng { Rng(seed) }
    /// A generator whose state depends on every part, so equal inputs give equal output.
    pub fn keyed(seed: u64, parts: &[&[u8]]) -> Rng {
        let mut h: u64 = 0xcbf29ce484222325 ^ seed.wrapping_mul(0x9E3779B97F4A7C15);
        for p in parts { for b in *p { h ^= *b as u64; h = h.wrapping_mul(0x100000001b3); } h ^= 0xff; h = h.wrapping_mul(0x100000001b3); }
        Rng(h)
    }
    pub fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E3779B97F4A7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58476D1CE4E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D049BB133111EB);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 { if n == 0 { 0 } else { self.next() % n } }
    pub fn f64(&mut self) -> f64 { (self.next() >> 11) as f64 / (1u64 << 53) as f64 }
    pub fn range(&mut self, lo: i64, hi: i64) -> i64 { lo + self.below((hi - lo + 1).max(1) as u64) as i64 }
    pub fn pick<'a, T>(&mut self, xs: &'a [T]) -> &'a T { &xs[self.below(xs.len() as u64) as usize] }
}

const FIRST: &[&str] = &["Ada", "Grace", "Alan", "Linus", "Margaret", "Dennis", "Barbara", "Ken", "Radia", "Edsger", "Hedy", "Tim", "Anita", "Guido", "Priya", "Mei"];
const LAST: &[&str] = &["Lovelace", "Hopper", "Turing", "Torvalds", "Hamilton", "Ritchie", "Liskov", "Thompson", "Perlman", "Dijkstra", "Lamarr", "Berners", "Borg", "Rossum", "Nair", "Chen"];
const WORDS: &[&str] = &["alpha", "bridge", "cobalt", "delta", "ember", "falcon", "garnet", "harbor", "iris", "juniper", "kepler", "lumen", "meadow", "nimbus", "onyx", "prism", "quartz", "river", "summit", "tundra"];
const CITIES: &[&str] = &["Berlin", "Chennai", "Lisbon", "Osaka", "Toronto", "Nairobi", "Lyon", "Austin", "Oslo", "Perth"];
const COUNTRIES: &[&str] = &["Germany", "India", "Portugal", "Japan", "Canada", "Kenya", "France", "United States", "Norway", "Australia"];
const COMPANIES: &[&str] = &["Acme Corp", "Globex", "Initech", "Umbrella Labs", "Hooli", "Stark Industries", "Wayne Enterprises", "Soylent"];
const STATUSES: &[&str] = &["active", "pending", "completed", "archived"];

pub fn hex(r: &mut Rng, n: usize) -> String { (0..n).map(|_| char::from_digit(r.below(16) as u32, 16).unwrap()).collect() }
pub fn uuid(r: &mut Rng) -> String { format!("{}-{}-4{}-{}{}-{}", hex(r, 8), hex(r, 4), hex(r, 3), ["8", "9", "a", "b"][r.below(4) as usize], hex(r, 3), hex(r, 12)) }

/// Days since 1970-01-01 -> (y, m, d) (Howard Hinnant's civil_from_days).
fn civil(days: i64) -> (i64, u32, u32) {
    let z = days + 719468; let era = z.div_euclid(146097); let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365; let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32; let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}
pub fn rfc3339(secs: i64) -> String {
    let (y, m, d) = civil(secs.div_euclid(86400)); let t = secs.rem_euclid(86400);
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", t / 3600, (t / 60) % 60, t % 60)
}
pub fn date(secs: i64) -> String { let (y, m, d) = civil(secs.div_euclid(86400)); format!("{y:04}-{m:02}-{d:02}") }

const MAX_DEPTH: usize = 3;

pub struct Gen { pub rng: Rng, pub base_ts: i64 }

fn norm(name: &str) -> String { name.chars().filter(|c| *c != '_' && *c != '-').collect::<String>().to_ascii_lowercase() }

impl Gen {
    pub fn message(&mut self, d: &MessageDescriptor, depth: usize) -> Value {
        match d.full_name() {
            "google.protobuf.Timestamp" => return Value::String(rfc3339(self.base_ts - self.rng.range(0, 86400 * 30))),
            "google.protobuf.Duration" => return Value::String(format!("{}.{:03}s", self.rng.range(0, 90), self.rng.range(0, 999))),
            "google.protobuf.Empty" | "google.protobuf.Struct" => return json!({}),
            "google.protobuf.ListValue" => return json!([]),
            "google.protobuf.Value" => return Value::String(self.word()),
            "google.protobuf.FieldMask" => return Value::String(String::new()),
            "google.protobuf.StringValue" => return Value::String(self.word()),
            "google.protobuf.BoolValue" => return Value::Bool(self.rng.below(2) == 1),
            "google.protobuf.BytesValue" => return Value::String(String::new()),
            "google.protobuf.Int32Value" | "google.protobuf.UInt32Value" | "google.protobuf.Int64Value" | "google.protobuf.UInt64Value" => return json!(self.rng.range(1, 1000)),
            "google.protobuf.DoubleValue" | "google.protobuf.FloatValue" => return json!(self.rng.range(1, 100000) as f64 / 100.0),
            _ => {}
        }
        let mut o = Map::new();
        let mut seen = std::collections::HashSet::new();
        for f in d.fields() {
            if let Some(one) = f.containing_oneof() {
                if !one.is_synthetic() {
                    if !seen.insert(one.name().to_string()) { continue; }
                    let fs: Vec<_> = one.fields().collect();
                    let pick = fs[self.rng.below(fs.len() as u64) as usize].clone();
                    if let Some(v) = self.field(&pick, depth) { o.insert(pick.name().to_string(), v); }
                    continue;
                }
            }
            if let Some(v) = self.field(&f, depth) { o.insert(f.name().to_string(), v); }
        }
        Value::Object(o)
    }

    fn field(&mut self, f: &FieldDescriptor, depth: usize) -> Option<Value> {
        if f.is_map() {
            let Kind::Message(entry) = f.kind() else { return None };
            let (kf, vf) = (entry.map_entry_key_field(), entry.map_entry_value_field());
            let mut m = Map::new();
            for _ in 0..self.rng.range(1, 3) {
                let k = match self.kind_value(&kf.kind(), kf.name(), depth)? { Value::String(s) => s, o => o.to_string() };
                if let Some(v) = self.kind_value(&vf.kind(), vf.name(), depth) { m.insert(k, v); }
            }
            return Some(Value::Object(m));
        }
        if f.is_list() {
            let n = self.rng.range(1, 3);
            let items: Vec<Value> = (0..n).filter_map(|_| self.kind_value(&f.kind(), f.name(), depth)).collect();
            return if items.is_empty() { None } else { Some(Value::Array(items)) };
        }
        self.kind_value(&f.kind(), f.name(), depth)
    }

    fn kind_value(&mut self, k: &Kind, name: &str, depth: usize) -> Option<Value> {
        Some(match k {
            Kind::Message(m) => { if depth >= MAX_DEPTH { return None; } self.message(m, depth + 1) }
            Kind::Enum(e) => { let vs: Vec<_> = e.values().collect(); let nz: Vec<_> = vs.iter().filter(|v| v.number() != 0).collect(); if let Some(v) = (!nz.is_empty()).then(|| nz[self.rng.below(nz.len() as u64) as usize]) { Value::String(v.name().to_string()) } else { Value::String(vs.first()?.name().to_string()) } }
            Kind::Bool => Value::Bool(self.rng.below(2) == 1),
            Kind::String => Value::String(self.string(name)),
            Kind::Bytes => { let n = self.rng.range(4, 12) as usize; let b: Vec<u8> = (0..n).map(|_| self.rng.below(256) as u8).collect(); Value::String(base64::engine::general_purpose::STANDARD.encode(b)) }
            Kind::Double | Kind::Float => json!(self.float(name)),
            _ => json!(self.int(name, matches!(k, Kind::Uint32 | Kind::Uint64 | Kind::Fixed32 | Kind::Fixed64))),
        })
    }

    fn word(&mut self) -> String { self.rng.pick(WORDS).to_string() }
    fn sentence(&mut self) -> String { let n = self.rng.range(4, 8); let ws: Vec<&str> = (0..n).map(|_| *self.rng.pick(WORDS)).collect(); let mut s = ws.join(" "); s.get_mut(0..1).map(|c| c.make_ascii_uppercase()); s.push('.'); s }

    fn int(&mut self, name: &str, unsigned: bool) -> i64 {
        let n = norm(name);
        let has = |ks: &[&str]| ks.iter().any(|k| n.contains(k));
        let v = if has(&["age"]) && !has(&["page", "image", "message", "package"]) { self.rng.range(18, 80) }
            else if has(&["year"]) { self.rng.range(2015, 2026) }
            else if has(&["port"]) { self.rng.range(1024, 65000) }
            else if has(&["price", "amount", "cost", "balance", "total", "cents"]) { self.rng.range(100, 99999) }
            else if has(&["count", "quantity", "qty", "num", "size", "limit", "length"]) { self.rng.range(1, 200) }
            else if has(&["percent", "score", "rating"]) { self.rng.range(1, 100) }
            else if n == "id" || n.ends_with("id") { self.rng.range(1, 100000) }
            else if has(&["timestamp", "time", "epoch", "createdat", "updatedat"]) { self.base_ts - self.rng.range(0, 86400 * 30) }
            else { self.rng.range(1, 1000) };
        if unsigned { v.abs() } else { v }
    }

    fn float(&mut self, name: &str) -> f64 {
        let n = norm(name);
        let has = |ks: &[&str]| ks.iter().any(|k| n.contains(k));
        let v = if has(&["lat"]) && !has(&["plat", "late", "slat"]) { self.rng.f64() * 180.0 - 90.0 }
            else if has(&["lng", "lon"]) { self.rng.f64() * 360.0 - 180.0 }
            else if has(&["rating", "score"]) { 1.0 + self.rng.f64() * 4.0 }
            else if has(&["price", "amount", "cost", "balance", "total"]) { 1.0 + self.rng.f64() * 499.0 }
            else if has(&["percent", "ratio", "rate"]) { self.rng.f64() * 100.0 }
            else { self.rng.f64() * 1000.0 };
        (v * 100.0).round() / 100.0
    }

    fn string(&mut self, name: &str) -> String {
        let n = norm(name);
        let has = |ks: &[&str]| ks.iter().any(|k| n.contains(k));
        if has(&["email", "mail"]) { let f = self.rng.pick(FIRST).to_ascii_lowercase(); let l = self.rng.pick(LAST).to_ascii_lowercase(); return format!("{f}.{l}@example.com"); }
        if has(&["uuid", "guid"]) || n == "id" || n.ends_with("id") && !has(&["paid", "valid", "void", "android", "grid"]) { return uuid(&mut self.rng); }
        if has(&["url", "uri", "link", "website", "avatar", "image", "photo", "picture", "href"]) { let w = self.word(); return format!("https://example.com/{w}/{}", hex(&mut self.rng, 6)); }
        if has(&["phone", "mobile", "tel"]) { return format!("+1-555-{:04}", self.rng.below(10000)); }
        if has(&["firstname", "givenname", "forename"]) { return self.rng.pick(FIRST).to_string(); }
        if has(&["lastname", "surname", "familyname"]) { return self.rng.pick(LAST).to_string(); }
        if has(&["username", "handle", "login", "nick"]) { let f = self.rng.pick(FIRST).to_ascii_lowercase(); return format!("{f}{}", self.rng.below(100)); }
        if has(&["company", "organization", "organisation", "employer", "vendor"]) { return self.rng.pick(COMPANIES).to_string(); }
        if has(&["name"]) && !has(&["filename", "hostname", "pathname"]) { return format!("{} {}", self.rng.pick(FIRST), self.rng.pick(LAST)); }
        if has(&["timestamp", "datetime", "createdat", "updatedat", "deletedat", "expires", "time"]) || name.ends_with("_at") { return rfc3339(self.base_ts - self.rng.range(0, 86400 * 30)); }
        if has(&["date", "birthday", "dob"]) { return date(self.base_ts - self.rng.range(0, 86400 * 365)); }
        if has(&["city", "town"]) { return self.rng.pick(CITIES).to_string(); }
        if has(&["country"]) { return self.rng.pick(COUNTRIES).to_string(); }
        if has(&["zip", "postal"]) { return format!("{:05}", self.rng.below(100000)); }
        if has(&["street", "address"]) { let w = self.word(); return format!("{} {} Street", self.rng.range(1, 999), w[..1].to_ascii_uppercase() + &w[1..]); }
        if has(&["currency"]) { return self.rng.pick(&["USD", "EUR", "INR", "JPY", "GBP"]).to_string(); }
        if has(&["status", "state", "phase", "stage"]) { return self.rng.pick(STATUSES).to_string(); }
        if has(&["token", "secret", "key", "hash", "signature", "digest", "checksum"]) { return hex(&mut self.rng, 32); }
        if has(&["locale", "language", "lang"]) { return self.rng.pick(&["en-US", "de-DE", "ta-IN", "ja-JP", "fr-FR"]).to_string(); }
        if has(&["color", "colour"]) { return format!("#{}", hex(&mut self.rng, 6)); }
        if n == "ip" || has(&["ipaddress", "ipaddr"]) { return format!("10.{}.{}.{}", self.rng.below(256), self.rng.below(256), self.rng.range(1, 254)); }
        if has(&["version"]) { return format!("{}.{}.{}", self.rng.below(4), self.rng.below(20), self.rng.below(50)); }
        if has(&["title", "subject", "headline"]) { let a = self.word(); let b = self.word(); return format!("{} {}", a[..1].to_ascii_uppercase() + &a[1..], b); }
        if has(&["description", "bio", "summary", "message", "text", "comment", "content", "note", "body", "reason", "detail"]) { return self.sentence(); }
        self.word()
    }
}
