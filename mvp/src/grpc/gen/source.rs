//! `grpc pull SOURCE`: classify the source, gather a schema (reflection, OpenAPI, .proto, .desc, JSON samples, Postman, HAR, git),
//! write <stem>.proto + <stem>.desc + unicomm-grpc.json.
use super::config::*;
use super::*;
use crate::grpc::{CallOptions, Client, schema::{self, Reflection}};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

#[derive(Default, Clone)]
pub struct PullArgs {
    pub source: Option<String>, pub out: PathBuf, pub stem: Option<String>,
    pub message: Option<String>, pub service: Option<String>, pub method: Option<String>, pub package: Option<String>,
    pub from_json: Vec<String>, pub request_json: Vec<String>, pub base_url: Option<String>, pub git_ref: Option<String>, pub includes: Vec<String>,
    pub examples: bool, pub crud: bool, pub listen: Option<String>,
}

fn tmp_dir(tag: &str) -> anyhow::Result<PathBuf> {
    let d = std::env::temp_dir().join(format!("unicomm-{tag}-{}-{}", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)));
    std::fs::create_dir_all(&d)?; Ok(d)
}
fn is_url(s: &str) -> bool { s.starts_with("http://") || s.starts_with("https://") }

/// Reads a local file or downloads a URL (with the system curl: https, redirects, proxies).
pub fn fetch(s: &str) -> anyhow::Result<Vec<u8>> {
    if !is_url(s) { return std::fs::read(s).map_err(|e| anyhow!("cannot read {s}: {e}")); }
    let o = std::process::Command::new("curl").args(["-fsSL", "--max-time", "60", s]).output().map_err(|e| anyhow!("cannot run curl to fetch {s}: {e}"))?;
    if !o.status.success() { bail!("fetching {s} failed: {}", String::from_utf8_lossy(&o.stderr).trim()); }
    Ok(o.stdout)
}
fn parse_doc(b: &[u8]) -> anyhow::Result<Value> {
    if let Ok(v) = serde_json::from_slice::<Value>(b) { return Ok(v); }
    serde_yaml_ng::from_slice::<Value>(b).map_err(|e| anyhow!("not JSON or YAML: {e}"))
}
fn json_stream(b: &[u8]) -> anyhow::Result<Vec<Value>> {
    serde_json::Deserializer::from_slice(b).into_iter::<Value>().collect::<Result<_, _>>().map_err(|e| anyhow!("bad JSON sample: {e}"))
}

fn walk(d: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(d) else { return };
    let mut es: Vec<_> = rd.filter_map(|e| e.ok()).collect(); es.sort_by_key(|e| e.file_name());
    for e in es {
        let p = e.path(); let n = e.file_name().to_string_lossy().to_string();
        if p.is_dir() { if !n.starts_with('.') && n != "node_modules" { walk(&p, out); } } else if n.ends_with(".proto") { out.push(p); }
    }
}

/// protoc (with source info, so comments survive) -> FileDescriptorSet bytes.
pub fn compile_files(files: &[PathBuf], includes: &[PathBuf]) -> anyhow::Result<Vec<u8>> {
    let protoc = schema::find_protoc().ok_or_else(|| anyhow!("protoc not found: install protobuf or set PROTOC. Without protoc you can still pull from a server (host:port reflection), an OpenAPI spec, a .desc file, JSON samples, Postman or HAR"))?;
    let mut incs: Vec<PathBuf> = includes.iter().map(|i| std::fs::canonicalize(i)).collect::<Result<_, _>>().map_err(|e| anyhow!("bad include dir: {e}"))?;
    let mut rels = Vec::new();
    for f in files {
        let abs = std::fs::canonicalize(f).map_err(|e| anyhow!("cannot read {}: {e}", f.display()))?;
        if !incs.iter().any(|i| abs.starts_with(i)) { incs.push(abs.parent().unwrap().to_path_buf()); }
        rels.push(incs.iter().find_map(|i| abs.strip_prefix(i).ok()).unwrap().to_path_buf());
    }
    let out = tmp_dir("protoc")?.join("set.desc");
    let mut cmd = std::process::Command::new(&protoc);
    for i in &incs { cmd.arg(format!("-I{}", i.display())); }
    cmd.arg(format!("--descriptor_set_out={}", out.display())).args(["--include_imports", "--include_source_info"]).args(&rels);
    let o = cmd.output().map_err(|e| anyhow!("cannot run {}: {e}", protoc.display()))?;
    if !o.status.success() { bail!("protoc failed: {} (imports such as google/api/annotations.proto need -I pointing at googleapis)", String::from_utf8_lossy(&o.stderr).trim()); }
    let b = std::fs::read(&out)?; let _ = std::fs::remove_dir_all(out.parent().unwrap());
    Ok(b)
}
pub fn compile_dir(d: &Path) -> anyhow::Result<Vec<u8>> {
    let mut files = Vec::new(); walk(d, &mut files);
    if files.is_empty() { bail!("no .proto files under {}", d.display()); }
    compile_files(&files, &[d.to_path_buf()])
}

fn short_stem(name: &str) -> String { lower_pkg(name.rsplit(['.', '/']).next().unwrap_or(name)) }

fn desc_pulled(set: Vec<u8>, stem: String, origin: String) -> anyhow::Result<Pulled> {
    let pool = pool_of(&set)?;
    let mut p = Pulled { stem, set, origin, ..Default::default() };
    for m in user_methods(&pool) { if let Some(h) = http_rule(&m) { if let Some((v, path)) = h.verb_path() { p.http.insert(method_key(&m), json!({"method": v, "url": path, "headers": {}, "body": if h.body.is_some() { "json" } else { "none" }, "errorMap": {}})); } } }
    if user_methods(&pool).is_empty() { bail!("the schema declares no services"); }
    Ok(p)
}

fn looks_like_host_port(s: &str) -> bool { s.rsplit_once(':').map(|(h, p)| !h.is_empty() && !p.is_empty() && p.chars().all(|c| c.is_ascii_digit())).unwrap_or(false) }
fn is_git(s: &str) -> bool {
    s.ends_with(".git") || s.starts_with("git@") || s.starts_with("git+") || s.starts_with("ssh://") ||
    (is_url(s) && ["github.com", "gitlab.com", "bitbucket.org"].iter().any(|h| s.contains(&format!("//{h}/"))) && s.trim_end_matches('/').split('/').count() == 5)
}

pub async fn gather(a: &PullArgs, call: &CallOptions) -> anyhow::Result<Pulled> {
    let pkg_default = a.package.clone();
    if !a.from_json.is_empty() {
        let mut samples = Vec::new(); for f in &a.from_json { samples.extend(json_stream(&fetch(f)?)?); }
        let mut request = Vec::new(); for f in &a.request_json { request.extend(json_stream(&fetch(f)?)?); }
        let message = a.message.clone().unwrap_or_else(|| format!("{}.Response", pkg_default.clone().unwrap_or_else(|| "api".into())));
        let pkg = message.rsplit_once('.').map(|x| x.0.to_string()).unwrap_or_else(|| "api".into());
        let service = a.service.clone().unwrap_or_else(|| format!("{pkg}.Service"));
        return infer::from_samples(&infer::JsonOpts { message, service, method: a.method.clone().unwrap_or_else(|| "Get".into()), request, samples, stem: a.stem.clone() });
    }
    let Some(src) = a.source.clone() else { bail!("pull needs SOURCE (host:port, OpenAPI file/URL, .proto, .desc, git repo, Postman/HAR file) or --from-json FILE") };
    let local = Path::new(&src);
    if local.is_dir() {
        let set = compile_dir(local)?;
        return desc_pulled(set, a.stem.clone().unwrap_or_else(|| lower_pkg(&local.canonicalize().ok().and_then(|p| p.file_name().map(|n| n.to_string_lossy().to_string())).unwrap_or("schema".into()))), format!("directory {src}"));
    }
    if is_git(&src) {
        let d = tmp_dir("git")?;
        let mut cmd = std::process::Command::new("git"); cmd.args(["clone", "--depth", "1", "--quiet"]);
        if let Some(r) = &a.git_ref { cmd.args(["--branch", r]); }
        let o = cmd.arg(src.trim_start_matches("git+")).arg(&d).output().map_err(|e| anyhow!("cannot run git: {e}"))?;
        if !o.status.success() { bail!("git clone {src} failed: {}", String::from_utf8_lossy(&o.stderr).trim()); }
        let r = compile_dir(&d).and_then(|set| desc_pulled(set, a.stem.clone().unwrap_or_else(|| short_stem(src.trim_end_matches(".git"))), format!("git {src}")));
        let _ = std::fs::remove_dir_all(&d);
        return r;
    }
    if local.is_file() || is_url(&src) {
        let ext = src.split(['?', '#']).next().unwrap_or("").rsplit('.').next().unwrap_or("").to_ascii_lowercase();
        let base = src.split(['?', '#']).next().unwrap_or("").rsplit('/').next().unwrap_or("schema").to_string();
        let stem_of = |d: &str| a.stem.clone().unwrap_or_else(|| lower_pkg(d));
        let bytes = fetch(&src)?;
        if ext == "proto" {
            let d = tmp_dir("proto")?; let f = d.join(&base); std::fs::write(&f, &bytes)?;
            let inc: Vec<PathBuf> = if local.is_file() { a.includes.iter().map(PathBuf::from).chain(local.parent().map(|p| if p.as_os_str().is_empty() { PathBuf::from(".") } else { p.to_path_buf() })).collect() } else { a.includes.iter().map(PathBuf::from).collect() };
            let files = if local.is_file() { vec![local.to_path_buf()] } else { vec![f.clone()] };
            let r = compile_files(&files, &inc);
            let _ = std::fs::remove_dir_all(&d);
            return desc_pulled(r?, stem_of(base.trim_end_matches(".proto")), format!("proto {src}"));
        }
        if matches!(ext.as_str(), "desc" | "pb" | "bin" | "binpb") { return desc_pulled(bytes, stem_of(base.rsplit_once('.').map(|x| x.0).unwrap_or(&base)), format!("descriptor set {src}")); }
        let doc = parse_doc(&bytes).map_err(|e| anyhow!("{src}: {e}"))?;
        if doc.get("openapi").is_some() || doc.get("swagger").is_some() {
            return openapi::convert(&doc, &openapi::Opts { package: a.package.clone(), service: a.service.clone(), stem: a.stem.clone(), base_url: a.base_url.clone().or_else(|| {
                // a relative servers[].url (e.g. /api/v3) is resolved against the origin the spec was fetched from
                if is_url(&src) { let u = doc.pointer("/servers/0/url").and_then(Value::as_str).unwrap_or(""); if u.starts_with('/') { let origin = src.splitn(4, '/').take(3).collect::<Vec<_>>().join("/"); return Some(format!("{origin}{u}")); } } None }) });
        }
        let pkg = a.package.clone().unwrap_or_else(|| "api".into());
        let svc = a.service.clone().map(|s| s.rsplit('.').next().unwrap().to_string()).unwrap_or_else(|| "ApiService".into());
        if doc.pointer("/log/entries").is_some() { return infer::from_collection(&doc, true, &pkg, &svc, a.stem.clone()); }
        if doc.get("item").is_some() && (doc.pointer("/info/schema").and_then(Value::as_str).map(|s| s.contains("postman")).unwrap_or(false) || doc.pointer("/info/_postman_id").is_some()) { return infer::from_collection(&doc, false, &pkg, &svc, a.stem.clone()); }
        bail!("{src}: not recognised (expected OpenAPI/Swagger, Postman collection, HAR, .proto or .desc). For a plain JSON sample use: unicomm grpc pull --from-json {src} --name pkg.Msg --service pkg.Svc --method Get");
    }
    if looks_like_host_port(&src) {
        let c = Client::connect(&src, call).await?;
        let mut r = Reflection::open(&c, call).await?;
        let svcs: Vec<String> = r.list_services().await?.into_iter().filter(|s| !is_infra(s)).collect();
        if svcs.is_empty() { bail!("{src} exposes no services besides reflection/health"); }
        let mut files = BTreeMap::new();
        for s in &svcs { for (n, b) in r.raw_files_for_symbol(s).await? { files.insert(n, b); } }
        let set = assemble(files.into_values().collect())?;
        let mut p = desc_pulled(set, a.stem.clone().unwrap_or_else(|| short_stem(&svcs[0])), format!("server reflection at {src}"))?;
        p.backend = Some(json!({"grpc": src}));
        return Ok(p);
    }
    bail!("{src}: no such file or directory, and it is not host:port, an http(s) URL or a git repository")
}

pub struct Written { pub files: Vec<String>, pub config: Value, pub methods: Vec<(String, &'static str)>, pub notes: Vec<String> }

pub fn kind_of(m: &prost_reflect::MethodDescriptor) -> &'static str {
    match (m.is_client_streaming(), m.is_server_streaming()) { (false, false) => "unary", (false, true) => "server-streaming", (true, false) => "client-streaming", (true, true) => "bidi" }
}

pub fn write_out(p: &Pulled, dir: &Path, examples: bool, crud: bool, listen: &str) -> anyhow::Result<Written> {
    std::fs::create_dir_all(dir)?;
    let pool = pool_of(&p.set)?;
    let mut files = Vec::new();
    let with_svc: Vec<String> = pool.files().filter(|f| f.services().any(|s| !is_infra(s.full_name()))).map(|f| f.name().to_string()).collect();
    for f in pool.files() {
        let n = f.name();
        if n.starts_with("google/protobuf/") || n.starts_with("google/api/") || n.starts_with("grpc/") { continue; }
        let fp = f.file_descriptor_proto();
        let pkg = fp.package().to_string();
        let lookup = |svc: &str, m: &str| pool.get_service_by_name(&if pkg.is_empty() { svc.to_string() } else { format!("{pkg}.{svc}") }).and_then(|s| s.methods().find(|x| x.name() == m)).and_then(|m| http_rule(&m));
        let text = text::print_file(fp, &lookup);
        let target = if with_svc.len() == 1 && with_svc[0] == n { format!("{}.proto", p.stem) } else { n.to_string() };
        let path = dir.join(&target);
        if let Some(par) = path.parent() { std::fs::create_dir_all(par)?; }
        let header = format!("// {}\n// generated by: unicomm grpc pull\n", p.origin);
        std::fs::write(&path, format!("{header}{text}"))?;
        files.push(target);
    }
    let desc = format!("{}.desc", p.stem);
    std::fs::write(dir.join(&desc), &p.set)?;
    files.push(desc.clone());
    let config = build_config(p, &pool, &CfgOpts { examples, crud, listen: listen.into(), desc_file: desc })?;
    std::fs::write(dir.join(CONFIG_FILE), serde_json::to_string_pretty(&config)? + "\n")?;
    files.push(CONFIG_FILE.into());
    let methods = user_methods(&pool).iter().map(|m| (method_key(m), kind_of(m))).collect();
    Ok(Written { files, config, methods, notes: p.notes.clone() })
}

pub fn summary(w: &Written, dir: &Path) -> String {
    let mut s = format!("wrote {} files to {}\n", w.files.len(), dir.display());
    for f in &w.files { s.push_str(&format!("  {f}\n")); }
    s.push_str(&format!("{} methods:\n", w.methods.len()));
    for (m, k) in &w.methods { s.push_str(&format!("  {m} ({k})\n")); }
    for n in &w.notes { s.push_str(&format!("note: {n}\n")); }
    s.push_str(&format!("next: unicomm grpc serve --config {}/{} --h2c   then   unicomm grpc info {}\n", dir.display(), CONFIG_FILE, dir.display()));
    s
}

pub async fn pull(a: &PullArgs, call: &CallOptions) -> anyhow::Result<String> {
    let p = gather(a, call).await?;
    let w = write_out(&p, &a.out, a.examples, a.crud, a.listen.as_deref().unwrap_or("127.0.0.1:50051"))?;
    Ok(summary(&w, &a.out))
}
