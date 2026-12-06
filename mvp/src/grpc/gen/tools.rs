//! The commands around pull: init, info, example, collection, call --all / --template / --config. Library functions return values
//! or strings; the *_cmd wrappers print them (so tests can call the library directly).
use super::config::*;
use super::example::{example, validate};
use super::source::{self, kind_of, PullArgs};
use super::*;
use crate::grpc::{cli::{HealthCheckResponse, Opts}, client::{CallOptions, Client}, schema};
use prost::Message;
use prost_reflect::{Cardinality, DescriptorPool, DynamicMessage, Kind, MessageDescriptor, MethodDescriptor, SerializeOptions};
use serde_json::{json, Map, Value};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Flags added by pull/init/info/example/collection/call. Parsed by cli.rs, which hands every flag it does not know to `Extra::set`.
#[derive(Default)]
pub struct Extra {
    pub config: Option<String>, pub schema: Option<String>, pub template: bool, pub fill: bool, pub all: bool, pub json: bool, pub crud: bool, pub force: bool, pub examples: bool,
    pub out: Option<String>, pub from: Option<String>, pub name: Option<String>, pub method: Option<String>, pub package: Option<String>, pub file: Option<String>,
    pub from_json: Vec<String>, pub request_json: Vec<String>, pub base_url: Option<String>, pub git_ref: Option<String>, pub listen: Option<String>, pub collection: Option<String>,
    pub admin: Option<String>, pub times: Option<u64>, pub at_least: Option<u64>, pub at_most: Option<u64>, pub match_json: Option<String>,
}
impl Extra {
    pub fn is_bool(f: &str) -> bool { matches!(f, "--template" | "--fill" | "--all" | "--json" | "--crud" | "--force" | "--examples") }
    pub fn is_valued(f: &str) -> bool { matches!(f, "--config" | "--schema" | "--out" | "--from" | "--name" | "--method" | "--package" | "--file" | "--from-json" | "--request-from-json" | "--base-url" | "--git-ref" | "--listen" | "--collection" | "--admin" | "--times" | "--at-least" | "--at-most" | "--match") }
    pub fn set_bool(&mut self, f: &str) { match f { "--template" => self.template = true, "--fill" => self.fill = true, "--all" => self.all = true, "--json" => self.json = true, "--crud" => self.crud = true, "--force" => self.force = true, _ => self.examples = true } }
    pub fn set(&mut self, f: &str, v: String) {
        match f { "--config" => self.config = Some(v), "--schema" => self.schema = Some(v), "--out" => self.out = Some(v), "--from" => self.from = Some(v), "--name" => self.name = Some(v), "--method" => self.method = Some(v),
            "--package" => self.package = Some(v), "--file" => self.file = Some(v), "--from-json" => self.from_json.push(v), "--request-from-json" => self.request_json.push(v), "--base-url" => self.base_url = Some(v),
            "--git-ref" => self.git_ref = Some(v), "--listen" => self.listen = Some(v), "--admin" => self.admin = Some(v), "--times" => self.times = v.parse().ok(),
            "--at-least" => self.at_least = v.parse().ok(), "--at-most" => self.at_most = v.parse().ok(), "--match" => self.match_json = Some(v), _ => self.collection = Some(v) }
    }
}

pub const HELP: &str = "
Create, inspect and smoke-test a gRPC service definition:
  unicomm grpc pull SOURCE [--out DIR] [--file STEM] [--crud]    gather a schema into DIR (default .): STEM.proto, STEM.desc, unicomm-grpc.json
      SOURCE: host:port (server reflection) | OpenAPI 3 / Swagger 2 file or URL (JSON or YAML) | .proto file or URL | .desc file or URL
              | git repo URL or directory of .proto files | Postman collection or HAR (best effort)
      pull --from-json sample.json [--from-json more.json] --name pkg.Msg --service pkg.Svc --method Get [--request-from-json req.json]
      OpenAPI options: --package P --service pkg.Svc --base-url URL.  .proto options: -I dir.  --git-ref REF.  --examples fills each method's response.
  unicomm grpc init NAME [--from SOURCE] [--out DIR]   scaffold DIR (default ./NAME): proto, desc, config with example responses, README
  unicomm grpc info [SOURCE] [--json]       services, methods (streaming kind, http mapping), message trees; SOURCE: host:port, dir, config, .desc, .proto
  unicomm grpc example SOURCE pkg.Svc/Method [--fill]    a ready-to-run request JSON (SOURCE: host:port or --schema DIR / --config FILE / --desc)
  unicomm grpc collection add NAME HOST:PORT pkg.Svc/Method [-d JSON] [-m k:v] [--config F|--schema D]   save a named call (./unicomm-grpc-calls.json, or --collection FILE)
  unicomm grpc collection list | run NAME | run --all
  unicomm grpc verify [HOST:PORT] pkg.Svc/Method --admin URL [--times N | --at-least N --at-most M] [--match '{json}']   ask a running 'grpc serve' admin endpoint (POST /verify); exit 0 = pass
  init/pull --crud   also write tables and bindings (GetX/ListX/CreateX/UpdateX/DeleteX) for the mock server's stateful CRUD
call additions: --config FILE | --schema DIR   schema (and default target: the config's listen address) from a pulled dir/config
  unicomm grpc call [HOST:PORT] pkg.Svc/Method --config unicomm-grpc.json -d @request.json
  --template [--fill]   print an example request for the method and exit      --all   call every unary method with its example request, print pass/fail
";

pub fn resolve_method(pool: &DescriptorPool, spec: &str) -> anyhow::Result<MethodDescriptor> {
    let spec = spec.trim_start_matches('/');
    let all = user_methods(pool);
    let keys: Vec<String> = all.iter().map(method_key).collect();
    let norm = if spec.contains('/') { spec.to_string() } else { spec.rsplit_once('.').map(|(a, b)| format!("{a}/{b}")).unwrap_or_else(|| spec.to_string()) };
    if let Some(m) = all.iter().find(|m| method_key(m) == norm) { return Ok(m.clone()); }
    if !spec.contains('/') && !spec.contains('.') {
        let hits: Vec<&MethodDescriptor> = all.iter().filter(|m| m.name() == spec).collect();
        if hits.len() == 1 { return Ok(hits[0].clone()); }
    }
    if let Some((svc, _)) = norm.split_once('/') {
        let svcs: Vec<String> = pool.services().map(|s| s.full_name().to_string()).collect();
        if !svcs.iter().any(|s| s == svc) { bail!("service {svc} not found; {}", suggest(svc, &svcs)); }
    }
    bail!("method {spec} not found; {}", suggest(&norm, &keys))
}

// ---- info ---------------------------------------------------------------------------------------------

fn ty_name(f: &prost_reflect::FieldDescriptor) -> String {
    let k = |k: &Kind| match k { Kind::Message(m) => m.full_name().to_string(), Kind::Enum(e) => e.full_name().to_string(), o => format!("{o:?}").to_lowercase() };
    if f.is_map() { if let Kind::Message(e) = f.kind() { return format!("map<{}, {}>", k(&e.map_entry_key_field().kind()), k(&e.map_entry_value_field().kind())); } }
    k(&f.kind())
}
fn msg_json(pool: &DescriptorPool, m: &MessageDescriptor) -> Value {
    let top = m.parent_message().is_none().then(|| m.parent_file().file_descriptor_proto().message_type.iter().position(|x| x.name() == m.name())).flatten();
    let fields: Vec<Value> = m.fields().enumerate().map(|(fi, f)| {
        let mut o = json!({"number": f.number(), "name": f.name(), "json": f.json_name(), "type": ty_name(&f)});
        if f.is_list() { o["repeated"] = json!(true); }
        if f.is_map() { o["map"] = json!(true); }
        if f.cardinality() == Cardinality::Required { o["required"] = json!(true); }
        if let Some(oo) = f.containing_oneof() { if !oo.is_synthetic() { o["oneof"] = json!(oo.name()); } else { o["optional"] = json!(true); } }
        if let Some(ti) = top { if let Some(c) = comment_of(pool, m.parent_file().name(), &[4, ti as i32, 2, fi as i32]) { o["comment"] = json!(c); } }
        if let Kind::Enum(e) = f.kind() { o["enum"] = json!(e.values().map(|v| format!("{}={}", v.name(), v.number())).collect::<Vec<_>>()); }
        o
    }).collect();
    let mut v = json!({ "fields": fields });
    if let Some(ti) = top { if let Some(c) = comment_of(pool, m.parent_file().name(), &[4, ti as i32]) { v["comment"] = json!(c); } }
    v
}
fn comment_of(pool: &DescriptorPool, file: &str, path: &[i32]) -> Option<String> {
    let f = pool.get_file_by_name(file)?;
    f.file_descriptor_proto().source_code_info.as_ref()?.location.iter().find(|l| l.path == path).and_then(|l| l.leading_comments.clone()).map(|c| c.trim().to_string())
}

/// Everything about a schema as JSON. live (host:port) fills "live" (key exchange, reflection version, health).
pub fn info_value(pool: &DescriptorPool, source: &str, live: Option<Value>, config: Option<&Value>) -> Value {
    let mut services = Vec::new();
    let mut want: Vec<MessageDescriptor> = Vec::new();
    for s in pool.services().filter(|s| !is_infra(s.full_name())) {
        let mut ms = Vec::new();
        for m in s.methods() {
            let mut o = json!({"name": m.name(), "kind": kind_of(&m), "input": m.input().full_name(), "output": m.output().full_name()});
            if let Some(h) = http_rule(&m) { if let Some((v, p)) = h.verb_path() { o["http"] = json!({"method": v, "path": p, "body": h.body}); } }
            if let Some(h) = config.and_then(|c| c.pointer(&format!("/methods/{}/http", method_key(&m).replace('~', "~0").replace('/', "~1")))) { o["backend"] = json!({"method": h["method"], "url": h["url"]}); }
            if let Some(c) = comment_of(pool, m.parent_file().name(), &[6, s.index() as i32, 2, m.index() as i32]) { o["comment"] = json!(c); }
            want.push(m.input()); want.push(m.output());
            ms.push(o);
        }
        let mut so = json!({"name": s.full_name(), "methods": ms});
        if let Some(c) = comment_of(pool, s.parent_file().name(), &[6, s.index() as i32]) { so["comment"] = json!(c); }
        services.push(so);
    }
    let mut messages = Map::new(); let mut enums = Map::new();
    while let Some(m) = want.pop() {
        let n = m.full_name().to_string();
        if n.starts_with("google.protobuf.") || messages.contains_key(&n) { continue; }
        messages.insert(n, msg_json(pool, &m));
        for f in m.fields() { match f.kind() {
            Kind::Message(x) => { if f.is_map() { want.push(x.map_entry_value_field().kind().as_message().cloned().unwrap_or(x.clone())); } else { want.push(x); } }
            Kind::Enum(e) => { enums.insert(e.full_name().to_string(), json!(e.values().map(|v| format!("{}={}", v.name(), v.number())).collect::<Vec<_>>())); }
            _ => {} } }
    }
    let mut v = json!({"source": source, "services": services, "messages": messages, "enums": enums});
    if let Some(l) = live { v["live"] = l; }
    if let Some(c) = config { v["config"] = json!({"listen": c["listen"], "policy": c["policy"], "backend": c["backend"], "tables": c["tables"]}); }
    v
}

pub fn info_text(v: &Value) -> String {
    let mut s = format!("source: {}\n", v["source"].as_str().unwrap_or(""));
    if let Some(l) = v.get("live") {
        s.push_str(&format!("live: {}\n", l["connection"].as_str().unwrap_or("")));
        s.push_str(&format!("  key exchange: {} (post-quantum: {})\n  reflection: {}\n  health: {}\n", l["key_exchange"].as_str().unwrap_or("?"), l["post_quantum"], l["reflection"].as_str().unwrap_or("unavailable"), l["health"].as_str().unwrap_or("unavailable")));
    }
    if let Some(c) = v.get("config") { if !c["listen"].is_null() { s.push_str(&format!("config: listen {} policy {} backend {}\n", c["listen"].as_str().unwrap_or(""), c["policy"].as_str().unwrap_or(""), if c["backend"].is_null() { "none".into() } else { c["backend"].to_string() })); } }
    s.push('\n');
    for svc in v["services"].as_array().into_iter().flatten() {
        s.push_str(&format!("service {}\n", svc["name"].as_str().unwrap_or("")));
        if let Some(c) = svc["comment"].as_str() { for l in c.lines() { s.push_str(&format!("  // {l}\n")); } }
        for m in svc["methods"].as_array().into_iter().flatten() {
            let http = m.get("http").map(|h| format!("   http: {} {}", h["method"].as_str().unwrap_or(""), h["path"].as_str().unwrap_or(""))).unwrap_or_default();
            s.push_str(&format!("  rpc {} [{}] {} -> {}{http}\n", m["name"].as_str().unwrap_or(""), m["kind"].as_str().unwrap_or(""), m["input"].as_str().unwrap_or(""), m["output"].as_str().unwrap_or("")));
            if let Some(b) = m.get("backend") { s.push_str(&format!("      backend: {} {}\n", b["method"].as_str().unwrap_or(""), b["url"].as_str().unwrap_or(""))); }
            if let Some(c) = m["comment"].as_str() { for l in c.lines() { s.push_str(&format!("      // {l}\n")); } }
        }
        s.push('\n');
    }
    for (n, m) in v["messages"].as_object().into_iter().flatten() {
        s.push_str(&format!("message {n}{}\n", m["comment"].as_str().map(|c| format!("   // {}", c.lines().next().unwrap_or(""))).unwrap_or_default()));
        for f in m["fields"].as_array().into_iter().flatten() {
            let mut flags = Vec::new();
            if f["repeated"] == true && f["map"] != true { flags.push("repeated".to_string()); }
            if f["optional"] == true { flags.push("optional".into()); }
            if let Some(o) = f["oneof"].as_str() { flags.push(format!("oneof {o}")); }
            let j = if f["json"] != f["name"] { format!(" (json {})", f["json"].as_str().unwrap_or("")) } else { String::new() };
            let cm = f["comment"].as_str().map(|c| format!("   // {}", c.lines().next().unwrap_or(""))).unwrap_or_default();
            s.push_str(&format!("  {:>3}  {} : {}{}{j}{cm}\n", f["number"], f["name"].as_str().unwrap_or(""), f["type"].as_str().unwrap_or(""), if flags.is_empty() { String::new() } else { format!("  [{}]", flags.join(", ")) }));
        }
        s.push('\n');
    }
    for (n, vals) in v["enums"].as_object().into_iter().flatten() { s.push_str(&format!("enum {n}: {}\n", vals.as_array().unwrap().iter().filter_map(Value::as_str).collect::<Vec<_>>().join(", "))); }
    s
}

pub async fn info_cmd(o: &Opts) -> anyhow::Result<i32> {
    let src = o.pos.first().cloned().or_else(|| o.x.config.clone()).or_else(|| o.x.schema.clone()).or_else(|| o.desc.clone()).or_else(|| Path::new(CONFIG_FILE).is_file().then(|| CONFIG_FILE.to_string())).unwrap_or_else(|| ".".into());
    let v = if is_local(&src) {
        let l = load_local(&src)?;
        info_value(&l.pool, &src, None, l.config.as_ref())
    } else {
        let c = Client::connect(&src, &o.call).await?;
        let info = c.conn_info().clone();
        let mut live = json!({"connection": info.line(), "key_exchange": info.key_exchange, "post_quantum": info.post_quantum, "protocol": info.protocol, "cipher": info.cipher, "policy": format!("{:?}", info.policy)});
        let mut r = schema::Reflection::open(&c, &o.call).await?;
        live["reflection"] = json!(r.version);
        let svcs = r.list_services().await?;
        let names: Vec<&str> = svcs.iter().map(String::as_str).collect();
        live["services_listed"] = json!(svcs);
        drop(r);
        let pool = schema::pool_from_reflection(&c, &o.call, &names).await?;
        live["health"] = match c.unary("/grpc.health.v1.Health/Check", &[], &o.call).await {
            Ok(b) => json!(match HealthCheckResponse::decode(b.as_ref()).map(|r| r.status).unwrap_or(0) { 1 => "SERVING", 2 => "NOT_SERVING", 3 => "SERVICE_UNKNOWN", _ => "UNKNOWN" }),
            Err(st) => json!(format!("unavailable ({})", st.code.name())),
        };
        info_value(&pool, &src, Some(live), None)
    };
    if o.x.json { println!("{}", serde_json::to_string_pretty(&v)?); } else { print!("{}", info_text(&v)); }
    Ok(0)
}

// ---- example / template ------------------------------------------------------------------------------------

async fn pool_for(o: &Opts, addr: Option<&str>) -> anyhow::Result<(DescriptorPool, Option<String>)> {
    if let Some(s) = o.x.config.as_ref().or(o.x.schema.as_ref()) { let l = load_local(s)?; let ls = l.listen(); return Ok((l.pool, ls)); }
    if let Some(d) = &o.desc { return Ok((schema::pool_from_desc(d)?, None)); }
    if let Some(p) = &o.proto { return Ok((schema::pool_from_proto(p, &o.includes)?, None)); }
    let Some(a) = addr else { bail!("need a schema: HOST:PORT (reflection), --schema DIR, --config FILE, --desc FILE or --proto FILE") };
    if is_local(a) { let l = load_local(a)?; let ls = l.listen(); return Ok((l.pool, ls)); }
    let c = Client::connect(a, &o.call).await?;
    let mut r = schema::Reflection::open(&c, &o.call).await?;
    let svcs = r.list_services().await?; drop(r);
    let names: Vec<&str> = svcs.iter().map(String::as_str).collect();
    Ok((schema::pool_from_reflection(&c, &o.call, &names).await?, None))
}

pub fn example_for(pool: &DescriptorPool, method: &str, fill: bool) -> anyhow::Result<Value> {
    let m = resolve_method(pool, method)?;
    let v = example(&m.input(), fill);
    validate(&m.input(), &v)?;
    Ok(v)
}

pub async fn example_cmd(o: &Opts) -> anyhow::Result<i32> {
    let (addr, method) = match o.pos.as_slice() { [m] => (None, m.clone()), [a, m] => (Some(a.as_str()), m.clone()), _ => bail!("example needs [HOST:PORT|DIR] pkg.Svc/Method") };
    let (pool, _) = pool_for(o, addr).await?;
    println!("{}", serde_json::to_string_pretty(&example_for(&pool, &method, o.x.fill)?)?);
    Ok(0)
}

// ---- pull / init -----------------------------------------------------------------------------------------------

pub fn pull_args(o: &Opts) -> PullArgs {
    PullArgs { source: o.pos.first().cloned(), out: PathBuf::from(o.x.out.clone().unwrap_or_else(|| ".".into())), stem: o.x.file.clone(), message: o.x.name.clone(), service: o.service.clone(), method: o.x.method.clone(),
        package: o.x.package.clone(), from_json: o.x.from_json.clone(), request_json: o.x.request_json.clone(), base_url: o.x.base_url.clone(), git_ref: o.x.git_ref.clone(), includes: o.includes.clone(),
        examples: o.x.examples, crud: o.x.crud, listen: o.x.listen.clone() }
}
pub async fn pull_cmd(o: &Opts) -> anyhow::Result<i32> {
    let a = pull_args(o);
    let mut c = o.call.clone(); c.print_kx = false;
    print!("{}", source::pull(&a, &c).await?);
    Ok(0)
}

fn scaffold(name: &str) -> anyhow::Result<Pulled> {
    let pkg = lower_pkg(name);
    let f = |n: &str, t: Ty| FieldSpec::new(n, t);
    let mut reply_lang = f("language", Ty::Enum(format!("{pkg}.HelloReply.Language"))); reply_lang.comment = Some("greeting language".into());
    let mut tags = f("tags", Ty::Scalar(t::STRING)); tags.repeated = true;
    let mut labels = f("labels", Ty::Scalar(t::STRING)); labels.map = Some((Ty::Scalar(t::STRING), Ty::Scalar(t::STRING)));
    let mut sent = f("sent_at", Ty::wkt("Timestamp")); sent.json = Some("sentAt".into());
    let mut who = f("name", Ty::Scalar(t::STRING)); who.comment = Some("who to greet".into());
    let file = FileSpec { name: format!("{}.proto", pkg), package: pkg.clone(), enums: vec![], messages: vec![
        MsgSpec { name: "HelloRequest".into(), fields: vec![who, { let mut n = f("count", Ty::Scalar(t::INT32)); n.comment = Some("how many replies Watch sends".into()); n }], ..Default::default() },
        MsgSpec { name: "HelloReply".into(), fields: vec![f("message", Ty::Scalar(t::STRING)), sent, reply_lang, tags, labels], oneofs: vec![], enums: vec![EnumSpec { name: "Language".into(), values: vec![("LANGUAGE_UNSPECIFIED".into(), 0), ("EN".into(), 1), ("FR".into(), 2)], comment: None }], comment: Some("the greeting".into()) },
    ], services: vec![SvcSpec { name: "Greeter".into(), comment: Some("Starter service: edit the proto, then re-run pull/init".into()), methods: vec![
        MethodSpec { name: "SayHello".into(), input: format!("{pkg}.HelloRequest"), output: format!("{pkg}.HelloReply"), client_streaming: false, server_streaming: false, http: None, comment: Some("unary".into()) },
        MethodSpec { name: "Watch".into(), input: format!("{pkg}.HelloRequest"), output: format!("{pkg}.HelloReply"), client_streaming: false, server_streaming: true, http: None, comment: Some("server streaming".into()) },
    ] }] };
    let set = assemble(vec![file.to_bytes()?])?; pool_of(&set)?;
    Ok(Pulled { stem: pkg, set, origin: "unicomm grpc init starter".into(), ..Default::default() })
}

pub async fn init(name: &str, from: Option<&str>, out: &Path, call: &CallOptions, base: &PullArgs) -> anyhow::Result<String> {
    if out.join(CONFIG_FILE).exists() { bail!("{} already exists (remove it, or pick another directory)", out.join(CONFIG_FILE).display()); }
    let stem = lower_pkg(name);
    let p = match from { Some(s) => { let mut a = base.clone(); a.source = Some(s.into()); a.stem = Some(stem.clone()); source::gather(&a, call).await? } None => scaffold(name)? };
    let w = source::write_out(&p, out, true, base.crud, base.listen.as_deref().unwrap_or("127.0.0.1:50051"))?;
    let pool = pool_of(&p.set)?;
    // every example must be a valid request
    for m in user_methods(&pool) { validate(&m.input(), &example(&m.input(), true))?; validate(&m.input(), &example(&m.input(), false))?; }
    let first = user_methods(&pool).into_iter().find(|m| !m.is_client_streaming() && !m.is_server_streaming()).or_else(|| user_methods(&pool).into_iter().next()).ok_or_else(|| anyhow!("no methods"))?;
    let req = serde_json::to_string(&example(&first.input(), true))?;
    let key = method_key(&first);
    let listen = w.config["listen"].as_str().unwrap_or("127.0.0.1:50051").to_string();
    let readme = format!("# {name}\n\nGenerated by `unicomm grpc init` ({}).\n\n- `{stem}.proto`: the service definition (edit it, then regenerate the descriptor with protoc or re-run `unicomm grpc pull{}`)\n- `{stem}.desc`: compiled FileDescriptorSet (what the server and client load)\n- `unicomm-grpc.json`: mock server config; every method already has an example response\n\n## Run it\n\n```sh\n# 1. serve the mock (plaintext h2c here; drop --h2c for post-quantum TLS)\nunicomm grpc serve --config unicomm-grpc.json --h2c\n\n# 2. call it\nunicomm grpc call --config unicomm-grpc.json --insecure-plaintext {key} -d '{req}'\n\n# 3. see an example request for any method\nunicomm grpc example --config unicomm-grpc.json {key} --fill\n\n# 4. smoke-call every unary method\nunicomm grpc call {listen} --config unicomm-grpc.json --insecure-plaintext --all\n\n# 5. inspect\nunicomm grpc info unicomm-grpc.json\n```\n", p.origin, from.map(|f| format!(" {f}")).unwrap_or_default());
    std::fs::write(out.join("README.md"), readme)?;
    let mut s = source::summary(&w, out);
    s.push_str("  README.md\n");
    Ok(s)
}
pub async fn init_cmd(o: &Opts) -> anyhow::Result<i32> {
    let [name] = o.pos.as_slice() else { bail!("init needs NAME") };
    let out = PathBuf::from(o.x.out.clone().unwrap_or_else(|| name.clone()));
    let mut c = o.call.clone(); c.print_kx = false;
    let mut a = pull_args(o); a.out = out.clone();
    print!("{}", init(name, o.x.from.as_deref(), &out, &c, &a).await?);
    Ok(0)
}

// ---- running calls -----------------------------------------------------------------------------------------------

#[derive(Debug)]
pub struct CallResult { pub responses: Vec<Value>, pub status: Option<(String, String)>, pub ms: u128 }
impl CallResult { pub fn ok(&self) -> bool { self.status.as_ref().map(|s| s.0 == "OK").unwrap_or(true) } }

/// One call with JSON in/out (used by collections and --all). A non-OK gRPC status is reported in the result, transport errors are Err.
pub async fn invoke(c: &Client, md: &MethodDescriptor, data: &[Value], o: &CallOptions) -> anyhow::Result<CallResult> {
    let t0 = Instant::now();
    let path = format!("/{}/{}", md.parent_service().full_name(), md.name());
    let inp = md.input();
    let mut msgs: Vec<Vec<u8>> = Vec::new();
    for v in data { msgs.push(DynamicMessage::deserialize(inp.clone(), v.clone()).map_err(|e| anyhow!("request does not match {}: {e}", inp.full_name()))?.encode_to_vec()); }
    if msgs.is_empty() && !md.is_client_streaming() { msgs.push(Vec::new()); }
    if !md.is_client_streaming() && msgs.len() != 1 { bail!("{} takes exactly one request message, got {}", md.name(), msgs.len()); }
    let mut call = match c.call(&path, o).await { Ok(c) => c, Err(st) => return Ok(CallResult { responses: vec![], status: Some((st.code.name().into(), st.message)), ms: t0.elapsed().as_millis() }) };
    for m in &msgs { if let Err(st) = call.send(m).await { return Ok(CallResult { responses: vec![], status: Some((st.code.name().into(), st.message)), ms: t0.elapsed().as_millis() }); } }
    call.close_send();
    let mut responses = Vec::new();
    let mut status = None;
    loop {
        match call.recv().await {
            Ok(Some(b)) => {
                let m = DynamicMessage::decode(md.output(), b.as_ref()).map_err(|e| anyhow!("response is not a valid {}: {e}", md.output().full_name()))?;
                responses.push(m.serialize_with_options(serde_json::value::Serializer, &SerializeOptions::new().skip_default_fields(true))?);
            }
            Ok(None) => break,
            Err(st) => { status = Some((st.code.name().to_string(), st.message)); break; }
        }
    }
    Ok(CallResult { responses, status, ms: t0.elapsed().as_millis() })
}

pub struct Row { pub method: String, pub status: String, pub ms: u128, pub ok: bool, pub detail: String }
pub struct AllReport { pub rows: Vec<Row> }
impl AllReport {
    pub fn ok(&self) -> bool { self.rows.iter().all(|r| r.ok) }
    pub fn table(&self) -> String {
        let w = self.rows.iter().map(|r| r.method.len()).max().unwrap_or(6).max(6);
        let mut s = format!("{:<w$}  {:<4}  {:<18}  {:>6}  {}\n", "METHOD", "", "STATUS", "MS", "DETAIL");
        for r in &self.rows { s.push_str(&format!("{:<w$}  {:<4}  {:<18}  {:>6}  {}\n", r.method, if r.ok { "PASS" } else { "FAIL" }, r.status, r.ms, r.detail)); }
        let pass = self.rows.iter().filter(|r| r.ok).count();
        s.push_str(&format!("{pass}/{} passed\n", self.rows.len()));
        s
    }
}

/// Smoke-calls every unary method with a filled example request.
pub async fn call_all(c: &Client, pool: &DescriptorPool, o: &CallOptions) -> anyhow::Result<AllReport> {
    let mut o = o.clone();
    if o.timeout.is_none() { o.timeout = Some(Duration::from_secs(5)); }
    o.print_kx = false;
    let mut rows = Vec::new();
    for m in user_methods(pool).into_iter().filter(|m| !m.is_client_streaming() && !m.is_server_streaming()) {
        let key = method_key(&m);
        let req = example(&m.input(), true);
        let r = match validate(&m.input(), &req) { Err(e) => Err(e), Ok(()) => invoke(c, &m, &[req], &o).await };
        rows.push(match r {
            Ok(r) => { let ok = r.ok() && r.responses.len() == 1; let detail = match &r.status { Some((_, msg)) => msg.clone(), None => r.responses.first().map(|v| { let s = v.to_string(); if s.len() > 60 { format!("{}...", &s[..60]) } else { s } }).unwrap_or_default() };
                Row { method: key, status: r.status.map(|s| s.0).unwrap_or_else(|| "OK".into()), ms: r.ms, ok, detail } }
            Err(e) => Row { method: key, status: "ERROR".into(), ms: 0, ok: false, detail: format!("{e:#}") },
        });
    }
    Ok(AllReport { rows })
}

// ---- collections -----------------------------------------------------------------------------------------------------

pub const COLLECTION_FILE: &str = "unicomm-grpc-calls.json";

fn read_calls(path: &Path) -> anyhow::Result<Value> {
    if !path.exists() { return Ok(json!({"calls": {}})); }
    serde_json::from_str(&std::fs::read_to_string(path)?).map_err(|e| anyhow!("{} is not valid JSON: {e}", path.display()))
}
pub fn collection_add(path: &Path, name: &str, entry: Value) -> anyhow::Result<()> {
    let mut v = read_calls(path)?;
    v["calls"].as_object_mut().ok_or_else(|| anyhow!("{}: \"calls\" must be an object", path.display()))?.insert(name.into(), entry);
    std::fs::write(path, serde_json::to_string_pretty(&v)? + "\n")?; Ok(())
}
pub fn collection_list(path: &Path) -> anyhow::Result<String> {
    let v = read_calls(path)?;
    let calls = v["calls"].as_object().cloned().unwrap_or_default();
    if calls.is_empty() { return Ok(format!("no saved calls in {} (add one: unicomm grpc collection add NAME HOST:PORT pkg.Svc/Method -d '{{}}')\n", path.display())); }
    let mut s = String::new();
    for (n, c) in calls { s.push_str(&format!("{n}  {} {}  {}\n", c["target"].as_str().unwrap_or(""), c["method"].as_str().unwrap_or(""), c["data"].as_array().map(|d| d.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(" ")).unwrap_or_default())); }
    Ok(s)
}
fn entry_options(e: &Value, base: &CallOptions) -> anyhow::Result<CallOptions> {
    let mut o = base.clone();
    if let Some(p) = e["policy"].as_str() { o.policy = crate::Policy::parse(p).ok_or_else(|| anyhow!("unknown policy {p:?}"))?; }
    if e["plaintext"] == true { o.plaintext = true; }
    if let Some(t) = e["timeout"].as_str() { o.timeout = Some(super::super::parse_duration(t)?); }
    if let Some(c) = e["cacert"].as_str() { o.cacert = Some(c.into()); }
    match &e["metadata"] { Value::Object(m) => for (k, v) in m { o.metadata.push((k.clone(), v.as_str().map(String::from).unwrap_or_else(|| v.to_string()))); }, Value::Array(a) => for x in a { if let Some((k, v)) = x.as_str().and_then(|s| s.split_once(':')) { o.metadata.push((k.trim().into(), v.trim().into())); } }, _ => {} }
    Ok(o)
}
/// Runs one saved call. Relative schema paths resolve against the calls file's directory.
pub async fn collection_run(path: &Path, name: &str, base: &CallOptions) -> anyhow::Result<CallResult> {
    let v = read_calls(path)?;
    let e = v["calls"].get(name).ok_or_else(|| { let names: Vec<String> = v["calls"].as_object().map(|o| o.keys().cloned().collect()).unwrap_or_default(); anyhow!("no saved call {name:?}; {}", suggest(name, &names)) })?;
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let o = entry_options(e, base)?;
    let target = e["target"].as_str().ok_or_else(|| anyhow!("saved call {name} has no target"))?;
    let method = e["method"].as_str().ok_or_else(|| anyhow!("saved call {name} has no method"))?;
    let data: Vec<Value> = match &e["data"] { Value::Array(a) => a.clone(), Value::Null => vec![], x => vec![x.clone()] };
    let pool = match e["config"].as_str().or(e["schema"].as_str()) {
        Some(s) => load_local(&dir.join(s).to_string_lossy())?.pool,
        None => { let c = Client::connect(target, &o).await?; let mut r = schema::Reflection::open(&c, &o).await?; let svcs = r.list_services().await?; drop(r); let names: Vec<&str> = svcs.iter().map(String::as_str).collect(); schema::pool_from_reflection(&c, &o, &names).await? }
    };
    let md = resolve_method(&pool, method)?;
    let mut o2 = o.clone(); o2.print_kx = false;
    let c = Client::connect(target, &o2).await?;
    invoke(&c, &md, &data, &o2).await
}

fn calls_path(o: &Opts) -> PathBuf { PathBuf::from(o.x.collection.clone().unwrap_or_else(|| COLLECTION_FILE.into())) }
pub async fn collection_cmd(o: &Opts) -> anyhow::Result<i32> {
    let Some((sub, rest)) = o.pos.split_first() else { bail!("collection needs add|list|run") };
    let path = calls_path(o);
    match (sub.as_str(), rest) {
        ("list", _) => { print!("{}", collection_list(&path)?); Ok(0) }
        ("add", [name, target, method]) => {
            let mut data = Vec::new();
            for d in &o.data { match d { super::super::Src::Text(t) => data.extend(json_stream_text(t)?), super::super::Src::Stdin => bail!("collection add: -d - is not supported, use -d @file") } }
            let mut e = json!({"target": target, "method": method, "data": data});
            if !o.call.metadata.is_empty() { e["metadata"] = Value::Object(o.call.metadata.iter().map(|(k, v)| (k.clone(), json!(v))).collect()); }
            e["policy"] = json!(match o.call.policy { crate::Policy::Hybrid => "hybrid", crate::Policy::PqRequired => "pq-required", crate::Policy::Cnsa2 => "cnsa2", crate::Policy::Classical => "classical" });
            if o.call.plaintext { e["plaintext"] = json!(true); }
            if let Some(t) = o.call.timeout { e["timeout"] = json!(format!("{}ms", t.as_millis())); }
            if let Some(s) = o.x.config.as_ref().or(o.x.schema.as_ref()) { e["config"] = json!(s); }
            collection_add(&path, name, e)?;
            println!("saved {name} in {}", path.display()); Ok(0)
        }
        ("run", names) => {
            let list: Vec<String> = if o.x.all || names.is_empty() { read_calls(&path)?["calls"].as_object().map(|c| c.keys().cloned().collect()).unwrap_or_default() } else { names.to_vec() };
            if list.is_empty() { bail!("no saved calls in {}", path.display()); }
            let mut bad = 0;
            for n in list {
                match collection_run(&path, &n, &o.call).await {
                    Ok(r) => { println!("{n}: {} ({} ms)", r.status.as_ref().map(|s| format!("{} {}", s.0, s.1)).unwrap_or_else(|| "OK".into()), r.ms); for v in &r.responses { println!("{}", if o.pretty { serde_json::to_string_pretty(v)? } else { v.to_string() }); } if !r.ok() { bad += 1; } }
                    Err(e) => { println!("{n}: ERROR {e:#}"); bad += 1; }
                }
            }
            Ok(if bad == 0 { 0 } else { 1 })
        }
        _ => bail!("usage: collection add NAME HOST:PORT pkg.Svc/Method [-d JSON] | list | run NAME|--all"),
    }
}
fn json_stream_text(t: &str) -> anyhow::Result<Vec<Value>> { serde_json::Deserializer::from_str(t).into_iter::<Value>().collect::<Result<_, _>>().map_err(|e| anyhow!("bad JSON in -d: {e}")) }

// ---- hooks into call ----------------------------------------------------------------------------------------------------

/// Runs before call_cmd: resolves --config/--schema/SOURCE into o.desc/o.proto and the target, and handles --template and --all.
/// Returns Some(exit code) when the command is fully handled here.
pub async fn pre_call(o: &mut Opts) -> anyhow::Result<Option<i32>> {
    let mut schema_src = o.x.config.clone().or_else(|| o.x.schema.clone());
    if schema_src.is_none() && o.pos.len() == 2 && is_local(&o.pos[0]) { schema_src = Some(o.pos.remove(0)); o.pos.insert(0, String::new()); }
    let mut listen = None;
    if let Some(s) = &schema_src {
        let l = load_local(s)?;
        listen = l.listen();
        if let Some(d) = &l.desc_path { o.desc = Some(d.to_string_lossy().into()); } else if let Some(p) = &l.proto_path { o.proto = Some(p.to_string_lossy().into()); }
    }
    let have_schema = schema_src.is_some();
    let want_all = o.x.all;
    let want_tpl = o.x.template;
    if !(have_schema || want_all || want_tpl) { return Ok(None); }
    // normalise positionals to [addr, method] (method absent for --all)
    let need_method = !want_all;
    let mut pos = std::mem::take(&mut o.pos);
    if pos.first().map(|s| s.is_empty()).unwrap_or(false) { pos.remove(0); }
    let addr: Option<String> = match (pos.len(), need_method) {
        (2, true) | (1, false) => Some(pos.remove(0)),
        (1, true) | (0, false) => listen.clone(),
        _ => None,
    };
    if want_tpl {
        let method = pos.first().cloned().ok_or_else(|| Usage_("--template needs a method".into()))?;
        let (pool, _) = pool_for(o, addr.as_deref()).await?;
        println!("{}", serde_json::to_string_pretty(&example_for(&pool, &method, o.x.fill)?)?);
        return Ok(Some(0));
    }
    if want_all {
        let addr = addr.ok_or_else(|| Usage_("--all needs HOST:PORT (or a --config whose listen address is the target)".into()))?;
        let (pool, _) = pool_for(o, if o.desc.is_some() || o.proto.is_some() { None } else { Some(addr.as_str()) }).await?;
        let mut co = o.call.clone(); co.print_kx = false;
        let c = Client::connect(&addr, &co).await?;
        let rep = call_all(&c, &pool, &co).await?;
        print!("{}", rep.table());
        return Ok(Some(if rep.ok() { 0 } else { 1 }));
    }
    // plain call with a local schema: [addr?] method
    let Some(method) = pos.first().cloned() else { return Err(Usage_("call needs [HOST:PORT] pkg.Service/Method".into()).into()) };
    let Some(addr) = addr else { return Err(Usage_("no target: give HOST:PORT, or use a config with a \"listen\" address".into()).into()) };
    o.pos = vec![addr, method];
    Ok(None)
}
#[allow(non_snake_case)]
fn Usage_(m: String) -> super::super::Usage { super::super::Usage(m) }

// ---- verify (client of the serve admin endpoint POST /verify) ---------------------------------------------------------

/// POSTs JSON to http(s)://host:port/path. http:// speaks HTTP/1.1 directly; https:// goes through the system curl.
pub async fn http_post_json(url: &str, body: &Value) -> anyhow::Result<(u16, String)> {
    let payload = body.to_string();
    if let Some(rest) = url.strip_prefix("http://") {
        let (hostport, path) = rest.split_once('/').map(|(h, p)| (h, format!("/{p}"))).unwrap_or((rest, "/".into()));
        let mut s = tokio::net::TcpStream::connect(hostport).await.map_err(|e| anyhow!("cannot reach admin endpoint {hostport}: {e}"))?;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        s.write_all(format!("POST {path} HTTP/1.1\r\nHost: {hostport}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}", payload.len()).as_bytes()).await?;
        let mut raw = Vec::new(); s.read_to_end(&mut raw).await?;
        let text = String::from_utf8_lossy(&raw).to_string();
        let (head, b) = text.split_once("\r\n\r\n").ok_or_else(|| anyhow!("malformed HTTP response from {hostport}"))?;
        let code: u16 = head.split_whitespace().nth(1).and_then(|c| c.parse().ok()).ok_or_else(|| anyhow!("malformed HTTP status line"))?;
        let mut body_text = b.to_string();
        if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
            let mut out = String::new(); let mut rest = b;
            while let Some((len, tail)) = rest.split_once("\r\n") { let n = usize::from_str_radix(len.trim(), 16).unwrap_or(0); if n == 0 || tail.len() < n { break; } out.push_str(&tail[..n]); rest = tail[n..].trim_start_matches("\r\n"); }
            body_text = out;
        }
        return Ok((code, body_text));
    }
    let o = tokio::process::Command::new("curl").args(["-sS", "-X", "POST", "-H", "content-type: application/json", "--data", &payload, "-w", "\n%{http_code}", url]).output().await.map_err(|e| anyhow!("cannot run curl: {e}"))?;
    if !o.status.success() { bail!("POST {url} failed: {}", String::from_utf8_lossy(&o.stderr).trim()); }
    let t = String::from_utf8_lossy(&o.stdout).to_string();
    let (b, c) = t.rsplit_once('\n').unwrap_or((&t, "0"));
    Ok((c.trim().parse().unwrap_or(0), b.to_string()))
}

/// Asks the admin endpoint whether method was called (matching) a number of times within [at_least, at_most] (default: at least once).
/// Returns the endpoint's {"pass","count","matching"}.
pub async fn verify(admin: &str, method: &str, matching: Option<Value>, at_least: Option<u64>, at_most: Option<u64>) -> anyhow::Result<Value> {
    let mut times = Map::new();
    if let Some(n) = at_least { times.insert("atLeast".into(), json!(n)); }
    if let Some(n) = at_most { times.insert("atMost".into(), json!(n)); }
    if times.is_empty() { times.insert("atLeast".into(), json!(1)); }
    let m = method.trim_start_matches('/');
    let m = if m.contains('/') { m.to_string() } else { m.rsplit_once('.').map(|(a, b)| format!("{a}/{b}")).unwrap_or_else(|| m.to_string()) };
    let mut body = json!({"method": m, "times": times});
    if let Some(x) = matching { body["match"] = x; }
    let url = format!("{}/verify", admin.trim_end_matches('/'));
    let (code, text) = http_post_json(&url, &body).await?;
    if !(200..300).contains(&code) { bail!("{url} answered HTTP {code}: {}", text.trim()); }
    serde_json::from_str(&text).map_err(|e| anyhow!("{url} did not return JSON ({e}): {}", text.trim()))
}

pub async fn verify_cmd(o: &Opts) -> anyhow::Result<i32> {
    let method = match o.pos.as_slice() { [m] | [_, m] => m.clone(), _ => bail!("verify needs [HOST:PORT] pkg.Svc/Method and --admin URL") };
    let admin = o.x.admin.clone().ok_or_else(|| Usage_("verify needs --admin URL (the admin address of 'unicomm grpc serve')".into()))?;
    let matching = o.x.match_json.as_deref().map(|m| serde_json::from_str::<Value>(m).map_err(|e| anyhow!("--match is not JSON: {e}"))).transpose()?;
    let (lo, hi) = match o.x.times { Some(n) => (Some(n), Some(n)), None => (o.x.at_least, o.x.at_most) };
    let v = verify(&admin, &method, matching, lo, hi).await?;
    println!("{}", serde_json::to_string_pretty(&v)?);
    Ok(if v["pass"] == true { 0 } else { 1 })
}
