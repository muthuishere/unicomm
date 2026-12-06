//! `unicomm grpc` command line (see HELP).
use super::client::{CallOptions, Client, PolicyRefused};
use super::frame::{Code, Status};
use super::schema::{self, Reflection};
use crate::Policy;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use prost::Message;
use prost_reflect::{DescriptorPool, DynamicMessage, MessageDescriptor, SerializeOptions};
use std::io::Write;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt};

#[path = "gen/mod.rs"]
pub mod generate; // pull/init/info/example/collection (edition 2024 reserves the word gen)
use generate::tools;

pub const HELP: &str = "unicomm grpc: post-quantum gRPC client (grpcurl-style) over HTTP/2, no tonic.

  unicomm grpc call HOST:PORT pkg.Service/Method [-d JSON | -d @file | -d -]... [options]
  unicomm grpc list HOST:PORT [pkg.Service]            services (reflection) or the methods of one service
  unicomm grpc describe HOST:PORT pkg.Symbol           message, enum, service or method as .proto text
  unicomm grpc serve [options]                         run a gRPC server (echo/health/reflection; see: unicomm grpc serve --help)
  unicomm grpc health HOST:PORT [--service NAME] [--watch] [--count N]   grpc.health.v1 Check / Watch

call: -d takes inline JSON, @file or - (stdin). Several -d, or several JSON values in one (NDJSON), are several
  messages: needed for client-streaming and bidi; a unary or server-streaming call takes exactly one (none = {}).
  With -d - on a client-streaming or bidi method stdin is streamed line by line while responses print.
  --format json|proto-bin|text   output (default json, one object per line; --pretty to indent; --emit-defaults)
      proto-bin writes the raw message for unary, varint-length-delimited messages for server streaming.
Schema (first that is given, else server reflection v1 then v1alpha):
  --desc set.desc                FileDescriptorSet (protoc --descriptor_set_out=set.desc --include_imports)
  --proto file.proto [-I dir]    compiled with protoc (PROTOC env, PATH or /opt/homebrew/bin)
  --raw-hex HEX | --raw-base64 B64   no schema: send these bytes as the message (repeatable); responses print as hex/base64
Options:
  --policy hybrid|pq-required|cnsa2|classical   TLS policy (default hybrid); prints '* h2 key_exchange=... post_quantum=... policy=...'
  --cacert ca.pem                extra trusted CA (default certs/ca.pem if present)
  --insecure-plaintext           h2c without TLS; refused under pq-required and cnsa2
  -m, -H, --metadata key:value   request metadata (repeatable); keys ending in -bin take base64 values
  --timeout 5s|500ms|2m          deadline: sent as grpc-timeout and enforced locally
  --max-msg-size BYTES           largest message accepted/sent (default 4194304)
  --server-name NAME             SNI / certificate name if it differs from HOST
  -v                             show request/response headers and trailers
  -l                             (list SERVICE) show method signatures
Exit codes: 0 ok | 1 error | 2 usage | 3 policy refused (plaintext under a PQ policy) | 130 interrupted (Ctrl-C cancels the call)
  | 64 + gRPC status code for a non-OK status (NOT_FOUND = 69, UNAVAILABLE = 78, ...). health: 1 when not SERVING.
";

#[derive(Debug)]
struct Usage(String);
impl std::fmt::Display for Usage { fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.0) } }
impl std::error::Error for Usage {}
fn usage<T>(m: impl Into<String>) -> Result<T> { Err(Usage(m.into()).into()) }

#[derive(Clone, Copy, PartialEq, Debug)]
enum Format { Json, ProtoBin, Text }
enum Src { Text(String), Stdin }

struct Opts {
    call: CallOptions, desc: Option<String>, proto: Option<String>, includes: Vec<String>, raw_hex: Vec<String>, raw_b64: Vec<String>,
    data: Vec<Src>, format: Format, pretty: bool, emit_defaults: bool, service: Option<String>, watch: bool, count: Option<usize>, long: bool, pos: Vec<String>, x: tools::Extra,
}

/// "5s", "500ms", "2m", "1h", "1.5s"; a bare number is seconds.
pub fn parse_duration(s: &str) -> Result<Duration> {
    let s = s.trim();
    let (num, mult) = if let Some(n) = s.strip_suffix("ms") { (n, 0.001) } else if let Some(n) = s.strip_suffix('s') { (n, 1.0) } else if let Some(n) = s.strip_suffix('m') { (n, 60.0) }
        else if let Some(n) = s.strip_suffix('h') { (n, 3600.0) } else { (s, 1.0) };
    let v: f64 = num.trim().parse().map_err(|_| Usage(format!("bad duration {s:?} (use 5s, 500ms, 2m)")))?;
    if !(v > 0.0) || !v.is_finite() { return usage(format!("bad duration {s:?}")); }
    Ok(Duration::from_secs_f64(v * mult))
}

fn parse(args: Vec<String>) -> Result<Opts> {
    let mut o = Opts { call: CallOptions { print_kx: true, ..Default::default() }, desc: None, proto: None, includes: vec![], raw_hex: vec![], raw_b64: vec![], data: vec![],
        format: Format::Json, pretty: false, emit_defaults: false, service: None, watch: false, count: None, long: false, pos: vec![], x: Default::default() };
    let mut it = args.into_iter();
    while let Some(a) = it.next() {
        let (flag, inline) = match a.split_once('=') { Some((f, v)) if f.starts_with("--") => (f.to_string(), Some(v.to_string())), _ => (a.clone(), None) };
        let mut val = |name: &str| -> Result<String> { match inline.clone().or_else(|| it.next()) { Some(v) => Ok(v), None => usage(format!("{name} needs a value")) } };
        match flag.as_str() {
            "-v" | "--verbose" => o.call.verbose = true,
            "--insecure-plaintext" => o.call.plaintext = true,
            "--pretty" => o.pretty = true,
            "--emit-defaults" => o.emit_defaults = true,
            "--watch" => o.watch = true,
            "-l" => o.long = true,
            "--policy" => { let v = val("--policy")?; o.call.policy = Policy::parse(&v).ok_or_else(|| Usage(format!("unknown policy {v:?} (hybrid|pq-required|cnsa2|classical)")))?; }
            "--cacert" => o.call.cacert = Some(val("--cacert")?),
            "--timeout" => o.call.timeout = Some(parse_duration(&val("--timeout")?)?),
            "--max-msg-size" => o.call.max_message_size = val("--max-msg-size")?.parse().map_err(|_| Usage("--max-msg-size needs a number of bytes".into()))?,
            "--server-name" => o.call.server_name = Some(val("--server-name")?),
            "-m" | "-H" | "--metadata" => {
                let v = val("-m")?;
                let (k, x) = v.split_once(':').ok_or_else(|| Usage(format!("metadata must be key:value, got {v:?}")))?;
                o.call.metadata.push((k.trim().to_string(), x.trim_start().to_string()));
            }
            "-d" | "--data" => {
                let v = val("-d")?;
                o.data.push(if v == "-" { Src::Stdin } else if let Some(f) = v.strip_prefix('@') { Src::Text(std::fs::read_to_string(f).with_context(|| format!("cannot read {f}"))?) } else { Src::Text(v) });
            }
            "--format" => o.format = match val("--format")?.as_str() { "json" => Format::Json, "proto-bin" => Format::ProtoBin, "text" => Format::Text, x => return usage(format!("unknown format {x:?} (json|proto-bin|text)")) },
            "--desc" => o.desc = Some(val("--desc")?),
            "--proto" => o.proto = Some(val("--proto")?),
            "-I" | "--include" => o.includes.push(val("-I")?),
            "--raw-hex" => o.raw_hex.push(val("--raw-hex")?),
            "--raw-base64" => o.raw_b64.push(val("--raw-base64")?),
            "--service" => o.service = Some(val("--service")?),
            "--count" => o.count = Some(val("--count")?.parse().map_err(|_| Usage("--count needs a number".into()))?),
            f if tools::Extra::is_bool(f) => o.x.set_bool(f),
            f if tools::Extra::is_valued(f) => { let v = val(f)?; o.x.set(f, v); }
            f if f.starts_with('-') && f.len() > 1 => return usage(format!("unknown option {f}")),
            _ => o.pos.push(a),
        }
    }
    Ok(o)
}

fn unhex(s: &str) -> Result<Vec<u8>> {
    let s: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if s.len() % 2 != 0 { bail!("--raw-hex needs an even number of hex digits"); }
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).map_err(|_| anyhow!("bad hex digit in --raw-hex"))).collect()
}
fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

fn json_values(text: &str) -> Result<Vec<serde_json::Value>> {
    serde_json::Deserializer::from_str(text).into_iter::<serde_json::Value>().collect::<std::result::Result<_, _>>().map_err(|e| anyhow!("bad JSON in -d: {e}"))
}
fn encode_json(desc: &MessageDescriptor, v: serde_json::Value) -> Result<Vec<u8>> {
    Ok(DynamicMessage::deserialize(desc.clone(), v).map_err(|e| anyhow!("request does not match {}: {e}", desc.full_name()))?.encode_to_vec())
}

async fn schema_pool(o: &Opts, client: &mut Option<Client>, addr: &str, symbols: &[&str]) -> Result<DescriptorPool> {
    if let Some(d) = &o.desc { return schema::pool_from_desc(d); }
    if let Some(p) = &o.proto { return schema::pool_from_proto(p, &o.includes); }
    let c = connect(o, client, addr).await?.clone();
    schema::pool_from_reflection(&c, &o.call, symbols).await
}

async fn connect<'a>(o: &Opts, client: &'a mut Option<Client>, addr: &str) -> Result<&'a Client> {
    if client.is_none() { *client = Some(Client::connect(addr, &o.call).await?); }
    Ok(client.as_ref().unwrap())
}

fn render(o: &Opts, desc: &MessageDescriptor, bytes: &[u8]) -> Result<String> {
    let m = DynamicMessage::decode(desc.clone(), bytes).map_err(|e| anyhow!("response is not a valid {}: {e}", desc.full_name()))?;
    Ok(match o.format {
        Format::Text => if o.pretty { format!("{m:#}") } else { format!("{m}") },
        _ => {
            let v = m.serialize_with_options(serde_json::value::Serializer, &SerializeOptions::new().skip_default_fields(!o.emit_defaults))?;
            if o.pretty { serde_json::to_string_pretty(&v)? } else { serde_json::to_string(&v)? }
        }
    })
}

fn varint(mut n: usize, out: &mut Vec<u8>) { loop { let b = (n & 0x7f) as u8; n >>= 7; if n == 0 { out.push(b); break } out.push(b | 0x80); } }

fn report_status(o: &Opts, st: &Status) -> i32 {
    eprintln!("ERROR:\n  Code: {}\n  Message: {}", st.code.name(), st.message);
    if o.call.verbose { for (k, v) in &st.metadata { eprintln!("< {k}: {v}"); } }
    st.code.exit_code()
}

async fn call_cmd(o: Opts) -> Result<i32> {
    let mut o = o;
    if let Some(code) = tools::pre_call(&mut o).await? { return Ok(code); }
    let [addr, method] = o.pos.as_slice() else { return usage("call needs HOST:PORT and pkg.Service/Method") };
    let (addr, method) = (addr.clone(), method.clone());
    let raw = !o.raw_hex.is_empty() || !o.raw_b64.is_empty();
    let (svc, mname) = match method.trim_start_matches('/').rsplit_once('/') { Some((s, m)) => (s.to_string(), m.to_string()), None => match method.rsplit_once('.') { Some((s, m)) => (s.to_string(), m.to_string()), None => return usage("method must look like pkg.Service/Method") } };
    let path = format!("/{svc}/{mname}");
    let mut client = None;
    // schema
    let (md, in_desc, out_desc) = if raw { (None, None, None) } else {
        let pool = schema_pool(&o, &mut client, &addr, &[&svc]).await?;
        let s = pool.get_service_by_name(&svc).ok_or_else(|| { let all: Vec<String> = pool.services().map(|s| s.full_name().to_string()).collect(); anyhow!("service {svc} not found in the schema; {}", schema_suggest(&svc, &all)) })?;
        let m = s.methods().find(|m| m.name() == mname).ok_or_else(|| { let all: Vec<String> = s.methods().map(|m| m.name().to_string()).collect(); anyhow!("method {mname} not found in {svc}; {}", schema_suggest(&mname, &all)) })?;
        let (i, u) = (m.input(), m.output());
        (Some(m), Some(i), Some(u))
    };
    // request messages
    let client_streaming = md.as_ref().map(|m| m.is_client_streaming()).unwrap_or(true);
    let stdin_stream = client_streaming && !raw && o.data.iter().any(|s| matches!(s, Src::Stdin));
    let mut msgs: Vec<Vec<u8>> = Vec::new();
    if raw {
        if !o.data.is_empty() { return usage("--raw-hex/--raw-base64 cannot be combined with -d"); }
        for h in &o.raw_hex { msgs.push(unhex(h)?); }
        for b in &o.raw_b64 { msgs.push(base64::engine::general_purpose::STANDARD.decode(b.trim()).map_err(|_| anyhow!("--raw-base64 is not valid base64"))?); }
    } else {
        let d = in_desc.as_ref().unwrap();
        for s in &o.data {
            match s {
                Src::Text(t) => for v in json_values(t)? { msgs.push(encode_json(d, v)?); },
                Src::Stdin if !stdin_stream => { let mut t = String::new(); tokio::io::stdin().read_to_string(&mut t).await?; for v in json_values(&t)? { msgs.push(encode_json(d, v)?); } }
                Src::Stdin => {}
            }
        }
        if o.data.is_empty() && !client_streaming { msgs.push(encode_json(d, serde_json::json!({}))?); }
        if !client_streaming && msgs.len() != 1 { return usage(format!("{svc}/{mname} is not client-streaming: it takes exactly one request message, got {}", msgs.len())); }
    }
    let c = connect(&o, &mut client, &addr).await?.clone();
    let call = match c.call(&path, &o.call).await { Ok(c) => c, Err(st) => return Ok(report_status(&o, &st)) };
    let (tx, mut rx) = call.split();
    let in_for_feed = in_desc.clone();
    let feeder = tokio::spawn(async move {
        for m in msgs { if tx.send(&m).await.is_err() { return; } }
        if stdin_stream {
            let mut lines = tokio::io::BufReader::new(tokio::io::stdin()).lines();
            while let Ok(Some(l)) = lines.next_line().await {
                if l.trim().is_empty() { continue; }
                let enc = json_values(&l).and_then(|vs| vs.into_iter().map(|v| encode_json(in_for_feed.as_ref().unwrap(), v)).collect::<Result<Vec<_>>>());
                match enc { Ok(ms) => for m in ms { if tx.send(&m).await.is_err() { return; } }, Err(e) => { eprintln!("unicomm grpc: {e:#} (closing the request stream)"); return; } }
            }
        }
    });
    let server_streaming = md.as_ref().map(|m| m.is_server_streaming()).unwrap_or(false);
    let out = std::io::stdout();
    loop {
        let r = tokio::select! {
            r = rx.recv() => r,
            _ = tokio::signal::ctrl_c() => { feeder.abort(); drop(rx); eprintln!("^C: call cancelled"); return Ok(130); }
        };
        match r {
            Ok(Some(b)) => {
                let mut w = out.lock();
                if raw { if o.raw_b64.is_empty() { writeln!(w, "{}", hex(&b))? } else { writeln!(w, "{}", base64::engine::general_purpose::STANDARD.encode(&b))? } }
                else if o.format == Format::ProtoBin {
                    if server_streaming { let mut v = Vec::new(); varint(b.len(), &mut v); w.write_all(&v)?; }
                    w.write_all(&b)?;
                } else { writeln!(w, "{}", render(&o, out_desc.as_ref().unwrap(), &b)?)?; }
                w.flush()?;
            }
            Ok(None) => { if o.call.verbose { if let Some(st) = rx.status() { for (k, v) in &st.metadata { eprintln!("< {k}: {v}"); } } } feeder.abort(); return Ok(0); }
            Err(st) => { feeder.abort(); return Ok(report_status(&o, &st)); }
        }
    }
}

async fn list_cmd(o: Opts) -> Result<i32> {
    if o.pos.is_empty() || o.pos.len() > 2 { return usage("list needs HOST:PORT [pkg.Service]"); }
    let addr = o.pos[0].clone();
    let mut client = None;
    if let Some(svc) = o.pos.get(1) {
        let pool = schema_pool(&o, &mut client, &addr, &[svc]).await?;
        let s = pool.get_service_by_name(svc).ok_or_else(|| anyhow!("service {svc} not found"))?;
        for m in s.methods() {
            if o.long { println!("{}/{} ({}{}) returns ({}{})", svc, m.name(), if m.is_client_streaming() { "stream " } else { "" }, m.input().full_name(), if m.is_server_streaming() { "stream " } else { "" }, m.output().full_name()); }
            else { println!("{}/{}", svc, m.name()); }
        }
    } else if o.desc.is_some() || o.proto.is_some() {
        let pool = schema_pool(&o, &mut client, &addr, &[]).await?;
        for s in pool.services() { println!("{}", s.full_name()); }
    } else {
        let c = connect(&o, &mut client, &addr).await?.clone();
        for s in Reflection::open(&c, &o.call).await?.list_services().await? { println!("{s}"); }
    }
    Ok(0)
}

async fn describe_cmd(o: Opts) -> Result<i32> {
    let [addr, sym] = o.pos.as_slice() else { return usage("describe needs HOST:PORT and a symbol") };
    let sym = sym.trim_start_matches('.').to_string();
    let mut client = None;
    // a method symbol (pkg.Svc/Method or pkg.Svc.Method) is looked up through its service
    let lookup = sym.rsplit_once('/').map(|(s, _)| s.to_string()).unwrap_or_else(|| sym.clone());
    let pool = schema_pool(&o, &mut client, addr, &[&lookup]).await?;
    print!("{}", schema::describe_symbol(&pool, &sym)?);
    Ok(0)
}

#[derive(Clone, PartialEq, prost::Message)]
struct HealthCheckRequest { #[prost(string, tag = "1")] service: String }
#[derive(Clone, PartialEq, prost::Message)]
struct HealthCheckResponse { #[prost(int32, tag = "1")] status: i32 }
fn serving_name(n: i32) -> &'static str { match n { 1 => "SERVING", 2 => "NOT_SERVING", 3 => "SERVICE_UNKNOWN", _ => "UNKNOWN" } }

async fn health_cmd(o: Opts) -> Result<i32> {
    let [addr] = o.pos.as_slice() else { return usage("health needs HOST:PORT") };
    let mut client = None;
    let c = connect(&o, &mut client, addr).await?.clone();
    let req = HealthCheckRequest { service: o.service.clone().unwrap_or_default() }.encode_to_vec();
    let line = |b: &[u8]| -> Result<i32> {
        let r = HealthCheckResponse::decode(b)?;
        println!("{}", serde_json::json!({"status": serving_name(r.status)}));
        Ok(r.status)
    };
    if !o.watch {
        return Ok(match c.unary("/grpc.health.v1.Health/Check", &req, &o.call).await {
            Ok(b) => if line(&b)? == 1 { 0 } else { 1 },
            Err(st) => report_status(&o, &st),
        });
    }
    let mut call = match c.call("/grpc.health.v1.Health/Watch", &o.call).await { Ok(c) => c, Err(st) => return Ok(report_status(&o, &st)) };
    if let Err(st) = call.send(&req).await { return Ok(report_status(&o, &st)); }
    call.close_send();
    let (mut n, mut last) = (0usize, 0);
    loop {
        let r = tokio::select! { r = call.recv() => r, _ = tokio::signal::ctrl_c() => return Ok(130) };
        match r {
            Ok(Some(b)) => { last = line(&b)?; n += 1; if o.count.map(|c| n >= c).unwrap_or(false) { return Ok(if last == 1 { 0 } else { 1 }); } }
            Ok(None) => return Ok(if last == 1 { 0 } else { 1 }),
            Err(st) => return Ok(report_status(&o, &st)),
        }
    }
}

/// Runs the CLI and returns the process exit code (nothing is printed for success except the command's output).
pub async fn main_with(args: Vec<String>) -> i32 {
    if args.is_empty() { eprint!("{HELP}"); return 2; }
    if args.iter().any(|a| a == "-h" || a == "--help" || a == "help") { print!("{HELP}{}", tools::HELP); return 0; }
    let mut args = args;
    let cmd = args.remove(0);
    let r = async {
        let o = parse(args)?;
        match cmd.as_str() {
            "call" => call_cmd(o).await,
            "list" => list_cmd(o).await,
            "describe" => describe_cmd(o).await,
            "health" => health_cmd(o).await,
            "pull" => tools::pull_cmd(&o).await,
            "init" => tools::init_cmd(&o).await,
            "info" => tools::info_cmd(&o).await,
            "example" => tools::example_cmd(&o).await,
            "collection" => tools::collection_cmd(&o).await,
            "verify" => tools::verify_cmd(&o).await,
            c => usage(format!("unknown command {c:?}; {}", schema_suggest(c, &["call", "list", "describe", "health", "serve", "pull", "init", "info", "example", "collection", "verify"].map(String::from)))),
        }
    }.await;
    match r {
        Ok(c) => c,
        Err(e) => {
            if let Some(u) = e.downcast_ref::<Usage>() { eprintln!("unicomm grpc: {u}\nsee: unicomm grpc --help"); 2 }
            else if let Some(p) = e.downcast_ref::<PolicyRefused>() { eprintln!("* refused: {p}"); 3 }
            else if let Some(s) = e.downcast_ref::<Status>() { report_status_plain(s) }
            else { eprintln!("unicomm grpc: {e:#}"); 1 }
        }
    }
}
fn schema_suggest(want: &str, have: &[String]) -> String { generate::config::suggest(want, have) }
fn report_status_plain(st: &Status) -> i32 { eprintln!("unicomm grpc: {st}"); if st.code == Code::Ok { 1 } else { st.code.exit_code() } }
