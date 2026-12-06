//! `unicomm codec` command line.
use super::*;
use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use std::collections::HashMap;
use std::io::{Read, Write};

const HELP: &str = "unicomm codec: convert between wire codecs and pack/unpack the UniComm envelope

USAGE
  unicomm codec encode   --from json --to <codec|flatbuffers-envelope> [opts]   JSON text in, encoded bytes out
  unicomm codec decode   --from <codec> [--to json] [opts]                      encoded bytes in, JSON text out
  unicomm codec convert  --from <codec> --to <codec> [opts]                     any codec to any codec
  unicomm codec envelope pack   --op NAME [--kind request] [--codec json] [--id N] [--corr N] [--frame]   JSON in, envelope out
  unicomm codec envelope unpack [--frame]                                       envelope in, JSON description out
  unicomm codec list                                                            codecs and what each is for

OPTIONS
  --in FILE|-          input file (default: stdin)
  --in-hex | --in-base64   input is hex / base64 text instead of raw bytes
  --hex | --base64     print binary output as hex / base64 instead of raw bytes
  --desc FILE          protobuf descriptor set (protoc --descriptor_set_out --include_imports); no protoc needed
  --proto FILE         .proto file, compiled with protoc (must be installed)
  --type pkg.Msg       protobuf message type
  --max BYTES          maximum frame/envelope size (default 16777216)
  -h, --help

Codec names: raw, flatbuffers, protobuf, json, msgpack, cbor. Errors go to stderr with a nonzero exit.";

struct Args { pos: Vec<String>, flags: HashMap<String, String>, bools: Vec<String> }
const BOOL_FLAGS: &[&str] = &["hex", "base64", "in-hex", "in-base64", "frame", "help", "h"];
fn parse(args: &[String]) -> Result<Args> {
    let (mut pos, mut flags, mut bools) = (vec![], HashMap::new(), vec![]);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "-" || !a.starts_with('-') { pos.push(a.clone()); continue; }
        let k = a.trim_start_matches('-').to_string();
        if let Some((k, v)) = k.split_once('=') { flags.insert(k.into(), v.into()); }
        else if BOOL_FLAGS.contains(&k.as_str()) { bools.push(k); }
        else { flags.insert(k.clone(), it.next().ok_or_else(|| anyhow!("--{k} needs a value"))?.clone()); }
    }
    Ok(Args { pos, flags, bools })
}
impl Args {
    fn has(&self, k: &str) -> bool { self.bools.iter().any(|b| b == k) }
    fn get(&self, k: &str) -> Option<&str> { self.flags.get(k).map(|s| s.as_str()) }
    fn codec(&self, k: &str, default: Option<Codec>) -> Result<Codec> {
        match self.get(k) {
            Some(s) => Codec::from_name(s).ok_or_else(|| anyhow!("unknown codec {s:?} for --{k}; try: raw, flatbuffers, protobuf, json, msgpack, cbor")),
            None => default.ok_or_else(|| anyhow!("--{k} is required")),
        }
    }
    fn num(&self, k: &str) -> Result<u64> { self.get(k).map(|s| s.parse().with_context(|| format!("--{k} must be a number"))).transpose().map(|v| v.unwrap_or(0)) }
    fn max(&self) -> Result<usize> { Ok(self.get("max").map(|s| s.parse()).transpose().context("--max must be a number")?.unwrap_or(DEFAULT_MAX_FRAME)) }
    fn input(&self) -> Result<Vec<u8>> {
        let mut b = Vec::new();
        match self.get("in") {
            None | Some("-") => { std::io::stdin().read_to_end(&mut b)?; }
            Some(p) => b = std::fs::read(p).with_context(|| format!("reading {p}"))?,
        }
        if self.has("in-hex") { return Ok(hex_decode(std::str::from_utf8(&b)?.trim())?); }
        if self.has("in-base64") { return Ok(base64::engine::general_purpose::STANDARD.decode(std::str::from_utf8(&b)?.trim()).context("input is not base64")?); }
        Ok(b)
    }
    fn options(&self) -> Result<Options> {
        let schema = match (self.get("desc"), self.get("proto")) {
            (Some(d), _) => Some(Schema::from_descriptor_set(&std::fs::read(d).with_context(|| format!("reading {d}"))?)?),
            (None, Some(p)) => Some(Schema::from_proto_file(std::path::Path::new(p))?),
            _ => None,
        };
        Ok(Options { schema, message: self.get("type").map(String::from) })
    }
    fn out(&self, bytes: &[u8]) -> Result<()> {
        let mut o = std::io::stdout().lock();
        if self.has("hex") { writeln!(o, "{}", hex_encode(bytes))?; }
        else if self.has("base64") { writeln!(o, "{}", base64::engine::general_purpose::STANDARD.encode(bytes))?; }
        else { o.write_all(bytes)?; }
        o.flush()?;
        Ok(())
    }
}

fn hex_encode(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }
fn hex_decode(s: &str) -> Result<Vec<u8>> {
    let s: String = s.split_whitespace().collect();
    if s.len() % 2 != 0 || !s.is_ascii() { bail!("input is not valid hex"); }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| anyhow!("input is not valid hex"))).collect()
}

pub(super) fn run(args: Vec<String>) -> Result<()> {
    let a = parse(&args)?;
    let Some(cmd) = a.pos.first().map(|s| s.as_str()) else { println!("{HELP}"); return Ok(()); };
    if a.has("help") || a.has("h") || cmd == "help" { println!("{HELP}"); return Ok(()); }
    match cmd {
        "list" => {
            for c in Codec::ALL { println!("{:<12} {}", c.name(), c.description()); }
            println!("{:<12} {}", "flatbuffers-envelope", "encode target: payload packed in the UniComm.Wire.Message envelope (see: envelope pack)");
            Ok(())
        }
        "encode" | "decode" | "convert" => {
            let from = a.codec("from", if cmd == "encode" { Some(Codec::Json) } else { None })?;
            let to_name = a.get("to").unwrap_or(if cmd == "decode" { "json" } else { "" }).to_string();
            if to_name.is_empty() { bail!("--to is required"); }
            let opts = a.options()?;
            let v = decode(from, &a.input()?, &opts).with_context(|| format!("decoding input as {}", from.name()))?;
            if to_name == "flatbuffers-envelope" {
                let env = Envelope::new(Kind::Data, "", Codec::Json, encode(Codec::Json, &v, &opts)?);
                return a.out(&env.to_frame(a.max()?).map(|f| if a.has("frame") { f } else { env.encode() })?);
            }
            let to = Codec::from_name(&to_name).ok_or_else(|| anyhow!("unknown codec {to_name:?} for --to; try: raw, flatbuffers, protobuf, json, msgpack, cbor, flatbuffers-envelope"))?;
            if to == Codec::Json { let mut s = serde_json::to_vec(&v)?; s.push(b'\n'); return a.out(&s); }
            a.out(&encode(to, &v, &opts).with_context(|| format!("encoding as {}", to.name()))?)
        }
        "envelope" => match a.pos.get(1).map(|s| s.as_str()) {
            Some("pack") => {
                let codec = a.codec("codec", Some(Codec::Json))?;
                let kind = match a.get("kind") { Some(k) => Kind::from_name(k).ok_or_else(|| anyhow!("unknown kind {k:?}; try: request, response, event, data, end, error, cancel"))?, None => Kind::Request };
                let opts = a.options()?;
                let input = a.input()?;
                // payload is the JSON input encoded with --codec (raw: the input bytes as they are)
                let payload = if codec == Codec::Raw { input } else { encode(codec, &decode(Codec::Json, &input, &opts).context("envelope pack input must be JSON")?, &opts)? };
                let mut env = Envelope::new(kind, a.get("op").unwrap_or(""), codec, payload);
                env.id = a.num("id")?; env.correlation_id = a.num("corr")?;
                a.out(&if a.has("frame") { env.to_frame(a.max()?)? } else { env.encode() })
            }
            Some("unpack") => {
                let input = a.input()?;
                let max = a.max()?;
                let body = if a.has("frame") { decode_frame(&input, max)?.0 } else { &input[..] };
                let env = Envelope::decode(body)?;
                let opts = a.options()?;
                let payload = env.payload_value(&opts).unwrap_or_else(|_| serde_json::json!({"$base64": base64::engine::general_purpose::STANDARD.encode(&env.payload)}));
                let j = serde_json::json!({"version": env.version, "id": env.id, "correlation_id": env.correlation_id, "kind": env.kind.name(),
                    "operation": env.operation, "codec": env.codec.name(), "payload": payload});
                println!("{}", serde_json::to_string(&j)?);
                Ok(())
            }
            _ => bail!("usage: unicomm codec envelope pack|unpack ... (see --help)"),
        },
        other => bail!("unknown codec subcommand {other:?}; try: encode, decode, convert, envelope, list, --help"),
    }
}
