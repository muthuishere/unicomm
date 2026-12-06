//! Schema sources for dynamic calls: a FileDescriptorSet file, a .proto compiled with protoc, or server reflection
//! (grpc.reflection.v1, falling back to v1alpha). Plus a small .proto-style printer for `describe`.
use super::client::{CallOptions, Client};
use super::frame::Code;
use anyhow::{anyhow, bail, Context, Result};
use prost::Message;
use prost_reflect::{Cardinality, DescriptorPool, EnumDescriptor, Kind, MessageDescriptor, ServiceDescriptor};
use std::collections::{BTreeMap, BTreeSet};

/// Reflection wire messages (identical for v1 and v1alpha). Public so tests and servers can reuse them.
pub mod reflection {
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct ServerReflectionRequest {
        #[prost(string, tag = "1")] pub host: String,
        #[prost(oneof = "server_reflection_request::MessageRequest", tags = "3, 4, 5, 6, 7")]
        pub message_request: Option<server_reflection_request::MessageRequest>,
    }
    pub mod server_reflection_request {
        #[derive(Clone, PartialEq, prost::Oneof)]
        pub enum MessageRequest {
            #[prost(string, tag = "3")] FileByFilename(String),
            #[prost(string, tag = "4")] FileContainingSymbol(String),
            #[prost(message, tag = "5")] FileContainingExtension(super::ExtensionRequest),
            #[prost(string, tag = "6")] AllExtensionNumbersOfType(String),
            #[prost(string, tag = "7")] ListServices(String),
        }
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct ExtensionRequest {
        #[prost(string, tag = "1")] pub containing_type: String,
        #[prost(int32, tag = "2")] pub extension_number: i32,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct ServerReflectionResponse {
        #[prost(string, tag = "1")] pub valid_host: String,
        #[prost(message, optional, tag = "2")] pub original_request: Option<ServerReflectionRequest>,
        #[prost(oneof = "server_reflection_response::MessageResponse", tags = "4, 5, 6, 7")]
        pub message_response: Option<server_reflection_response::MessageResponse>,
    }
    pub mod server_reflection_response {
        #[derive(Clone, PartialEq, prost::Oneof)]
        pub enum MessageResponse {
            #[prost(message, tag = "4")] FileDescriptorResponse(super::FileDescriptorResponse),
            #[prost(message, tag = "5")] AllExtensionNumbersResponse(super::ExtensionNumberResponse),
            #[prost(message, tag = "6")] ListServicesResponse(super::ListServiceResponse),
            #[prost(message, tag = "7")] ErrorResponse(super::ErrorResponse),
        }
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct FileDescriptorResponse { #[prost(bytes = "vec", repeated, tag = "1")] pub file_descriptor_proto: Vec<Vec<u8>> }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct ExtensionNumberResponse {
        #[prost(string, tag = "1")] pub base_type_name: String,
        #[prost(int32, repeated, tag = "2")] pub extension_number: Vec<i32>,
    }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct ListServiceResponse { #[prost(message, repeated, tag = "1")] pub service: Vec<ServiceResponse> }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct ServiceResponse { #[prost(string, tag = "1")] pub name: String }
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct ErrorResponse {
        #[prost(int32, tag = "1")] pub error_code: i32,
        #[prost(string, tag = "2")] pub error_message: String,
    }
}
use reflection::{server_reflection_request::MessageRequest as Req, server_reflection_response::MessageResponse as Resp, *};

/// Reads a FileDescriptorSet (protoc --descriptor_set_out=x.desc --include_imports).
pub fn pool_from_desc(path: &str) -> Result<DescriptorPool> {
    let bytes = std::fs::read(path).with_context(|| format!("cannot read descriptor set {path}"))?;
    DescriptorPool::decode(bytes.as_slice()).map_err(|e| anyhow!("{path} is not a valid FileDescriptorSet (build it with protoc --include_imports): {e}"))
}

/// Finds protoc: $PROTOC, then PATH, then the usual Homebrew/system spots.
pub fn find_protoc() -> Option<std::path::PathBuf> {
    if let Ok(p) = std::env::var("PROTOC") { if !p.is_empty() { return Some(p.into()); } }
    let path = std::env::var_os("PATH").unwrap_or_default();
    for d in std::env::split_paths(&path).chain(["/opt/homebrew/bin", "/usr/local/bin", "/usr/bin"].map(std::path::PathBuf::from)) {
        let c = d.join(if cfg!(windows) { "protoc.exe" } else { "protoc" });
        if c.is_file() { return Some(c); }
    }
    None
}

/// Compiles a .proto with protoc (-I dirs; the file's own directory is added when no include contains it).
pub fn pool_from_proto(file: &str, includes: &[String]) -> Result<DescriptorPool> {
    let protoc = find_protoc().ok_or_else(|| anyhow!("protoc not found (set PROTOC, install protobuf, or pass --desc set.desc built with: protoc --descriptor_set_out=set.desc --include_imports x.proto; or use server reflection)"))?;
    let file_abs = std::fs::canonicalize(file).with_context(|| format!("cannot read {file}"))?;
    let mut incs: Vec<std::path::PathBuf> = includes.iter().map(|i| std::fs::canonicalize(i).with_context(|| format!("bad include dir {i}"))).collect::<Result<_>>()?;
    if !incs.iter().any(|i| file_abs.starts_with(i)) { incs.push(file_abs.parent().unwrap().to_path_buf()); }
    let rel = incs.iter().find_map(|i| file_abs.strip_prefix(i).ok()).unwrap().to_path_buf();
    let out = std::env::temp_dir().join(format!("unicomm-grpc-{}-{}.desc", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)));
    let mut cmd = std::process::Command::new(&protoc);
    for i in &incs { cmd.arg(format!("-I{}", i.display())); }
    cmd.arg(format!("--descriptor_set_out={}", out.display())).arg("--include_imports").arg(&rel);
    let o = cmd.output().with_context(|| format!("cannot run {}", protoc.display()))?;
    if !o.status.success() { bail!("protoc failed for {file}: {}", String::from_utf8_lossy(&o.stderr).trim()); }
    let bytes = std::fs::read(&out)?;
    let _ = std::fs::remove_file(&out);
    DescriptorPool::decode(bytes.as_slice()).map_err(|e| anyhow!("protoc output not usable: {e}"))
}

/// One open ServerReflectionInfo stream (v1 or v1alpha).
pub struct Reflection { call: super::client::Call, pub version: &'static str }

impl Reflection {
    /// Opens a reflection stream: v1 first, v1alpha when the server says UNIMPLEMENTED.
    pub async fn open(client: &Client, o: &CallOptions) -> Result<Reflection> {
        let mut last = None;
        for (version, path) in [("v1", "/grpc.reflection.v1.ServerReflection/ServerReflectionInfo"), ("v1alpha", "/grpc.reflection.v1alpha.ServerReflection/ServerReflectionInfo")] {
            let mut r = Reflection { call: client.call(path, o).await?, version };
            // probe with list_services: an UNIMPLEMENTED server answers on the first receive
            match r.ask(Req::ListServices(String::new())).await {
                Ok(_) => return Ok(r),
                Err(e) if e.downcast_ref::<super::frame::Status>().map(|s| s.code == Code::Unimplemented).unwrap_or(false) => last = Some(e),
                Err(e) => return Err(e),
            }
        }
        Err(last.unwrap().context("server does not implement gRPC reflection (v1 or v1alpha); pass --desc or --proto"))
    }

    async fn ask(&mut self, req: Req) -> Result<Resp> {
        let m = ServerReflectionRequest { host: String::new(), message_request: Some(req) };
        self.call.send(&m.encode_to_vec()).await?;
        let Some(b) = self.call.recv().await? else { bail!("reflection stream ended") };
        let r = ServerReflectionResponse::decode(b.as_ref())?;
        match r.message_response { Some(Resp::ErrorResponse(e)) => bail!("reflection error {}: {}", e.error_code, e.error_message), Some(x) => Ok(x), None => bail!("empty reflection response") }
    }

    /// Fully qualified service names (including the reflection service itself).
    pub async fn list_services(&mut self) -> Result<Vec<String>> {
        match self.ask(Req::ListServices(String::new())).await? { Resp::ListServicesResponse(l) => Ok(l.service.into_iter().map(|s| s.name).collect()), _ => bail!("unexpected reflection response") }
    }

    /// Raw FileDescriptorProto bytes of the file declaring symbol and all its dependencies (dependencies first). Raw bytes keep
    /// options that prost-types cannot represent (google.api.http).
    pub async fn raw_files_for_symbol(&mut self, symbol: &str) -> Result<Vec<(String, Vec<u8>)>> {
        let mut files: BTreeMap<String, Vec<u8>> = BTreeMap::new();
        let add = |files: &mut BTreeMap<String, Vec<u8>>, r: Resp| -> Result<()> {
            let Resp::FileDescriptorResponse(f) = r else { bail!("unexpected reflection response") };
            for b in f.file_descriptor_proto { let fd = prost_types::FileDescriptorProto::decode(b.as_slice())?; files.insert(fd.name().to_string(), b); }
            Ok(())
        };
        let r = self.ask(Req::FileContainingSymbol(symbol.to_string())).await.with_context(|| format!("reflection lookup of {symbol}"))?;
        add(&mut files, r)?;
        loop {
            let missing: Vec<String> = files.values().flat_map(|b| prost_types::FileDescriptorProto::decode(b.as_slice()).map(|f| f.dependency).unwrap_or_default()).filter(|d| !files.contains_key(d)).collect::<BTreeSet<_>>().into_iter().collect();
            if missing.is_empty() { break; }
            for m in missing { let r = self.ask(Req::FileByFilename(m.clone())).await.with_context(|| format!("reflection lookup of file {m}"))?; add(&mut files, r)?; }
        }
        Ok(files.into_iter().collect())
    }

    /// Descriptor pool containing the file that declares symbol and all its dependencies.
    pub async fn pool_for_symbol(&mut self, symbol: &str) -> Result<DescriptorPool> {
        let mut files: BTreeMap<String, prost_types::FileDescriptorProto> = BTreeMap::new();
        let add = |files: &mut BTreeMap<String, prost_types::FileDescriptorProto>, r: Resp| -> Result<()> {
            let Resp::FileDescriptorResponse(f) = r else { bail!("unexpected reflection response") };
            for b in f.file_descriptor_proto { let fd = prost_types::FileDescriptorProto::decode(b.as_slice())?; files.insert(fd.name().to_string(), fd); }
            Ok(())
        };
        let r = self.ask(Req::FileContainingSymbol(symbol.to_string())).await.with_context(|| format!("reflection lookup of {symbol}"))?;
        add(&mut files, r)?;
        loop {
            let missing: Vec<String> = files.values().flat_map(|f| f.dependency.iter().cloned()).filter(|d| !files.contains_key(d)).collect::<BTreeSet<_>>().into_iter().collect();
            if missing.is_empty() { break; }
            for m in missing { let r = self.ask(Req::FileByFilename(m.clone())).await.with_context(|| format!("reflection lookup of file {m}"))?; add(&mut files, r)?; }
        }
        // topological order: dependencies first
        let mut ordered = Vec::new();
        let mut seen = BTreeSet::new();
        fn visit(n: &str, files: &BTreeMap<String, prost_types::FileDescriptorProto>, seen: &mut BTreeSet<String>, out: &mut Vec<prost_types::FileDescriptorProto>) {
            if !seen.insert(n.to_string()) { return; }
            if let Some(f) = files.get(n) { for d in &f.dependency { visit(d, files, seen, out); } out.push(f.clone()); }
        }
        for n in files.keys() { visit(n, &files, &mut seen, &mut ordered); }
        let mut pool = DescriptorPool::new();
        pool.add_file_descriptor_protos(ordered).map_err(|e| anyhow!("reflected descriptors are not valid: {e}"))?;
        Ok(pool)
    }
}

/// Merges the descriptors of several symbols into one pool.
pub async fn pool_from_reflection(client: &Client, o: &CallOptions, symbols: &[&str]) -> Result<DescriptorPool> {
    let mut r = Reflection::open(client, o).await?;
    let mut pool = DescriptorPool::new();
    for s in symbols {
        let p = r.pool_for_symbol(s).await?;
        for f in p.file_descriptor_protos() { if pool.get_file_by_name(f.name()).is_none() { pool.add_file_descriptor_proto(f.clone()).map_err(|e| anyhow!("{e}"))?; } }
    }
    Ok(pool)
}

fn kind_name(k: &Kind) -> String {
    match k {
        Kind::Double => "double".into(), Kind::Float => "float".into(), Kind::Int32 => "int32".into(), Kind::Int64 => "int64".into(), Kind::Uint32 => "uint32".into(),
        Kind::Uint64 => "uint64".into(), Kind::Sint32 => "sint32".into(), Kind::Sint64 => "sint64".into(), Kind::Fixed32 => "fixed32".into(), Kind::Fixed64 => "fixed64".into(),
        Kind::Sfixed32 => "sfixed32".into(), Kind::Sfixed64 => "sfixed64".into(), Kind::Bool => "bool".into(), Kind::String => "string".into(), Kind::Bytes => "bytes".into(),
        Kind::Message(m) => format!(".{}", m.full_name()), Kind::Enum(e) => format!(".{}", e.full_name()),
    }
}

/// .proto-style text of a message.
pub fn describe_message(m: &MessageDescriptor) -> String {
    let mut s = format!("{} is a message:\nmessage {} {{\n", m.full_name(), m.name());
    let mut in_oneof = BTreeSet::new();
    for o in m.oneofs().filter(|o| !o.is_synthetic()) {
        s.push_str(&format!("  oneof {} {{\n", o.name()));
        for f in o.fields() { s.push_str(&format!("    {} {} = {};\n", kind_name(&f.kind()), f.name(), f.number())); in_oneof.insert(f.number()); }
        s.push_str("  }\n");
    }
    for f in m.fields().filter(|f| !in_oneof.contains(&f.number())) {
        let ty = if f.is_map() {
            let Kind::Message(e) = f.kind() else { unreachable!() };
            format!("map<{}, {}>", kind_name(&e.map_entry_key_field().kind()), kind_name(&e.map_entry_value_field().kind()))
        } else { kind_name(&f.kind()) };
        let label = if f.is_map() { "" } else if f.is_list() { "repeated " } else if f.cardinality() == Cardinality::Required { "required " } else if f.supports_presence() && !matches!(f.kind(), Kind::Message(_)) { "optional " } else { "" };
        s.push_str(&format!("  {label}{ty} {} = {};\n", f.name(), f.number()));
    }
    s.push_str("}\n");
    s
}
pub fn describe_enum(e: &EnumDescriptor) -> String {
    let mut s = format!("{} is an enum:\nenum {} {{\n", e.full_name(), e.name());
    for v in e.values() { s.push_str(&format!("  {} = {};\n", v.name(), v.number())); }
    s.push_str("}\n");
    s
}
pub fn describe_service(svc: &ServiceDescriptor) -> String {
    let mut s = format!("{} is a service:\nservice {} {{\n", svc.full_name(), svc.name());
    for m in svc.methods() {
        s.push_str(&format!("  rpc {} ( {}{} ) returns ( {}{} );\n", m.name(),
            if m.is_client_streaming() { "stream " } else { "" }, m.input().full_name(), if m.is_server_streaming() { "stream " } else { "" }, m.output().full_name()));
    }
    s.push_str("}\n");
    s
}

/// Describes any symbol: service, method, message or enum.
pub fn describe_symbol(pool: &DescriptorPool, sym: &str) -> Result<String> {
    let sym = sym.trim_start_matches('.');
    if let Some(s) = pool.get_service_by_name(sym) { return Ok(describe_service(&s)); }
    if let Some(m) = pool.get_message_by_name(sym) { return Ok(describe_message(&m)); }
    if let Some(e) = pool.get_enum_by_name(sym) { return Ok(describe_enum(&e)); }
    if let Some((svc, meth)) = sym.rsplit_once(|c| c == '/' || c == '.') {
        if let Some(m) = pool.get_service_by_name(svc).and_then(|s| s.methods().find(|m| m.name() == meth)) {
            return Ok(format!("{} is a method:\nrpc {} ( {}{} ) returns ( {}{} );\n", sym, m.name(), if m.is_client_streaming() { "stream " } else { "" }, m.input().full_name(), if m.is_server_streaming() { "stream " } else { "" }, m.output().full_name()));
        }
    }
    bail!("symbol {sym} not found")
}
