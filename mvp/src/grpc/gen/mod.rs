//! Schema generation for `unicomm grpc pull|init|info|example`: descriptors are built in code (prost-types), so no protoc is needed
//! for OpenAPI, JSON samples, Postman/HAR or reflection. The model here (FileSpec) is turned into FileDescriptorProto bytes;
//! `google.api.http` annotations are appended as raw bytes because prost-types cannot carry extensions.
use anyhow::{anyhow, bail, Result};
use prost::Message;
use prost_types::{DescriptorProto, EnumDescriptorProto, EnumValueDescriptorProto, FieldDescriptorProto, FileDescriptorProto, MessageOptions, OneofDescriptorProto};
use std::collections::{BTreeMap, BTreeSet};

pub mod config;
pub mod example;
pub mod infer;
pub mod openapi;
pub mod source;
pub mod text;
pub mod tools;

pub const HTTP_EXT: u32 = 72295728;

pub mod t {
    pub const DOUBLE: i32 = 1; pub const FLOAT: i32 = 2; pub const INT64: i32 = 3; pub const UINT64: i32 = 4; pub const INT32: i32 = 5;
    pub const BOOL: i32 = 8; pub const STRING: i32 = 9; pub const BYTES: i32 = 12;
}

/// A field type. Message and enum names are fully qualified without a leading dot (google.protobuf.Timestamp, pkg.Msg, pkg.Msg.Inner).
#[derive(Clone, Debug, PartialEq)]
pub enum Ty { Scalar(i32), Msg(String), Enum(String) }
impl Ty {
    pub fn wkt(n: &str) -> Ty { Ty::Msg(format!("google.protobuf.{n}")) }
}

#[derive(Clone, Debug)]
pub struct FieldSpec { pub name: String, pub json: Option<String>, pub ty: Ty, pub repeated: bool, pub optional: bool, pub map: Option<(Ty, Ty)>, pub oneof: Option<usize>, pub comment: Option<String> }
impl FieldSpec {
    pub fn new(name: &str, ty: Ty) -> FieldSpec { FieldSpec { name: name.into(), json: None, ty, repeated: false, optional: false, map: None, oneof: None, comment: None } }
}
#[derive(Clone, Debug, Default)]
pub struct EnumSpec { pub name: String, pub values: Vec<(String, i32)>, pub comment: Option<String> }
#[derive(Clone, Debug, Default)]
pub struct MsgSpec { pub name: String, pub fields: Vec<FieldSpec>, pub oneofs: Vec<String>, pub enums: Vec<EnumSpec>, pub comment: Option<String> }

/// google.api.http rule (the subset unicomm uses). Field numbers match google/api/http.proto.
#[derive(Clone, PartialEq, prost::Message)]
pub struct HttpRuleX {
    #[prost(string, optional, tag = "2")] pub get: Option<String>,
    #[prost(string, optional, tag = "3")] pub put: Option<String>,
    #[prost(string, optional, tag = "4")] pub post: Option<String>,
    #[prost(string, optional, tag = "5")] pub delete: Option<String>,
    #[prost(string, optional, tag = "6")] pub patch: Option<String>,
    #[prost(string, optional, tag = "7")] pub body: Option<String>,
}
impl HttpRuleX {
    pub fn new(verb: &str, path: &str, body: Option<&str>) -> HttpRuleX {
        let mut r = HttpRuleX { body: body.map(String::from), ..Default::default() };
        let p = Some(path.to_string());
        match verb.to_ascii_lowercase().as_str() { "get" => r.get = p, "put" => r.put = p, "post" => r.post = p, "delete" => r.delete = p, _ => r.patch = p }
        r
    }
    pub fn verb_path(&self) -> Option<(&'static str, &str)> {
        [("GET", &self.get), ("PUT", &self.put), ("POST", &self.post), ("DELETE", &self.delete), ("PATCH", &self.patch)].into_iter().find_map(|(v, p)| p.as_deref().map(|p| (v, p)))
    }
}
#[derive(Clone, PartialEq, prost::Message)]
pub struct MethodOptX { #[prost(message, optional, tag = "72295728")] pub http: Option<HttpRuleX> }
#[derive(Clone, PartialEq, prost::Message)]
pub struct MethodX {
    #[prost(string, optional, tag = "1")] pub name: Option<String>,
    #[prost(string, optional, tag = "2")] pub input_type: Option<String>,
    #[prost(string, optional, tag = "3")] pub output_type: Option<String>,
    #[prost(message, optional, tag = "4")] pub options: Option<MethodOptX>,
    #[prost(bool, optional, tag = "5")] pub client_streaming: Option<bool>,
    #[prost(bool, optional, tag = "6")] pub server_streaming: Option<bool>,
}
#[derive(Clone, PartialEq, prost::Message)]
pub struct ServiceX {
    #[prost(string, optional, tag = "1")] pub name: Option<String>,
    #[prost(message, repeated, tag = "2")] pub method: Vec<MethodX>,
}

#[derive(Clone, Debug)]
pub struct MethodSpec { pub name: String, pub input: String, pub output: String, pub client_streaming: bool, pub server_streaming: bool, pub http: Option<HttpRuleX>, pub comment: Option<String> }
#[derive(Clone, Debug, Default)]
pub struct SvcSpec { pub name: String, pub methods: Vec<MethodSpec>, pub comment: Option<String> }
#[derive(Clone, Debug, Default)]
pub struct FileSpec { pub name: String, pub package: String, pub messages: Vec<MsgSpec>, pub enums: Vec<EnumSpec>, pub services: Vec<SvcSpec> }

pub fn camel(s: &str) -> String {
    let mut out = String::new(); let mut up = false;
    for (i, c) in s.chars().enumerate() { if c == '_' { up = i > 0; } else if up { out.extend(c.to_uppercase()); up = false; } else { out.push(c); } }
    out
}
fn dotted(n: &str) -> String { format!(".{n}") }

fn loc(info: &mut Vec<prost_types::source_code_info::Location>, path: Vec<i32>, c: &Option<String>) {
    if let Some(c) = c { if !c.trim().is_empty() { info.push(prost_types::source_code_info::Location { path, span: vec![0, 0, 0], leading_comments: Some(format!(" {}\n", c.trim().replace('\n', "\n "))), ..Default::default() }); } }
}
fn enum_proto(e: &EnumSpec) -> EnumDescriptorProto {
    EnumDescriptorProto { name: Some(e.name.clone()), value: e.values.iter().map(|(n, v)| EnumValueDescriptorProto { name: Some(n.clone()), number: Some(*v), ..Default::default() }).collect(), ..Default::default() }
}

impl FileSpec {
    fn type_names(&self) -> BTreeSet<String> {
        let mut s = BTreeSet::new();
        for m in &self.messages { for f in &m.fields { for t in [Some(&f.ty)].into_iter().flatten().chain(f.map.iter().flat_map(|(k, v)| [k, v])) { if let Ty::Msg(n) | Ty::Enum(n) = t { s.insert(n.clone()); } } } }
        for sv in &self.services { for m in &sv.methods { s.insert(m.input.clone()); s.insert(m.output.clone()); } }
        s
    }
    /// FileDescriptorProto bytes (messages, enums, services, comments, google.api.http options).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        let mut deps: BTreeSet<String> = BTreeSet::new();
        for n in self.type_names() { if let Some(w) = n.strip_prefix("google.protobuf.") { if !w.contains('.') { deps.insert(wkt_file(w).ok_or_else(|| anyhow!("unsupported well-known type {n}"))?.to_string()); } } }
        if self.services.iter().any(|s| s.methods.iter().any(|m| m.http.is_some())) { deps.insert("google/api/annotations.proto".into()); }
        let mut info = Vec::new();
        let mut msgs = Vec::new();
        for (mi, m) in self.messages.iter().enumerate() {
            let mp = vec![4, mi as i32];
            loc(&mut info, mp.clone(), &m.comment);
            let mut d = DescriptorProto { name: Some(m.name.clone()), ..Default::default() };
            let real = m.oneofs.len();
            let mut synth = 0usize;
            let mut oneof_decl: Vec<OneofDescriptorProto> = m.oneofs.iter().map(|n| OneofDescriptorProto { name: Some(n.clone()), ..Default::default() }).collect();
            for (fi, f) in m.fields.iter().enumerate() {
                let mut fp = FieldDescriptorProto { name: Some(f.name.clone()), number: Some(fi as i32 + 1), json_name: Some(f.json.clone().unwrap_or_else(|| camel(&f.name))), label: Some(if f.repeated || f.map.is_some() { 3 } else { 1 }), ..Default::default() };
                if let Some((k, v)) = &f.map {
                    let en = format!("{}Entry", { let c = camel(&f.name); let mut cs = c.chars(); cs.next().map(|x| x.to_uppercase().collect::<String>() + cs.as_str()).unwrap_or_default() });
                    let mut entry = DescriptorProto { name: Some(en.clone()), options: Some(MessageOptions { map_entry: Some(true), ..Default::default() }), ..Default::default() };
                    for (i, (n, t)) in [("key", k), ("value", v)].into_iter().enumerate() { entry.field.push(typed(FieldDescriptorProto { name: Some(n.into()), number: Some(i as i32 + 1), json_name: Some(n.into()), label: Some(1), ..Default::default() }, t)); }
                    d.nested_type.push(entry);
                    fp.r#type = Some(11); fp.type_name = Some(format!(".{}.{}.{}", self.package, m.name, en));
                } else { fp = typed(fp, &f.ty); }
                if let Some(o) = f.oneof { fp.oneof_index = Some(o as i32); }
                else if f.optional && !f.repeated && f.map.is_none() { fp.proto3_optional = Some(true); fp.oneof_index = Some((real + synth) as i32); oneof_decl.push(OneofDescriptorProto { name: Some(format!("_{}", f.name)), ..Default::default() }); synth += 1; }
                loc(&mut info, vec![4, mi as i32, 2, fi as i32], &f.comment);
                d.field.push(fp);
            }
            d.oneof_decl = oneof_decl;
            for (ei, e) in m.enums.iter().enumerate() { loc(&mut info, vec![4, mi as i32, 4, ei as i32], &e.comment); d.enum_type.push(enum_proto(e)); }
            msgs.push(d);
        }
        let mut fd = FileDescriptorProto { name: Some(self.name.clone()), package: Some(self.package.clone()), dependency: deps.into_iter().collect(), message_type: msgs, syntax: Some("proto3".into()), ..Default::default() };
        for (ei, e) in self.enums.iter().enumerate() { loc(&mut info, vec![5, ei as i32], &e.comment); fd.enum_type.push(enum_proto(e)); }
        let mut svcs = Vec::new();
        for (si, s) in self.services.iter().enumerate() {
            loc(&mut info, vec![6, si as i32], &s.comment);
            let mut sx = ServiceX { name: Some(s.name.clone()), method: vec![] };
            for (k, m) in s.methods.iter().enumerate() {
                loc(&mut info, vec![6, si as i32, 2, k as i32], &m.comment);
                sx.method.push(MethodX { name: Some(m.name.clone()), input_type: Some(dotted(&m.input)), output_type: Some(dotted(&m.output)), options: m.http.clone().map(|h| MethodOptX { http: Some(h) }),
                    client_streaming: m.client_streaming.then_some(true), server_streaming: m.server_streaming.then_some(true) });
            }
            svcs.push(sx);
        }
        if !info.is_empty() { fd.source_code_info = Some(prost_types::SourceCodeInfo { location: info }); }
        let mut out = fd.encode_to_vec();
        for s in svcs { prost::encoding::encode_key(6, prost::encoding::WireType::LengthDelimited, &mut out); s.encode_length_delimited(&mut out)?; }
        Ok(out)
    }
}

fn typed(mut f: FieldDescriptorProto, t: &Ty) -> FieldDescriptorProto {
    match t { Ty::Scalar(s) => f.r#type = Some(*s), Ty::Msg(n) => { f.r#type = Some(11); f.type_name = Some(dotted(n)); } Ty::Enum(n) => { f.r#type = Some(14); f.type_name = Some(dotted(n)); } }
    f
}

pub fn wkt_file(w: &str) -> Option<&'static str> {
    Some(match w { "Timestamp" => "google/protobuf/timestamp.proto", "Duration" => "google/protobuf/duration.proto", "Empty" => "google/protobuf/empty.proto",
        "Struct" | "Value" | "ListValue" | "NullValue" => "google/protobuf/struct.proto", "Any" => "google/protobuf/any.proto", "FieldMask" => "google/protobuf/field_mask.proto",
        "StringValue" | "Int32Value" | "Int64Value" | "BoolValue" | "DoubleValue" | "FloatValue" | "BytesValue" | "UInt32Value" | "UInt64Value" => "google/protobuf/wrappers.proto", _ => return None })
}

fn api_http_file() -> FileDescriptorProto {
    let s = |n: &str, num: i32| FieldDescriptorProto { name: Some(n.into()), number: Some(num), label: Some(1), r#type: Some(9), json_name: Some(camel(n)), ..Default::default() };
    let o = |mut f: FieldDescriptorProto| { f.oneof_index = Some(0); f };
    FileDescriptorProto { name: Some("google/api/http.proto".into()), package: Some("google.api".into()), syntax: Some("proto3".into()),
        message_type: vec![
            DescriptorProto { name: Some("HttpRule".into()), field: vec![s("selector", 1), o(s("get", 2)), o(s("put", 3)), o(s("post", 4)), o(s("delete", 5)), o(s("patch", 6)), s("body", 7),
                o(FieldDescriptorProto { name: Some("custom".into()), number: Some(8), label: Some(1), r#type: Some(11), type_name: Some(".google.api.CustomHttpPattern".into()), json_name: Some("custom".into()), ..Default::default() }),
                FieldDescriptorProto { name: Some("additional_bindings".into()), number: Some(11), label: Some(3), r#type: Some(11), type_name: Some(".google.api.HttpRule".into()), json_name: Some("additionalBindings".into()), ..Default::default() },
                s("response_body", 12)], oneof_decl: vec![OneofDescriptorProto { name: Some("pattern".into()), ..Default::default() }], ..Default::default() },
            DescriptorProto { name: Some("CustomHttpPattern".into()), field: vec![s("kind", 1), s("path", 2)], ..Default::default() },
        ], ..Default::default() }
}
fn api_annotations_file() -> FileDescriptorProto {
    FileDescriptorProto { name: Some("google/api/annotations.proto".into()), package: Some("google.api".into()), syntax: Some("proto3".into()),
        dependency: vec!["google/api/http.proto".into(), "google/protobuf/descriptor.proto".into()],
        extension: vec![FieldDescriptorProto { name: Some("http".into()), number: Some(HTTP_EXT as i32), label: Some(1), r#type: Some(11), type_name: Some(".google.api.HttpRule".into()), extendee: Some(".google.protobuf.MethodOptions".into()), json_name: Some("http".into()), ..Default::default() }],
        ..Default::default() }
}

/// Built-in file by name: google/api/*, or a well-known type from prost-reflect's global pool.
fn builtin_file(name: &str) -> Option<Vec<u8>> {
    match name {
        "google/api/http.proto" => Some(api_http_file().encode_to_vec()),
        "google/api/annotations.proto" => Some(api_annotations_file().encode_to_vec()),
        _ => prost_reflect::DescriptorPool::global().get_file_by_name(name).map(|f| f.file_descriptor_proto().encode_to_vec()),
    }
}
fn dep_names(file: &[u8]) -> Vec<String> { FileDescriptorProto::decode(file).map(|f| f.dependency).unwrap_or_default() }
fn file_name(file: &[u8]) -> String { FileDescriptorProto::decode(file).ok().and_then(|f| f.name).unwrap_or_default() }

/// FileDescriptorSet bytes of `files` plus everything they import, dependencies first. Any import that is neither in `files` nor built in is an error.
pub fn assemble(files: Vec<Vec<u8>>) -> Result<Vec<u8>> {
    let mut have: BTreeMap<String, Vec<u8>> = files.iter().map(|f| (file_name(f), f.clone())).collect();
    let mut order: Vec<String> = Vec::new();
    fn visit(n: &str, have: &mut BTreeMap<String, Vec<u8>>, seen: &mut BTreeSet<String>, order: &mut Vec<String>) -> Result<()> {
        if !seen.insert(n.to_string()) { return Ok(()); }
        if !have.contains_key(n) { let b = builtin_file(n).ok_or_else(|| anyhow!("import {n} is not available (add -I with the directory that holds it, e.g. googleapis, or pull from a source that includes it)"))?; have.insert(n.to_string(), b); }
        for d in dep_names(&have[n].clone()) { visit(&d, have, seen, order)?; }
        order.push(n.to_string());
        Ok(())
    }
    let mut seen = BTreeSet::new();
    for f in &files { visit(&file_name(f), &mut have, &mut seen, &mut order)?; }
    let mut out = Vec::new();
    for n in order { prost::encoding::encode_key(1, prost::encoding::WireType::LengthDelimited, &mut out); prost::encoding::encode_varint(have[&n].len() as u64, &mut out); out.extend_from_slice(&have[&n]); }
    Ok(out)
}

pub fn pool_of(set: &[u8]) -> Result<prost_reflect::DescriptorPool> {
    prost_reflect::DescriptorPool::decode(set).map_err(|e| anyhow!("descriptor set is not valid: {e}"))
}

/// Everything `pull` produces.
#[derive(Default, Clone)]
pub struct Pulled {
    pub stem: String,
    /// FileDescriptorSet bytes (imports included, dependencies first).
    pub set: Vec<u8>,
    /// per "pkg.Svc/Method": the `http` object of unicomm-grpc.json
    pub http: BTreeMap<String, serde_json::Value>,
    /// per "pkg.Svc/Method": a recorded/sample response (best effort)
    pub responses: BTreeMap<String, serde_json::Value>,
    pub backend: Option<serde_json::Value>,
    pub notes: Vec<String>,
    /// what the schema came from, for the header of the config / README
    pub origin: String,
}

pub fn pascal(s: &str) -> String {
    let mut out = String::new(); let mut up = true;
    for c in s.chars() { if c.is_ascii_alphanumeric() { if up { out.extend(c.to_uppercase()); up = false; } else { out.push(c); } } else { up = true; } }
    if out.starts_with(|c: char| c.is_ascii_digit()) { out.insert(0, 'N'); }
    if out.is_empty() { out.push('X'); }
    out
}
/// A legal proto identifier from an arbitrary string (keeps it as is when already legal).
pub fn ident(s: &str) -> String {
    let mut out: String = s.chars().map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' }).collect();
    if out.is_empty() || out.starts_with(|c: char| c.is_ascii_digit()) { out.insert(0, '_'); }
    out
}
pub fn lower_pkg(s: &str) -> String {
    let p: String = s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' }).collect::<String>().trim_matches('_').to_string();
    if p.is_empty() || p.starts_with(|c: char| c.is_ascii_digit()) { format!("p{p}") } else { p }
}
pub fn _unused() -> Result<()> { bail!("") }
