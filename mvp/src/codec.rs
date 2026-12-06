//! Codecs, the versioned wire envelope and length-prefixed framing for UniComm.
//!
//! The common data model is [`serde_json::Value`]. [`encode`]/[`decode`] convert it to and from any [`Codec`]:
//!
//! | codec | encode(Value) produces | needs |
//! |---|---|---|
//! | `Raw` | bytes: a JSON string is its UTF-8, `{"$base64": "..."}` is those bytes | nothing |
//! | `Json` | compact JSON text | nothing |
//! | `MessagePack` | MessagePack | nothing |
//! | `Cbor` | CBOR (RFC 8949) | nothing |
//! | `Protobuf` | proto3 wire bytes via prost-reflect (proto3 JSON mapping: int64 as strings, bytes as base64) | [`Options::schema`] + [`Options::message`] |
//! | `FlatBuffers` | a schemaless verified wrapper table (id `UNCP`) holding the JSON text as `[ubyte]` | nothing |
//!
//! Arbitrary user `.fbs` schemas need `flatc`; this crate only supports the schemaless wrap for user payloads and a
//! hand-written, verified table for its own envelope ([`Envelope`], schema in `schema/unicomm_wire.fbs`).
//! Binary values in MessagePack/CBOR input are rejected (JSON has no bytes type); use Raw or Protobuf for bytes.
//!
//! Framing: [`encode_frame`]/[`decode_frame`]/[`FrameReader`]/[`write_frame`] use a u32 big-endian length prefix; the length is
//! checked against a maximum ([`DEFAULT_MAX_FRAME`] = 16 MiB) before any allocation. Nothing here panics on malformed input.
//!
//! ```
//! use unicomm_core::codec::{encode, decode, Codec, Options};
//! let v = serde_json::json!({"a": 1, "b": [true, null]});
//! let bytes = encode(Codec::MessagePack, &v, &Options::default()).unwrap();
//! assert_eq!(decode(Codec::MessagePack, &bytes, &Options::default()).unwrap(), v);
//! ```
mod cli;
mod fb;

use serde_json::Value;
use std::fmt;
use std::io::Cursor;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Wire envelope version this build speaks.
pub const WIRE_VERSION: u16 = 1;
/// Default maximum frame (envelope) size: 16 MiB.
pub const DEFAULT_MAX_FRAME: usize = 16 * 1024 * 1024;

/// Errors from this module. Implements `std::error::Error`, so it converts into `anyhow::Error`.
#[derive(Debug)]
pub enum CodecError {
    /// Declared frame length exceeds the maximum (checked before allocating).
    FrameTooLarge { len: u64, max: usize },
    /// Input ended before a complete frame or buffer.
    Truncated(String),
    /// FlatBuffers file identifier is not the expected one.
    BadIdentifier { want: String, got: String },
    /// Envelope version is not [`WIRE_VERSION`].
    BadVersion(u16),
    /// Structurally invalid data (verifier failure, bad enum value, undecodable payload).
    Malformed(String),
    /// Protobuf schema/type problem.
    Schema(String),
    /// Operation not supported for this codec.
    Unsupported(String),
    /// I/O error from a reader/writer.
    Io(std::io::Error),
}
impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::FrameTooLarge { len, max } => write!(f, "frame length {len} exceeds maximum {max}"),
            Self::Truncated(s) => write!(f, "truncated: {s}"),
            Self::BadIdentifier { want, got } => write!(f, "bad file identifier {got:?}, expected {want:?}"),
            Self::BadVersion(v) => write!(f, "unsupported envelope version {v} (this build speaks {WIRE_VERSION})"),
            Self::Malformed(s) => write!(f, "malformed: {s}"),
            Self::Schema(s) => write!(f, "schema: {s}"),
            Self::Unsupported(s) => write!(f, "unsupported: {s}"),
            Self::Io(e) => write!(f, "io: {e}"),
        }
    }
}
impl std::error::Error for CodecError {}
impl From<std::io::Error> for CodecError { fn from(e: std::io::Error) -> Self { Self::Io(e) } }
fn bad<E: fmt::Display>(what: &str, e: E) -> CodecError { CodecError::Malformed(format!("{what}: {e}")) }

/// Payload codec. Discriminants are the wire values of `UniComm.Wire.Codec`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Codec { Raw = 0, FlatBuffers = 1, Protobuf = 2, Json = 3, MessagePack = 4, Cbor = 5 }
impl Codec {
    /// All codecs in wire order.
    pub const ALL: [Codec; 6] = [Codec::Raw, Codec::FlatBuffers, Codec::Protobuf, Codec::Json, Codec::MessagePack, Codec::Cbor];
    /// Wire value.
    pub fn as_u8(self) -> u8 { self as u8 }
    /// From wire value; unknown values are an error.
    pub fn from_u8(v: u8) -> Result<Codec, CodecError> {
        Codec::ALL.get(v as usize).copied().ok_or_else(|| CodecError::Malformed(format!("unknown codec {v}")))
    }
    /// Lowercase CLI/config name (`raw`, `flatbuffers`, `protobuf`, `json`, `msgpack`, `cbor`).
    pub fn name(self) -> &'static str {
        match self { Codec::Raw => "raw", Codec::FlatBuffers => "flatbuffers", Codec::Protobuf => "protobuf", Codec::Json => "json", Codec::MessagePack => "msgpack", Codec::Cbor => "cbor" }
    }
    /// Parse a name (case-insensitive; also `messagepack`, `proto`, `fb`).
    pub fn from_name(s: &str) -> Option<Codec> {
        Some(match s.to_ascii_lowercase().as_str() {
            "raw" => Codec::Raw, "flatbuffers" | "flatbuffer" | "fb" => Codec::FlatBuffers, "protobuf" | "proto" => Codec::Protobuf,
            "json" => Codec::Json, "msgpack" | "messagepack" => Codec::MessagePack, "cbor" => Codec::Cbor, _ => return None,
        })
    }
    /// One line on what the codec is for.
    pub fn description(self) -> &'static str {
        match self {
            Codec::Raw => "opaque bytes: files, media, streams, custom formats (no schema)",
            Codec::FlatBuffers => "envelope + schemaless wrap of a payload; selective access; arbitrary .fbs needs flatc",
            Codec::Protobuf => "gRPC and generated service definitions; needs a descriptor set (.desc) or a .proto (protoc)",
            Codec::Json => "standard HTTP APIs, interop and debugging",
            Codec::MessagePack => "compact schemaless binary JSON",
            Codec::Cbor => "RFC 8949 compact binary JSON, constrained devices and COSE ecosystems",
        }
    }
}

/// Message kind. Discriminants are the wire values of `UniComm.Wire.Kind`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Kind { Request = 0, Response = 1, Event = 2, Data = 3, End = 4, Error = 5, Cancel = 6 }
impl Kind {
    const ALL: [Kind; 7] = [Kind::Request, Kind::Response, Kind::Event, Kind::Data, Kind::End, Kind::Error, Kind::Cancel];
    /// From wire value; unknown values are an error.
    pub fn from_u8(v: u8) -> Result<Kind, CodecError> { Kind::ALL.get(v as usize).copied().ok_or_else(|| CodecError::Malformed(format!("unknown kind {v}"))) }
    /// Lowercase name.
    pub fn name(self) -> &'static str { ["request", "response", "event", "data", "end", "error", "cancel"][self as usize] }
    /// Parse a name (case-insensitive).
    pub fn from_name(s: &str) -> Option<Kind> { Kind::ALL.into_iter().find(|k| k.name().eq_ignore_ascii_case(s)) }
}

/// The versioned wire envelope (`UniComm.Wire.Message`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Envelope {
    pub version: u16,
    pub id: u64,
    pub correlation_id: u64,
    pub kind: Kind,
    pub operation: String,
    /// How `payload` is encoded.
    pub codec: Codec,
    pub payload: Vec<u8>,
}
impl Envelope {
    /// New version-1 envelope.
    pub fn new(kind: Kind, operation: impl Into<String>, codec: Codec, payload: Vec<u8>) -> Envelope {
        Envelope { version: WIRE_VERSION, id: 0, correlation_id: 0, kind, operation: operation.into(), codec, payload }
    }
    /// Serialise to a FlatBuffer (file identifier `UNCM`), without a length prefix. Deterministic.
    pub fn encode(&self) -> Vec<u8> { fb::build_envelope(self) }
    /// Verify then parse a FlatBuffer envelope: checks identifier, structure, version and enums. Never panics.
    pub fn decode(buf: &[u8]) -> Result<Envelope, CodecError> { fb::parse_envelope(buf) }
    /// `encode()` plus u32-BE length prefix, bounded by `max`.
    pub fn to_frame(&self, max: usize) -> Result<Vec<u8>, CodecError> { encode_frame(&self.encode(), max) }
    /// Decode the payload with its declared codec into the JSON model.
    pub fn payload_value(&self, opts: &Options) -> Result<Value, CodecError> { decode(self.codec, &self.payload, opts) }
}

/// Protobuf schema: a descriptor pool. Cheap to clone.
#[derive(Clone, Debug)]
pub struct Schema { pool: prost_reflect::DescriptorPool }
impl Schema {
    /// From a serialized `FileDescriptorSet` (`protoc --descriptor_set_out --include_imports`). No protoc needed.
    pub fn from_descriptor_set(bytes: &[u8]) -> Result<Schema, CodecError> {
        prost_reflect::DescriptorPool::decode(bytes).map(|pool| Schema { pool }).map_err(|e| CodecError::Schema(format!("descriptor set: {e}")))
    }
    /// Compile a `.proto` with `protoc` (`$PROTOC` or `protoc` on PATH). Errors clearly if protoc is missing.
    pub fn from_proto_file(path: &std::path::Path) -> Result<Schema, CodecError> {
        let out = std::env::temp_dir().join(format!("unicomm-{}-{:x}.desc", std::process::id(), std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_nanos()).unwrap_or(0)));
        let protoc = std::env::var("PROTOC").unwrap_or_else(|_| "protoc".into());
        let dir = path.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
        let r = std::process::Command::new(&protoc).arg("--include_imports").arg(format!("--descriptor_set_out={}", out.display())).arg("-I").arg(dir).arg(path).output();
        let res = match r {
            Err(e) => Err(CodecError::Schema(format!("cannot run {protoc:?} ({e}); install protoc or pass a descriptor set (--desc)"))),
            Ok(o) if !o.status.success() => Err(CodecError::Schema(format!("protoc failed: {}", String::from_utf8_lossy(&o.stderr).trim()))),
            Ok(_) => std::fs::read(&out).map_err(CodecError::from).and_then(|b| Schema::from_descriptor_set(&b)),
        };
        let _ = std::fs::remove_file(&out);
        res
    }
    /// Full names of all messages in the pool.
    pub fn messages(&self) -> Vec<String> { self.pool.all_messages().map(|m| m.full_name().to_string()).collect() }
    fn message(&self, name: &str) -> Result<prost_reflect::MessageDescriptor, CodecError> {
        self.pool.get_message_by_name(name.trim_start_matches('.')).ok_or_else(|| CodecError::Schema(format!("message type {name:?} not found; available: {}", self.messages().join(", "))))
    }
}

/// Extra inputs some codecs need. `Options::default()` is enough for every codec except Protobuf.
#[derive(Clone, Debug, Default)]
pub struct Options { pub schema: Option<Schema>, /// Fully qualified message name, e.g. `pkg.Msg`.
    pub message: Option<String> }
impl Options {
    /// Options for Protobuf with a schema and message type.
    pub fn protobuf(schema: Schema, message: impl Into<String>) -> Options { Options { schema: Some(schema), message: Some(message.into()) } }
    fn proto_desc(&self) -> Result<prost_reflect::MessageDescriptor, CodecError> {
        let s = self.schema.as_ref().ok_or_else(|| CodecError::Schema("protobuf needs a schema (descriptor set or .proto)".into()))?;
        let m = self.message.as_deref().ok_or_else(|| CodecError::Schema("protobuf needs a message type name (e.g. pkg.Msg)".into()))?;
        s.message(m)
    }
}

fn raw_bytes(v: &Value) -> Result<Vec<u8>, CodecError> {
    use base64::Engine;
    match v {
        Value::String(s) => Ok(s.as_bytes().to_vec()),
        Value::Object(o) if o.len() == 1 && o.contains_key("$base64") => {
            let s = o["$base64"].as_str().ok_or_else(|| CodecError::Malformed("$base64 must be a string".into()))?;
            base64::engine::general_purpose::STANDARD.decode(s).map_err(|e| bad("$base64", e))
        }
        _ => Err(CodecError::Unsupported("raw encodes a JSON string or {\"$base64\": ...}".into())),
    }
}

/// Encode a JSON-model value with `codec`.
pub fn encode(codec: Codec, value: &Value, opts: &Options) -> Result<Vec<u8>, CodecError> {
    match codec {
        Codec::Raw => raw_bytes(value),
        Codec::Json => serde_json::to_vec(value).map_err(|e| bad("json", e)),
        Codec::MessagePack => rmp_serde::to_vec(value).map_err(|e| bad("msgpack", e)),
        Codec::Cbor => { let mut b = Vec::new(); ciborium::into_writer(value, &mut b).map_err(|e| bad("cbor", e))?; Ok(b) }
        Codec::FlatBuffers => Ok(fb::build_wrapped(&serde_json::to_vec(value).map_err(|e| bad("json", e))?)),
        Codec::Protobuf => {
            use prost::Message;
            let d = opts.proto_desc()?;
            let m = prost_reflect::DynamicMessage::deserialize(d, value.clone()).map_err(|e| CodecError::Schema(format!("json does not fit the message type: {e}")))?;
            Ok(m.encode_to_vec())
        }
    }
}

/// Decode bytes of `codec` into the JSON model. Rejects trailing garbage and never panics.
pub fn decode(codec: Codec, bytes: &[u8], opts: &Options) -> Result<Value, CodecError> {
    match codec {
        Codec::Raw => Ok(match std::str::from_utf8(bytes) {
            Ok(s) => Value::String(s.into()),
            Err(_) => { use base64::Engine; serde_json::json!({"$base64": base64::engine::general_purpose::STANDARD.encode(bytes)}) }
        }),
        Codec::Json => serde_json::from_slice(bytes).map_err(|e| bad("json", e)),
        Codec::MessagePack => {
            let mut c = Cursor::new(bytes);
            let v: Value = serde::Deserialize::deserialize(&mut rmp_serde::Deserializer::new(&mut c)).map_err(|e| bad("msgpack", e))?;
            if (c.position() as usize) != bytes.len() { return Err(CodecError::Malformed("msgpack: trailing bytes".into())); }
            Ok(v)
        }
        Codec::Cbor => {
            let mut c = Cursor::new(bytes);
            let v: Value = ciborium::from_reader(&mut c).map_err(|e| bad("cbor", e))?;
            if (c.position() as usize) != bytes.len() { return Err(CodecError::Malformed("cbor: trailing bytes".into())); }
            Ok(v)
        }
        Codec::FlatBuffers => serde_json::from_slice(&fb::parse_wrapped(bytes)?).map_err(|e| bad("flatbuffers payload json", e)),
        Codec::Protobuf => {
            let d = opts.proto_desc()?;
            let m = prost_reflect::DynamicMessage::decode(d, bytes).map_err(|e| bad("protobuf", e))?;
            serde_json::to_value(&m).map_err(|e| bad("protobuf json", e))
        }
    }
}

/// Decode from one codec and encode to another through the JSON model.
pub fn convert(from: Codec, to: Codec, bytes: &[u8], opts: &Options) -> Result<Vec<u8>, CodecError> { encode(to, &decode(from, bytes, opts)?, opts) }

/// Prefix `payload` with its u32 big-endian length. Fails if it exceeds `max`.
pub fn encode_frame(payload: &[u8], max: usize) -> Result<Vec<u8>, CodecError> {
    if payload.len() > max || payload.len() > u32::MAX as usize { return Err(CodecError::FrameTooLarge { len: payload.len() as u64, max }); }
    let mut v = Vec::with_capacity(4 + payload.len());
    v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    v.extend_from_slice(payload);
    Ok(v)
}

/// Split one frame off the front of `buf`: returns (frame body, total bytes consumed).
/// The length is validated against `max` before the body is required; an incomplete buffer is `Truncated`.
pub fn decode_frame(buf: &[u8], max: usize) -> Result<(&[u8], usize), CodecError> {
    let hdr: [u8; 4] = buf.get(..4).and_then(|h| h.try_into().ok()).ok_or_else(|| CodecError::Truncated(format!("{} bytes, need a 4 byte length prefix", buf.len())))?;
    let len = u32::from_be_bytes(hdr) as usize;
    if len > max { return Err(CodecError::FrameTooLarge { len: len as u64, max }); }
    let body = buf.get(4..4 + len).ok_or_else(|| CodecError::Truncated(format!("frame declares {len} bytes, {} present", buf.len() - 4)))?;
    Ok((body, 4 + len))
}

/// Write one length-prefixed frame to `w`.
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8], max: usize) -> Result<(), CodecError> {
    w.write_all(&encode_frame(payload, max)?).await?;
    Ok(())
}

/// Streaming reader of length-prefixed frames over any [`AsyncRead`]. The length is checked against the maximum before
/// allocating, and the buffer then grows only as bytes actually arrive.
pub struct FrameReader<R> { r: R, max: usize }
impl<R: AsyncRead + Unpin> FrameReader<R> {
    /// Reader with [`DEFAULT_MAX_FRAME`].
    pub fn new(r: R) -> Self { Self { r, max: DEFAULT_MAX_FRAME } }
    /// Reader with a custom maximum frame size.
    pub fn with_max(r: R, max: usize) -> Self { Self { r, max } }
    /// Unwrap the inner reader.
    pub fn into_inner(self) -> R { self.r }
    /// Next frame body, or `None` on clean EOF at a frame boundary. EOF inside a frame is `Truncated`.
    pub async fn read_frame(&mut self) -> Result<Option<Vec<u8>>, CodecError> {
        let mut hdr = [0u8; 4];
        let mut got = 0;
        while got < 4 {
            let n = self.r.read(&mut hdr[got..]).await?;
            if n == 0 { return if got == 0 { Ok(None) } else { Err(CodecError::Truncated("EOF inside length prefix".into())) }; }
            got += n;
        }
        let len = u32::from_be_bytes(hdr) as usize;
        if len > self.max { return Err(CodecError::FrameTooLarge { len: len as u64, max: self.max }); }
        let mut body = Vec::with_capacity(len.min(64 * 1024));
        let n = (&mut self.r).take(len as u64).read_to_end(&mut body).await?;
        if n < len { return Err(CodecError::Truncated(format!("frame declares {len} bytes, {n} arrived"))); }
        Ok(Some(body))
    }
    /// Next frame parsed as a verified [`Envelope`].
    pub async fn read_envelope(&mut self) -> Result<Option<Envelope>, CodecError> {
        match self.read_frame().await? { Some(b) => Envelope::decode(&b).map(Some), None => Ok(None) }
    }
}

/// Entry point for `unicomm codec ...`.
pub async fn run(args: Vec<String>) -> anyhow::Result<()> { cli::run(args) }
