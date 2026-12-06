//! gRPC wire basics: the 5-byte message prefix, status codes, grpc-timeout and percent-encoding of grpc-message.
use bytes::{Buf, Bytes, BytesMut};

/// gRPC status codes (https://grpc.github.io/grpc/core/md_doc_statuscodes.html).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(i32)]
pub enum Code {
    Ok = 0, Cancelled = 1, Unknown = 2, InvalidArgument = 3, DeadlineExceeded = 4, NotFound = 5, AlreadyExists = 6,
    PermissionDenied = 7, ResourceExhausted = 8, FailedPrecondition = 9, Aborted = 10, OutOfRange = 11,
    Unimplemented = 12, Internal = 13, Unavailable = 14, DataLoss = 15, Unauthenticated = 16,
}

impl Code {
    /// Numeric code to Code; anything outside 0..=16 is Unknown (per the gRPC spec).
    pub fn from_i32(n: i32) -> Code {
        use Code::*;
        match n {
            0 => Ok, 1 => Cancelled, 2 => Unknown, 3 => InvalidArgument, 4 => DeadlineExceeded, 5 => NotFound, 6 => AlreadyExists,
            7 => PermissionDenied, 8 => ResourceExhausted, 9 => FailedPrecondition, 10 => Aborted, 11 => OutOfRange,
            12 => Unimplemented, 13 => Internal, 14 => Unavailable, 15 => DataLoss, 16 => Unauthenticated, _ => Unknown,
        }
    }
    /// Canonical upper-snake name, e.g. NOT_FOUND.
    pub fn name(self) -> &'static str {
        use Code::*;
        match self {
            Ok => "OK", Cancelled => "CANCELLED", Unknown => "UNKNOWN", InvalidArgument => "INVALID_ARGUMENT",
            DeadlineExceeded => "DEADLINE_EXCEEDED", NotFound => "NOT_FOUND", AlreadyExists => "ALREADY_EXISTS",
            PermissionDenied => "PERMISSION_DENIED", ResourceExhausted => "RESOURCE_EXHAUSTED",
            FailedPrecondition => "FAILED_PRECONDITION", Aborted => "ABORTED", OutOfRange => "OUT_OF_RANGE",
            Unimplemented => "UNIMPLEMENTED", Internal => "INTERNAL", Unavailable => "UNAVAILABLE", DataLoss => "DATA_LOSS",
            Unauthenticated => "UNAUTHENTICATED",
        }
    }
    /// Process exit code used by the unicomm grpc CLI: 0 for OK, otherwise 64 + status code (65..=80).
    /// (1 = local error, 2 = usage, 3 = policy refusal, 130 = interrupted.)
    pub fn exit_code(self) -> i32 { if self == Code::Ok { 0 } else { 64 + self as i32 } }
}

/// The result of a call: the grpc-status / grpc-message trailers (or a locally synthesized status).
#[derive(Clone, Debug)]
pub struct Status {
    pub code: Code,
    pub message: String,
    /// Raw google.rpc.Status bytes from grpc-status-details-bin, if the server sent it.
    pub details: Option<Bytes>,
    /// Response headers and trailers of the call (binary values are base64 text; names lowercase).
    pub metadata: Vec<(String, String)>,
}

impl Status {
    pub fn new(code: Code, message: impl Into<String>) -> Status { Status { code, message: message.into(), details: None, metadata: Vec::new() } }
    pub fn is_ok(&self) -> bool { self.code == Code::Ok }
}
impl std::fmt::Display for Status {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.code.name(), self.code as i32)?;
        if !self.message.is_empty() { write!(f, ": {}", self.message)?; }
        Ok(())
    }
}
impl std::error::Error for Status {}

/// Default maximum message size accepted and sent (the gRPC default, 4 MiB).
pub const DEFAULT_MAX_MESSAGE: usize = 4 * 1024 * 1024;

/// Frames one message: compressed flag (always 0 here) + u32 big-endian length + payload.
pub fn encode_frame(payload: &[u8]) -> Bytes {
    let mut b = BytesMut::with_capacity(5 + payload.len());
    b.extend_from_slice(&[0]);
    b.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    b.extend_from_slice(payload);
    b.freeze()
}

/// Incremental decoder for the length-prefixed message stream. Copes with a prefix or message split over
/// several DATA frames and with several messages in one. The length is checked against max before any
/// buffering for the body, so a hostile length cannot make us allocate.
pub struct FrameDecoder { buf: BytesMut, max: usize }

impl FrameDecoder {
    pub fn new(max: usize) -> Self { FrameDecoder { buf: BytesMut::new(), max } }
    pub fn push(&mut self, data: &[u8]) { self.buf.extend_from_slice(data); }
    /// Bytes buffered but not yet returned as a message (non-zero at end of stream = truncated message).
    pub fn pending(&self) -> usize { self.buf.len() }
    /// Next complete message, Ok(None) if more bytes are needed.
    pub fn next_message(&mut self) -> Result<Option<Bytes>, Status> {
        if self.buf.len() < 5 { return Ok(None); }
        let flag = self.buf[0];
        let len = u32::from_be_bytes([self.buf[1], self.buf[2], self.buf[3], self.buf[4]]) as usize;
        if flag > 1 { return Err(Status::new(Code::Internal, format!("bad message compression flag {flag}"))); }
        if len > self.max { return Err(Status::new(Code::ResourceExhausted, format!("received message of {len} bytes exceeds the limit of {} bytes", self.max))); }
        if flag == 1 { return Err(Status::new(Code::Unimplemented, "compressed gRPC message received but only identity encoding is advertised")); }
        if self.buf.len() < 5 + len { return Ok(None); }
        self.buf.advance(5);
        Ok(Some(self.buf.split_to(len).freeze()))
    }
}

/// grpc-timeout header value: at most 8 digits plus a unit (n/u/m/S/M/H).
pub fn encode_timeout(d: std::time::Duration) -> String {
    let n = d.as_nanos().max(1);
    // coarsest unit that represents the duration exactly, else the finest unit that fits (rounded up)
    for (div, unit) in [(3_600_000_000_000u128, 'H'), (60_000_000_000, 'M'), (1_000_000_000, 'S'), (1_000_000, 'm'), (1_000, 'u'), (1, 'n')] {
        if n % div == 0 && n / div <= 99_999_999 { return format!("{}{unit}", n / div); }
    }
    for (div, unit) in [(1u128, 'n'), (1_000, 'u'), (1_000_000, 'm'), (1_000_000_000, 'S'), (60_000_000_000, 'M'), (3_600_000_000_000, 'H')] {
        let v = n.div_ceil(div);
        if v <= 99_999_999 { return format!("{v}{unit}"); }
    }
    "99999999H".into()
}

/// Parses a grpc-timeout header value (used by test servers).
pub fn decode_timeout(s: &str) -> Option<std::time::Duration> {
    let (n, u) = s.split_at(s.len().checked_sub(1)?);
    let n: u64 = n.parse().ok()?;
    Some(match u { "n" => std::time::Duration::from_nanos(n), "u" => std::time::Duration::from_micros(n), "m" => std::time::Duration::from_millis(n),
        "S" => std::time::Duration::from_secs(n), "M" => std::time::Duration::from_secs(n * 60), "H" => std::time::Duration::from_secs(n * 3600), _ => return None })
}

/// Percent-decodes a grpc-message value (invalid escapes are kept literally; invalid UTF-8 is replaced).
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            let hex = |c: u8| (c as char).to_digit(16);
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) { out.push((h * 16 + l) as u8); i += 3; continue; }
        }
        out.push(b[i]); i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Percent-encodes a grpc-message value (everything outside printable ASCII, and '%').
pub fn percent_encode(s: &str) -> String {
    let mut o = String::new();
    for &c in s.as_bytes() { if (0x20..0x7f).contains(&c) && c != b'%' { o.push(c as char) } else { o.push_str(&format!("%{c:02X}")) } }
    o
}

/// Maps an HTTP status (when a response carries no grpc-status) to a gRPC code, per the HTTP-to-gRPC table.
pub fn code_from_http(status: u16) -> Code {
    match status { 400 => Code::Internal, 401 => Code::Unauthenticated, 403 => Code::PermissionDenied, 404 => Code::Unimplemented, 429 | 502 | 503 | 504 => Code::Unavailable, _ => Code::Unknown }
}
