//! Hand-written FlatBuffers tables (no flatc): `UniComm.Wire.Message` (see schema/unicomm_wire.fbs) and the schemaless `Wrapped` payload table.
//! Every read goes through the FlatBuffers verifier first; nothing here panics on hostile input.
use super::{CodecError, Envelope};
use flatbuffers::{FlatBufferBuilder, Follow, ForwardsUOffset, InvalidFlatbuffer, Table, Vector, Verifiable, Verifier, VerifierOptions, WIPOffset};

pub(super) const WIRE_ID: &str = "UNCM";
pub(super) const WRAP_ID: &str = "UNCP";

struct Msg<'a> { t: Table<'a> }
impl<'a> Follow<'a> for Msg<'a> {
    type Inner = Msg<'a>;
    unsafe fn follow(buf: &'a [u8], loc: usize) -> Self::Inner { Msg { t: unsafe { Table::new(buf, loc) } } }
}
impl Verifiable for Msg<'_> {
    fn run_verifier(v: &mut Verifier, pos: usize) -> Result<(), InvalidFlatbuffer> {
        v.visit_table(pos)?
            .visit_field::<u16>("version", 4, false)?
            .visit_field::<u64>("id", 6, false)?
            .visit_field::<u64>("correlation_id", 8, false)?
            .visit_field::<u8>("kind", 10, false)?
            .visit_field::<ForwardsUOffset<&str>>("operation", 12, false)?
            .visit_field::<u8>("codec", 14, false)?
            .visit_field::<ForwardsUOffset<Vector<'_, u8>>>("payload", 16, false)?
            .finish();
        Ok(())
    }
}

struct Wrapped<'a> { t: Table<'a> }
impl<'a> Follow<'a> for Wrapped<'a> {
    type Inner = Wrapped<'a>;
    unsafe fn follow(buf: &'a [u8], loc: usize) -> Self::Inner { Wrapped { t: unsafe { Table::new(buf, loc) } } }
}
impl Verifiable for Wrapped<'_> {
    fn run_verifier(v: &mut Verifier, pos: usize) -> Result<(), InvalidFlatbuffer> {
        v.visit_table(pos)?.visit_field::<ForwardsUOffset<Vector<'_, u8>>>("payload", 4, false)?.finish();
        Ok(())
    }
}

fn check_id(buf: &[u8], id: &str) -> Result<(), CodecError> {
    if buf.len() < 8 { return Err(CodecError::Truncated(format!("flatbuffer is {} bytes, need at least 8", buf.len()))); }
    if &buf[4..8] != id.as_bytes() { return Err(CodecError::BadIdentifier { want: id.into(), got: String::from_utf8_lossy(&buf[4..8]).into_owned() }); }
    Ok(())
}
fn verify_err(e: InvalidFlatbuffer) -> CodecError { CodecError::Malformed(format!("flatbuffer verification failed: {e}")) }

pub(super) fn build_envelope(e: &Envelope) -> Vec<u8> {
    let mut b = FlatBufferBuilder::new();
    let op = b.create_string(&e.operation);
    let pl = b.create_vector(&e.payload);
    let s = b.start_table();
    b.push_slot::<u16>(4, e.version, 1);
    b.push_slot::<u64>(6, e.id, 0);
    b.push_slot::<u64>(8, e.correlation_id, 0);
    b.push_slot::<u8>(10, e.kind as u8, 0);
    b.push_slot_always::<WIPOffset<&str>>(12, op);
    b.push_slot::<u8>(14, e.codec as u8, 0);
    b.push_slot_always::<WIPOffset<Vector<u8>>>(16, pl);
    let t = b.end_table(s);
    b.finish(t, Some(WIRE_ID));
    b.finished_data().to_vec()
}

pub(super) fn parse_envelope(buf: &[u8]) -> Result<Envelope, CodecError> {
    check_id(buf, WIRE_ID)?;
    let m = flatbuffers::root_with_opts::<Msg>(&VerifierOptions::default(), buf).map_err(verify_err)?;
    // SAFETY: the buffer was verified above, so every slot read below is in bounds and correctly typed.
    unsafe {
        let version = m.t.get::<u16>(4, Some(1)).unwrap_or(1);
        if version != super::WIRE_VERSION { return Err(CodecError::BadVersion(version)); }
        let kind = super::Kind::from_u8(m.t.get::<u8>(10, Some(0)).unwrap_or(0))?;
        let codec = super::Codec::from_u8(m.t.get::<u8>(14, Some(0)).unwrap_or(0))?;
        Ok(Envelope {
            version,
            id: m.t.get::<u64>(6, Some(0)).unwrap_or(0),
            correlation_id: m.t.get::<u64>(8, Some(0)).unwrap_or(0),
            kind,
            operation: m.t.get::<ForwardsUOffset<&str>>(12, None).unwrap_or("").to_string(),
            codec,
            payload: m.t.get::<ForwardsUOffset<Vector<u8>>>(16, None).map(|v| v.bytes().to_vec()).unwrap_or_default(),
        })
    }
}

pub(super) fn build_wrapped(payload: &[u8]) -> Vec<u8> {
    let mut b = FlatBufferBuilder::new();
    let pl = b.create_vector(payload);
    let s = b.start_table();
    b.push_slot_always::<WIPOffset<Vector<u8>>>(4, pl);
    let t = b.end_table(s);
    b.finish(t, Some(WRAP_ID));
    b.finished_data().to_vec()
}

pub(super) fn parse_wrapped(buf: &[u8]) -> Result<Vec<u8>, CodecError> {
    check_id(buf, WRAP_ID)?;
    let m = flatbuffers::root_with_opts::<Wrapped>(&VerifierOptions::default(), buf).map_err(verify_err)?;
    // SAFETY: verified above.
    Ok(unsafe { m.t.get::<ForwardsUOffset<Vector<u8>>>(4, None) }.map(|v| v.bytes().to_vec()).unwrap_or_default())
}
