//! Golden vectors, round trips and malformed-input tests for unicomm_core::codec.
//! Regenerate vectors with UPDATE_GOLDEN=1 (then review the diff: any change is a wire-format change).
use serde_json::{json, Value};
use unicomm_core::codec::*;

fn golden(name: &str, bytes: &[u8]) {
    let path = format!("{}/tests/golden/{name}.hex", env!("CARGO_MANIFEST_DIR"));
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    if std::env::var("UPDATE_GOLDEN").is_ok() { std::fs::write(&path, format!("{hex}\n")).unwrap(); }
    let want = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("missing golden {path}; run with UPDATE_GOLDEN=1"));
    assert_eq!(hex, want.trim(), "golden mismatch for {name}");
}
fn sample() -> Value { json!({"id": 1, "name": "unicomm", "ok": true, "tags": ["pq", "codec"]}) }
fn schema() -> Options {
    let d = std::fs::read(format!("{}/tests/golden/sample.desc", env!("CARGO_MANIFEST_DIR"))).unwrap();
    Options::protobuf(Schema::from_descriptor_set(&d).unwrap(), "demo.Sample")
}
fn env_sample() -> Envelope {
    let mut e = Envelope::new(Kind::Request, "echo.Say", Codec::Json, b"{\"hi\":1}".to_vec());
    e.id = 7; e.correlation_id = 3; e
}

#[test]
fn golden_envelope_and_frame() {
    let e = env_sample();
    golden("envelope", &e.encode());
    golden("envelope_frame", &e.to_frame(DEFAULT_MAX_FRAME).unwrap());
    assert_eq!(Envelope::decode(&e.encode()).unwrap(), e);
    assert_eq!(&e.encode()[4..8], b"UNCM");
}

#[test]
fn golden_each_codec() {
    let (v, o) = (sample(), schema());
    for c in Codec::ALL {
        if c == Codec::Raw { continue; }
        let b = encode(c, &v, &o).unwrap();
        golden(&format!("sample_{}", c.name()), &b);
        assert_eq!(decode(c, &b, &o).unwrap(), v, "{c:?} round trip");
    }
    golden("sample_raw", &encode(Codec::Raw, &json!("raw bytes"), &o).unwrap());
    assert_eq!(decode(Codec::Raw, &[0xff, 0x00], &o).unwrap(), json!({"$base64": "/wA="}));
    assert_eq!(encode(Codec::Raw, &json!({"$base64": "/wA="}), &o).unwrap(), vec![0xff, 0]);
}

#[test]
fn text_to_binary_conversions_chain() {
    let (v, o) = (sample(), Options::default());
    let j = encode(Codec::Json, &v, &o).unwrap();
    let m = convert(Codec::Json, Codec::MessagePack, &j, &o).unwrap();
    let c = convert(Codec::MessagePack, Codec::Cbor, &m, &o).unwrap();
    let back = convert(Codec::Cbor, Codec::Json, &c, &o).unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&back).unwrap(), v);
}

#[test]
fn protobuf_needs_schema_and_type() {
    let e = encode(Codec::Protobuf, &sample(), &Options::default()).unwrap_err();
    assert!(e.to_string().contains("schema"), "{e}");
    let mut o = schema(); o.message = Some("demo.Nope".into());
    assert!(decode(Codec::Protobuf, &[], &o).unwrap_err().to_string().contains("not found"));
}

#[test]
fn protobuf_from_proto_file_when_protoc_present() {
    if std::process::Command::new("protoc").arg("--version").output().is_err() { eprintln!("protoc absent: skipped"); return; }
    let p = std::path::PathBuf::from(format!("{}/tests/golden/sample.proto", env!("CARGO_MANIFEST_DIR")));
    let o = Options::protobuf(Schema::from_proto_file(&p).unwrap(), "demo.Sample");
    assert_eq!(encode(Codec::Protobuf, &sample(), &o).unwrap(), encode(Codec::Protobuf, &sample(), &schema()).unwrap());
}

#[test]
fn frames() {
    let f = encode_frame(b"abc", 10).unwrap();
    assert_eq!(f, [0, 0, 0, 3, b'a', b'b', b'c']);
    assert_eq!(decode_frame(&f, 10).unwrap(), (&b"abc"[..], 7));
    assert!(matches!(encode_frame(b"abcdefghijk", 10), Err(CodecError::FrameTooLarge { .. })));
    assert!(matches!(decode_frame(&f[..2], 10), Err(CodecError::Truncated(_))));
    assert!(matches!(decode_frame(&f[..5], 10), Err(CodecError::Truncated(_))));
    // oversize length is rejected from the 4 byte header alone, before the body exists
    assert!(matches!(decode_frame(&[0xff, 0xff, 0xff, 0xff], DEFAULT_MAX_FRAME), Err(CodecError::FrameTooLarge { .. })));
    assert!(matches!(decode_frame(&[0, 0, 0, 11], 10), Err(CodecError::FrameTooLarge { len: 11, max: 10 })));
}

#[tokio::test]
async fn frame_reader_streams_and_bounds() {
    let mut wire = Vec::new();
    for e in [env_sample(), Envelope::new(Kind::End, "", Codec::Raw, vec![])] { wire.extend(e.to_frame(DEFAULT_MAX_FRAME).unwrap()); }
    // one byte at a time
    let (mut tx, rx) = tokio::io::duplex(1);
    let w = wire.clone();
    tokio::spawn(async move { use tokio::io::AsyncWriteExt; for b in w { tx.write_all(&[b]).await.unwrap(); } });
    let mut r = FrameReader::new(rx);
    assert_eq!(r.read_envelope().await.unwrap().unwrap(), env_sample());
    assert_eq!(r.read_envelope().await.unwrap().unwrap().kind, Kind::End);
    assert!(r.read_frame().await.unwrap().is_none(), "clean EOF");
    // oversize declared length: rejected without the body
    let mut r = FrameReader::with_max(&[0x7f, 0xff, 0xff, 0xff][..], 1024);
    assert!(matches!(r.read_frame().await, Err(CodecError::FrameTooLarge { .. })));
    // EOF mid-body and mid-header
    let mut r = FrameReader::new(&wire[..10]);
    assert!(matches!(r.read_frame().await, Err(CodecError::Truncated(_))));
    let mut r = FrameReader::new(&[0u8, 0][..]);
    assert!(matches!(r.read_frame().await, Err(CodecError::Truncated(_))));
    // write_frame
    let mut out = Vec::new();
    write_frame(&mut out, b"hi", 8).await.unwrap();
    assert_eq!(out, [0, 0, 0, 2, b'h', b'i']);
}

#[test]
fn malformed_envelopes_are_rejected() {
    let good = env_sample().encode();
    assert!(matches!(Envelope::decode(&[]), Err(CodecError::Truncated(_))));
    assert!(matches!(Envelope::decode(&good[..6]), Err(CodecError::Truncated(_))));
    let mut bad_id = good.clone(); bad_id[4..8].copy_from_slice(b"NOPE");
    assert!(matches!(Envelope::decode(&bad_id), Err(CodecError::BadIdentifier { .. })));
    // a cut may only drop trailing alignment padding; it must never yield a different envelope
    for cut in 8..good.len() { if let Ok(e) = Envelope::decode(&good[..cut]) { assert_eq!(e, env_sample(), "cut {cut}"); assert!(cut + 4 >= good.len()); } }
    let mut wrong = env_sample(); wrong.version = 2;
    assert!(matches!(Envelope::decode(&wrong.encode()), Err(CodecError::BadVersion(2))));
    assert!(Envelope::decode(&good).is_ok());
    // wrong-codec garbage
    assert!(decode(Codec::FlatBuffers, &good, &Options::default()).is_err(), "UNCM is not an UNCP wrapper");
    assert!(decode(Codec::MessagePack, &[0x92, 0x01], &Options::default()).is_err());
    assert!(decode(Codec::MessagePack, &[0x01, 0x02], &Options::default()).is_err(), "trailing bytes");
    assert!(decode(Codec::Cbor, &[0xa1], &Options::default()).is_err());
    assert!(decode(Codec::Json, b"{", &Options::default()).is_err());
}

#[test]
fn random_bytes_never_panic() {
    let mut s: u64 = 0x9e3779b97f4a7c15;
    let mut next = || { s ^= s << 13; s ^= s >> 7; s ^= s << 17; s };
    let o = schema();
    let good = env_sample().encode();
    for i in 0..4000 {
        let len = (next() % 80) as usize;
        let mut b: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        if i % 3 == 0 && b.len() >= 8 { b[4..8].copy_from_slice(b"UNCM"); }
        let _ = Envelope::decode(&b);
        let _ = decode_frame(&b, 64);
        for c in Codec::ALL { let _ = decode(c, &b, &o); }
        // mutate a valid envelope too
        let mut m = good.clone();
        let (p, v) = ((next() as usize) % m.len(), next() as u8);
        m[p] = v;
        let _ = Envelope::decode(&m);
    }
    // deep nesting must error, not overflow the stack
    let deep = vec![0x81u8; 100_000];
    let _ = decode(Codec::MessagePack, &deep, &o);
    let _ = decode(Codec::Cbor, &vec![0x81u8; 100_000], &o);
    let _ = decode(Codec::Json, "[".repeat(100_000).as_bytes(), &o);
}
