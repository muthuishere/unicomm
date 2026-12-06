# Codecs and the wire envelope

`unicomm_core::codec` converts payloads between formats through one model (`serde_json::Value`) and defines the opt-in
custom wire format. Standard REST and gRPC clients are unaffected; the envelope is only used when you choose it.

| codec | use it for | notes |
|---|---|---|
| raw | files, media, streams | JSON string = its UTF-8; `{"$base64":"..."}` = those bytes |
| json | HTTP APIs, debugging | |
| msgpack | compact schemaless | binary values rejected (JSON has none) |
| cbor | compact schemaless, RFC 8949 | same |
| protobuf | gRPC, generated services | descriptor set (`--desc`, no protoc) or `.proto` (`--proto`, needs protoc); proto3 JSON mapping (int64 as strings) |
| flatbuffers | envelope; schemaless payload wrap | arbitrary `.fbs` schemas need `flatc`, not supported here |

## Envelope and framing

Frame = u32 big-endian length + one FlatBuffer (`schema/unicomm_wire.fbs`, identifier `UNCM`, version 1). The length is
checked against a maximum (default 16 MiB) before anything is allocated; the FlatBuffer goes through the verifier before
any field is read; bad identifier, version, enum value or truncation is an error, never a panic.

```rust
use unicomm_core::codec::*;
let env = Envelope::new(Kind::Request, "echo.Say", Codec::Json, br#"{"hi":1}"#.to_vec());
let frame = env.to_frame(DEFAULT_MAX_FRAME)?;            // send
let mut r = FrameReader::with_max(socket, 1 << 20);       // receive
while let Some(env) = r.read_envelope().await? { /* env.payload_value(&Options::default())? */ }
```

API: `Codec`, `Kind`, `Envelope` (`encode/decode/to_frame/payload_value`), `encode/decode/convert`, `Options`/`Schema`
(protobuf), `encode_frame/decode_frame/write_frame`, `FrameReader`, `CodecError`, `DEFAULT_MAX_FRAME`.

## CLI

```
echo '{"a":1}' | unicomm codec encode --to msgpack --hex
echo '{"a":1}' | unicomm codec encode --to msgpack | unicomm codec convert --from msgpack --to cbor | unicomm codec decode --from cbor
echo '{"id":1,"name":"x"}' | unicomm codec encode --to protobuf --desc mvp/tests/golden/sample.desc --type demo.Sample --hex
echo '{"hi":1}' | unicomm codec envelope pack --op echo.Say --kind request --codec json --frame | unicomm codec envelope unpack --frame
unicomm codec list
```

Golden vectors live in `mvp/tests/golden/*.hex` and are asserted byte for byte; regenerate with `UPDATE_GOLDEN=1` only for an
intentional wire change.
