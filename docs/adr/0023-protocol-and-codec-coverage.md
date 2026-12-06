# ADR-0023: Protocol, transport and codec coverage

Status: Proposed (2026-12-06) · Date: 2026-12-06

Later work: gRPC developer tooling is ADR-0025, the MCP gateway ADR-0024, the readiness score ADR-0026.

## Context
The networking proposal (docs/proposals/UniComm_Networking_Proposal.md) lists the endpoints UniComm should speak (tcp, udp, unix, npipe, stdio, https, wss, grpc, quic, webtransport) and the serialization formats around them. Until now only HTTPS/WSS/HTTP/3 and the API-to-API proxy existed. The `grpc` branch adds a gRPC client and server, a codec layer with a wire envelope, raw transports, raw QUIC and WebTransport. ADR-0002 says every surface is classified and no PQ claim is blanket, so this ADR records what each protocol actually does and what is not covered. Tests are named from the test files in `mvp/tests/` (they were not re-run for this documentation change; the CLI examples in `mvp/README.md` were run against the built binary on macOS loopback). Anything without a test is marked untested.

## Decision

### 1. Protocol and transport matrix
PQ column: **PQ** = TLS 1.3 with the UniComm policy (ADR-0020), so X25519MLKEM768 under `hybrid` and `pq-required`; **none** = no cryptography, the CLI prints `* plaintext transport: not post-quantum, not encrypted` and refuses it under `pq-required`/`cnsa2`.

| Endpoint scheme | Native support | CLI client | CLI server | PQ status | Tests | Gaps |
|---|---|---|---|---|---|---|
| `https://`, `wss://` (h1/h2) | yes | `unicomm curl` | `unicomm server`, `unicomm proxy PORT` | PQ | `tests/downgrade.rs`, `tests/proxy_it.rs` | browsers and OS curl may not offer the hybrid |
| HTTP/3 | yes | `unicomm curl --http3` | `unicomm server`, `unicomm proxy --http3` | PQ | `tests/downgrade.rs` | the HTTP/3 front of `proxy` does not carry gRPC; no cnsa2 over QUIC |
| `grpc://` / gRPC over TLS (h2, ALPN `h2`) | yes, hyper h2, no tonic | `unicomm grpc call\|list\|describe\|health` | `unicomm grpc serve`; gRPC also passes through `unicomm proxy` | PQ (`--insecure-plaintext` / `--h2c` is none, refused under pq-required/cnsa2) | `tests/grpc_client.rs`, `tests/grpc_server.rs`, `tests/proxy_grpc.rs` | compression unsupported (identity only); grpc-web only on the server (ADR-0025); no auth or interceptors; macOS loopback only |
| `tls://` | yes | `unicomm net send\|ping` | `unicomm net listen` | PQ | `tests/transport.rs`: `tls_echo_negotiates_x25519mlkem768`, `tls_hybrid_default_also_pq`, `pq_required_refuses_classical_only_listener`, `tls_framed_echo` | none known |
| `tcp://` | yes | `unicomm net` | `unicomm net listen` | none | `tcp_echo_unframed`, `tcp_echo_framed`, `slow_loris_read_timeout`, `connection_limit_applies_backpressure` | plaintext |
| `udp://` | yes | `unicomm net` | `unicomm net listen` | none | `udp_echo`, `udp_oversize_datagram_dropped` | plaintext |
| `unix:///p.sock` | unix only | `unicomm net` | `unicomm net listen` | none (OS permissions) | `unix_socket_echo` | plaintext |
| `npipe://./pipe/n` | Windows only | `unicomm net send\|ping` | none | none | none: not compiled or run here | **untested**; no listener |
| `stdio://cmd?arg=a` | yes | `unicomm net send\|ping` | **listen unsupported** (use `--exec` on a tcp/tls/udp/unix listener) | none | `stdio_echo_via_cat`, `listener_exec_bridges_a_command` | listen is refused by design |
| `quic://` (ALPN `unicomm/1`) | yes, quinn | `unicomm quic send\|ping` | `unicomm quic listen` | PQ | `tests/quicraw.rs`: `negotiates_x25519mlkem768`, `echo_on_concurrent_streams`, `datagram_echo`, `pq_required_refuses_classical_listener`, `alpn_mismatch_is_reported`, `oversize_stream_is_reset_with_code_2` | cnsa2 unsupported over QUIC (`cnsa2_is_refused_clearly`); no unidirectional streams |
| `webtransport://` (ALPN `h3`) | yes, wtransport 0.7.2 | `unicomm quic wt send` | `unicomm quic wt listen` | PQ | `webtransport_session_echo`, `webtransport_pq_required_refuses_classical_listener` | **no browser or Go interop test**; no origin check, no auth, any path accepted |
| OTLP export | no | none | none | n/a | none | **not built** (no exporter in the code) |

### 2. Codec decisions
One data model (`serde_json::Value`) converts between formats; nothing here changes standard REST or gRPC clients (module `mvp/src/codec.rs`, tests `tests/codec.rs`, golden hex in `tests/golden/`).
- **FlatBuffers envelope.** The opt-in wire format is a u32 big-endian length followed by one FlatBuffer `UniComm.Wire.Message` (`mvp/schema/unicomm_wire.fbs`, identifier `UNCM`, version 1). The table is hand-written and verified: the length is checked against a maximum (default 16 MiB) before allocation, the verifier runs before any field is read, and bad identifier, version, enum or truncation is an error, never a panic (`malformed_envelopes_are_rejected`, `random_bytes_never_panic`).
- **Schemaless FlatBuffers wrap.** User payloads in FlatBuffers are a verified wrapper table (id `UNCP`) holding the JSON text as `[ubyte]`. Arbitrary user `.fbs` schemas would need `flatc` and are not supported.
- **Protobuf via descriptors.** prost-reflect with a FileDescriptorSet (`--desc`, no protoc) or a `.proto` (`--proto`, needs protoc, the test skips without it: `protobuf_from_proto_file_when_protoc_present`), proto3 JSON mapping (int64 as strings, bytes as base64).
- **JSON, MessagePack, CBOR.** Schemaless; binary values in MessagePack/CBOR input are rejected because JSON has no bytes type.
- **Raw.** Opaque bytes; a JSON string is its UTF-8, `{"$base64":"..."}` is those bytes.

### 3. No tonic: gRPC on hyper h2
Client and server use hyper's HTTP/2 directly over the crate's own rustls config. Reasons: (a) every connection must run the UniComm TLS policy and report the negotiated group (`* h2 key_exchange=...`), and refuse plaintext under PQ policies before connecting; (b) the same path must serve raw-bytes handlers, reflection v1 and v1alpha, mocks from descriptor sets and a pass-through backend, without generated code or a second TLS stack; (c) `GrpcServer::handle` mounts on any hyper/axum h2 connection. The cost is that tonic features are absent: no compression, no interceptors, no grpc-web client, no client-side load balancing. (The server later gained gRPC-Web, a simulator, CRUD tables and an admin API: ADR-0025.)

### 4. WebTransport on wtransport, one rustls
`wtransport` is built with `default-features = false, features = ["quinn", "dangerous-configuration"]` and driven by the same quinn `ServerConfig`/`ClientConfig` that raw QUIC uses (`build_with_quic_config`). The dependency tree has one rustls and one quinn (`cargo tree -d` shows no duplicate), and X25519MLKEM768 is negotiated and tested.

## Consequences
- The PQ claim is per row: PQ where the leg is TLS 1.3 or QUIC under the UniComm policy; none for tcp, udp, unix, npipe and stdio, and these say so on every use.
- Known gaps, stated once:
  - gRPC compression is unsupported (a compressed message or a non-identity `grpc-encoding` is UNIMPLEMENTED).
  - `npipe://` is untested (Windows only, not built or run here) and has no listener.
  - `stdio://` listen is unsupported.
  - WebTransport has no browser or Go (webtransport-go) interop test; only UniComm to UniComm on loopback.
  - Arbitrary `.fbs` schemas need `flatc`.
  - `cnsa2` is unsupported over QUIC and WebTransport (rustls QUIC needs AES-128-GCM negotiable; CNSA 2.0 is AES-256 only). Use TCP.
  - The HTTP/3 front of `unicomm proxy` has no gRPC.
  - `tests/downgrade.rs` (`downgrade_suite`) is flaky when stale servers still hold ports 8444 or 8446; kill them first.
  - No OTLP exporter exists.
- All results are macOS loopback only; no Linux or Windows run, no benchmark of gRPC, codecs or QUIC exists.
