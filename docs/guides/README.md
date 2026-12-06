# Guides

| Guide | Covers |
|---|---|
| [grpc.md](grpc.md) | `unicomm grpc call|list|describe|health`: the post-quantum gRPC client (hyper h2, no tonic) |
| [grpc-server.md](grpc-server.md) | `unicomm grpc serve`: echo, mocks from a descriptor set, backend forwarding, limits |
| [codecs.md](codecs.md) | `unicomm codec`: json, msgpack, cbor, protobuf, flatbuffers, raw and the `UniComm.Wire.Message` envelope |
| [transports.md](transports.md) | `unicomm net`: tcp, tls, udp, unix, npipe, stdio, framing and limits |
| [quic-webtransport.md](quic-webtransport.md) | `unicomm quic`: raw QUIC streams and datagrams, WebTransport |
| [how-unicomm-is-built-and-deployed.md](how-unicomm-is-built-and-deployed.md) | Build, release and deployment of the binary and the site |

What is built, tested and missing across all of these: [ADR-0023](../adr/0023-protocol-and-codec-coverage.md). Related: [api-to-api.md](../api-to-api.md) for `unicomm proxy`.
