# Guides

| Guide | Covers |
|---|---|
| [grpc.md](grpc.md) | `unicomm grpc call|list|describe|health`, and `pull|init|info|example|collection|verify|call --all`: the post-quantum gRPC client and schema tooling (hyper h2, no tonic) |
| [grpc-server.md](grpc-server.md) | `unicomm grpc serve`: echo, mocks, simulator, REST transcoding, record/replay, CRUD tables, admin API, gRPC-Web, limits |
| [mcp.md](mcp.md) | `unicomm mcp serve|list|call|config`: gRPC, HTTP and OpenAPI as MCP tools, credentials, access control, audit log |
| [check.md](check.md) | `unicomm check`: readiness score, level, `--min-score` gate, badge, SSH check |
| [codecs.md](codecs.md) | `unicomm codec`: json, msgpack, cbor, protobuf, flatbuffers, raw and the `UniComm.Wire.Message` envelope |
| [transports.md](transports.md) | `unicomm net`: tcp, tls, udp, unix, npipe, stdio, framing and limits |
| [quic-webtransport.md](quic-webtransport.md) | `unicomm quic`: raw QUIC streams and datagrams, WebTransport |
| [how-unicomm-is-built-and-deployed.md](how-unicomm-is-built-and-deployed.md) | Build, release and deployment of the binary and the site |

What is built, tested and missing: [ADR-0023](../adr/0023-protocol-and-codec-coverage.md) (protocols and codecs), [ADR-0024](../adr/0024-mcp-gateway-on-toolnexus.md) (MCP), [ADR-0025](../adr/0025-grpc-developer-tooling-serve-simulation-crud-grpc-web.md) (gRPC tooling), [ADR-0026](../adr/0026-readiness-score-levels-and-badge.md) (readiness score). How we compare to other mock servers: [competitive notes](../competitive-notes.md). Related: [api-to-api.md](../api-to-api.md) for `unicomm proxy`.
