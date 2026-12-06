# ADR-0025: gRPC developer tooling: pull, serve (simulation, HTTP backend, CRUD, record/replay) and gRPC-Web

Status: Proposed (2026-12-07) · Date: 2026-12-07

## Context
ADR-0023 covered the gRPC client, a mock server and a pass-through backend. People who build or test a gRPC service also need a schema from what they already have (a live server, an OpenAPI file, JSON samples), a fake server that behaves like a real one (data, latency, errors, state), a way to put a gRPC face on an existing REST API, and a way to call and check it. Competing mock servers cover parts of this (see [competitive-notes.md](../competitive-notes.md)); none of that changes the PQ rule of ADR-0002: every connection UniComm makes or accepts runs the UniComm TLS policy and reports the negotiated group. This ADR records the decisions and the gaps. Code: `mvp/src/grpc/` (client, `cli.rs`, `gen/`), `mvp/src/grpc_server.rs` and `mvp/src/grpc_server/*`. Guides: [grpc.md](../guides/grpc.md), [grpc-server.md](../guides/grpc-server.md).

## Decision

### 1. One config file joins pull, serve, call and mcp
`unicomm grpc pull SOURCE --out DIR` writes `<name>.proto`, `<name>.desc` and `unicomm-grpc.json`. The same file is read by `grpc serve --config`, `grpc call --config`, `grpc info/example/collection` and `unicomm mcp`. Sources: server reflection, OpenAPI 3 / Swagger 2 (JSON and YAML), `.proto` (needs protoc), `.desc`, a git URL or directory of protos, JSON samples (`--from-json`), and Postman or HAR (best effort, marked as such). Without protoc the reflection, OpenAPI, JSON-sample, Postman and HAR paths still work because descriptors are built in code (`gen/`, tests `tests/grpc_gen.rs`).

### 2. The simulator is a decision chain, not a script
Per call the server picks, in order: `match` rule, `sequence`, configured `error`, `http` mapping, configured `response`, CRUD binding, replay, gRPC backend, HTTP backend, generated data (unless `--no-generate`), else UNIMPLEMENTED. `--simulate` ignores `http` mappings and backends so a config pulled from OpenAPI can serve generated or CRUD data without the real API. Generated data is field-name-aware and deterministic with `--seed` (same seed, method and request give the same data on any server). Latency, jitter and error rate apply per method or in `defaults`; `--chaos` fails a fraction of calls with UNAVAILABLE, DEADLINE_EXCEEDED or an h2 stream reset (RST_STREAM; for a server stream after the first message). Config is hot reloaded by polling every 200 ms (`--no-watch` turns it off), and a bad edit keeps the old config. Tests: `generated_is_deterministic_with_seed_and_fits_the_descriptor`, `match_sequence_error_latency_and_error_rate`, `chaos_fails_calls_with_transient_codes`, `chaos_can_reset_the_stream`, `config_file_hot_reloads_and_a_bad_edit_keeps_the_old_config` (`tests/grpc_sim.rs`).

### 3. REST transcoding in the serve path
A method can be answered by an HTTP call: `http` in the config, `--map 'pkg.Svc/Method=GET /users/{id}'`, or `--http-backend URL` with `google.api.http` annotations in the descriptor. Path parameters come from the request, other fields become the query (GET, DELETE) or the JSON body; HTTP status maps to a gRPC code (`errorMap`, defaults otherwise); NDJSON and SSE answers become server streams. The upstream request is made by our own client under the same `--policy` for https URLs (test `http_transcoding_path_query_body_headers_and_status_mapping`, `http_server_stream_from_ndjson_and_sse_and_default_mapping`).

### 4. Record and replay stay on the unary and server-stream path
`--record DIR` stores each call forwarded to a gRPC or HTTP backend and keeps `DIR/unicomm-grpc.json` current, one `match` rule per distinct request, so a recording is a config you can edit. `--replay DIR` answers a call whose method and request equal a recording (tests `record_then_replay_and_edit_the_recorded_config`, `record_while_forwarding_to_a_grpc_backend`).

### 5. Stateful CRUD is in memory, bound by name or by config
`tables` and `bindings` (or `--crud` to bind `GetX/ListXs/CreateX/UpdateX/DeleteX` by name) give get, list (paging, equality filters, `filter` strings), create (id strategies uuid, prefix, seq), update (merge, FieldMask) and delete. State survives a config reload, `POST /reset` restores seeds, `--state-file FILE` persists every change. Tests: `crud_bindings_lifecycle_errors_paging_filters_and_masks`, `crud_update_delete_and_auto_bind`, `crud_state_survives_hot_reload_resets_and_persists_to_a_state_file`.

### 6. Admin API is read-mostly, loopback plain, otherwise TLS
`--admin ADDR`: `GET /health /methods /calls /config /connections /tables`, `POST /verify /reset /reload`. Plain HTTP only on loopback; any other address or `--admin-tls` uses the server certificate and the `--policy`. `/verify` takes `{"method","match","times"}` and returns `{"pass","count","matching"}`; `unicomm grpc verify` is its CLI (tests `admin_endpoint_reports_methods_calls_config_and_resets`, `admin_verify_counts_matching_calls_against_times`, `verify_posts_to_the_admin_endpoint`).

### 7. gRPC-Web and CORS on the same listener
`application/grpc-web` and `application/grpc-web-text` are served beside native gRPC, trailers as a final `0x80` frame. `--cors` answers preflight and exposes `grpc-status` and `grpc-message`. This reverses the earlier "no grpc-web" gap of ADR-0023 for the server; the client does not speak gRPC-Web (tests `grpc_web_binary_and_text_with_trailers_in_the_body`, `cors_preflight_and_exposed_headers`).

### 8. Call, collection, smoke and example are client-side conveniences
`grpc example` prints a request skeleton or a filled one (`--fill`), `grpc call --all` calls every unary method with a filled request and prints a PASS/FAIL table (exit 1 on any failure), `grpc collection add|list|run` stores calls in `unicomm-grpc-calls.json` (test `init_scaffold_info_example_collection_and_call_all`).

## Consequences
- One file format ties four commands together, so a schema pulled once serves a fake, a smoke test and an MCP gateway.
- The tooling is big; most of it is not PQ-specific. It is there because a PQ gRPC client and server that cannot be pointed at a real service's schema or faked cheaply will not be adopted.

## Gaps (honest)
- gRPC compression is unsupported (identity only), client and server.
- Chaos drop is an h2 stream reset (RST_STREAM), not a TCP connection reset.
- Client-streaming and bidi methods are not recorded, replayed or CRUD-bound (bidi answers each request like a unary call; a client stream is answered from its first message).
- Hot reload covers defaults, methods and forwardHeaders; `desc`, `listen`, `policy`, `backend`, `record`, `replay` and `seed` need a restart.
- OpenAPI to proto: one service per spec; request messages are flat (path, query and body fields side by side); a bare array or primitive body or response is wrapped in a message; properties are in alphabetical order (so field numbers depend on names, and adding a property can renumber later ones); header and cookie parameters are skipped; enum values that are not legal identifiers are renamed (recorded in `_notes`).
- Postman and HAR import is best effort.
- HTTP upstream is one HTTP/1.1 connection per call (no pooling, no redirects, no HTTP/2).
- CRUD is one process and one lock; list order is insertion order.
- The gRPC-Web client side is not built; client streaming over gRPC-Web is one batch.
- Tested on macOS loopback only.
