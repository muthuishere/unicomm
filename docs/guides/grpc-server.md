# gRPC server: `unicomm grpc serve`

A gRPC server over post-quantum TLS (ALPN `h2`), built on hyper's HTTP/2 (no tonic). It logs every call with the key exchange and `grpc-status`. Source: `mvp/src/grpc_server.rs`; tests: `mvp/tests/grpc_server.rs`, `mvp/tests/proxy_grpc.rs`.

`unicomm grpc serve ARGS` calls `grpc_server::run(ARGS)`. Three things it can serve, combined freely (with none given it serves `--echo`):

| flag | what |
|---|---|
| `--echo` | built-in `unicomm.demo.Echo` (`Say` unary, `Repeat` server stream, `Collect` client stream, `Chat` bidi; proto in `mvp/schema/echo.proto`), `grpc.health.v1.Health` (Check, Watch) and `grpc.reflection.v1` + `v1alpha` |
| `--desc set.desc` (+ `--mock` / `--mock-file`) | any service from a FileDescriptorSet (`protoc --include_imports --descriptor_set_out=set.desc x.proto`) answered with canned JSON; also served by reflection, so `grpcurl` works without the .proto |
| `--backend TARGET` | forward every call that has no local handler to a real gRPC server: `host:port` or `h2c://host:port` (plain h2), `https://host:port` (TLS, h2, `--backend-ca FILE`). This is a PQ-terminating gRPC front with streaming and trailers; `grpc-status`/`grpc-message` of the backend come back |

Other flags: `--listen host:port` (default 127.0.0.1:50051), `--policy hybrid|pq-required|cnsa2|classical`, `--cert F --key F` (default: the local dev CA in `--cert-dir`, default `certs`; `certs/ca.pem` is the CA to trust), `--client-ca F` (mTLS), `--h2c` (no TLS, for an upstream behind `unicomm serve`), `--max-message-size N` (default 16 MiB, both directions), `--max-streams N` (per connection, default 128), `--max-conn-bytes N` (total request bytes per connection, default unlimited), `--grace SECONDS` (drain on SIGINT/SIGTERM, default 10), `--no-log`.

## Mocks

```sh
unicomm grpc serve --listen 127.0.0.1:50051 --desc hello.desc \
  --mock '{"hello.Greeter/SayHello": {"message": "hi from the mock"},
           "hello.Greeter/Countdown": [{"n": 3}, {"n": 2}, {"n": 1}],
           "hello.Greeter/Secret": {"_grpc_error": {"code": 7, "message": "no"}}}'
```

Keys are `pkg.Service/Method` (or `pkg.Service.Method`); values are proto3 JSON. For server-streaming methods an array is the sequence of responses; for bidi methods one response per request, cycling. `{"_grpc_error": {...}}` makes the method fail. A mock that matches no method, or does not fit the response type, is rejected at startup. Requests are validated against the input type (INVALID_ARGUMENT). Unmocked methods answer UNIMPLEMENTED. `--mock-file FILE` takes the same JSON from a file (repeatable).

## Simulator: generated data, config file, REST transcoding, record/replay, admin

With `--desc` (or `--config`) every method of the descriptor set gets a handler. Per call it picks, in this order: `match` rule, `sequence`, configured `error`, `http` mapping, configured `response`, **replay** (`--replay`), **gRPC backend** (`--backend`), **HTTP backend** (`--http-backend`), then **generated** data (unless `--no-generate`), else UNIMPLEMENTED. At startup it prints `serving N services, M methods: Svc/Method=generated|mock|http|grpc-backend|replay, ...` (also in the `ready` event as `summary` and `methods`).

Config file (`--config unicomm-grpc.json`, flags override it; relative `desc` paths resolve against the cwd, then the config's directory):

```json
{ "desc": "api.desc", "listen": "127.0.0.1:50051", "policy": "hybrid",
  "defaults": {"latencyMs": 0, "jitterMs": 0, "errorRate": 0.0, "generate": true, "streamCount": 3, "streamIntervalMs": 0},
  "forwardHeaders": ["x-token"], "seed": 7,
  "methods": { "pkg.Svc/Method": {
      "response": {"..": ".."},                 "error": {"code": "NOT_FOUND", "message": ".."},
      "latencyMs": 50, "jitterMs": 10, "errorRate": 0.1, "streamCount": 5, "streamIntervalMs": 100,
      "match": [ {"when": {"user.id": "42"}, "response": {}}, {"when": {"id": {"regex": "^tmp-"}}, "error": {"code": 5}} ],
      "sequence": [ {"error": {"code": "UNAVAILABLE"}}, {"response": {}} ],
      "http": {"method": "GET", "url": "/users/{id}", "headers": {"x-k": "{id}"}, "body": "json|none|{template}", "responseMap": {"data": "."}, "errorMap": {"404": "NOT_FOUND"}} } },
  "backend": {"grpc": "host:port"} , "record": "dir", "replay": "dir", "admin": "127.0.0.1:9100" }
```

- Matching and path lookups use proto field names (`user_id`); camelCase or other case works too. `when` values compare loosely (5 equals "5"); `{"regex": ".."}` matches the string form. First matching rule wins. `sequence` is a per-method counter that cycles; admin `POST /reset` zeroes it. A config response that does not fit the output type, an unknown method or a bad regex is rejected (at startup; on hot reload the old config stays).
- **Generated data** is built from the output message: field-name-aware (email, name, id/uuid, url, phone, city, price, count, *_at timestamps, status, ...), enums (non-zero), repeated 1-3, maps, nested (depth 3), one oneof member, Timestamp/Duration/wrappers. With `--seed N` the same request on the same method gives the same data (keyed by seed + method + request), on any server; without a seed data differs per call. Map entries have no defined wire order, so compare decoded messages, not bytes.
- **Latency / errors**: `--latency MS --jitter MS --error-rate F` (or per method / `defaults`); jitter adds 0..J ms. Error rate fails with UNAVAILABLE. `--chaos [--chaos-rate F]` fails ~20% of calls: UNAVAILABLE, DEADLINE_EXCEEDED, or an h2 stream reset (RST_STREAM; for server streams after the first message). The reset is a stream reset, not a closed TCP connection.
- **Hot reload**: with `--config` the file is polled every 200 ms and reloaded on change (`--no-watch` turns it off; `--watch` is accepted). Reloaded: defaults, methods, forwardHeaders. Not reloaded (restart): desc, listen, policy, backend, record, replay, seed. Admin `POST /reload` forces it.
- **REST transcoding** (`http` on a method, `--map 'pkg.Svc/Method=GET /users/{id}'`, or `--http-backend URL` with `google.api.http` annotations found in the descriptor; with a base URL and no mapping a method becomes `POST /pkg.Svc/Method` with the request as JSON). `{id}` / `{a.b}` fill from the request (an empty value is INVALID_ARGUMENT); other non-default fields become the query (GET, DELETE) or the JSON body (annotation `body: "field"` / `"*"` supported). The JSON answer is decoded into the output message ignoring unknown fields (a bare array fills a message's only repeated field; `responseMap` renames `from` -> `to`, dotted paths, `"."` merges). Status: 400 INVALID_ARGUMENT, 401 UNAUTHENTICATED, 403 PERMISSION_DENIED, 404 NOT_FOUND, 409 ALREADY_EXISTS, 429 RESOURCE_EXHAUSTED, 500 INTERNAL, 501 UNIMPLEMENTED, 502/503 UNAVAILABLE, 504 and timeouts DEADLINE_EXCEEDED (the call's `grpc-timeout` is the upstream timeout, else 30 s), connect failure UNAVAILABLE; `errorMap` overrides. `--forward-header NAME` copies that gRPC metadata key. Server-streaming methods read NDJSON, SSE (`data:` events, `[DONE]` ends) or a JSON array as messages. An https upstream uses the same PQ policy as the listener (`--policy`, `--http-ca FILE`); each call prints an `upstream` JSON line with the negotiated key exchange, and `/calls` carries it.
- **Record / replay**: `--record DIR` stores every unary or server-streaming call forwarded to a gRPC or HTTP backend as `DIR/NNNN-Svc.Method.json` (method, request, response, status, timing_ms, via, upstream) and keeps `DIR/unicomm-grpc.json` up to date, one `match` rule per distinct request: edit it and serve it with `--config`. `--replay DIR` answers a call whose method and request equal a recording (defaults ignored; repeats cycle through repeated recordings), status included; anything else falls through to the backend or generated data.
- **Admin**: `--admin 127.0.0.1:PORT` is read-only JSON over HTTP/1.1, plain only on loopback; any other address (or `--admin-tls`) is served over TLS with the server certificate and the `--policy`. `GET /health`, `/methods` (kind, mode, calls, errors), `/calls?limit=N` (newest first; request, response, status, latency_ms, peer, key_exchange, upstream; last 500 kept), `/connections` (peer, key exchange, call count), `/config` (config in effect, seed, chaos, backends); `POST /reset` clears calls and counters, `POST /reload` re-reads the config.

### Stateful CRUD (tables)

Bind methods to in-memory tables so a created entity can be read, listed, updated and deleted. Config (the format \`grpc init --crud\` writes):

\`\`\`json
{ "tables": {"items": {"message": "pkg.Item", "idField": "id", "idStrategy": "uuid|prefix|seq", "idPrefix": "itm_", "seed": [{"id": "s1", "name": "first"}]}},
  "bindings": {"pkg.Svc/GetItem": {"table": "items", "action": "get"}, "pkg.Svc/ListItems": {"table": "items", "action": "list"}} }
\`\`\`

Actions: get, list, create, update, delete. \`--crud\` (or \`"crud": true\`) also binds by name, with no config: \`GetX\`/\`CreateX\`/\`UpdateX\`/\`DeleteX\` use table \`xs\` (pluralised snake case), \`ListXs\` uses \`xs\`; the entity is the output message (or its single message field); methods with explicit config are left alone, and an entity without an \`id\` field is skipped. Behaviour:

- Request shapes: the request is the entity, carries it in one message field (\`item\`), or has flat entity fields; the id is read from \`idField\`, \`<entity>_id\` or \`name\` (last path segment). The response is the entity, a wrapper with one entity field, or Empty (delete).
- create: id generated when absent (uuid; prefix = idPrefix + 8 hex; seq = idPrefix + counter, a number for integer ids; deterministic with \`--seed\`), ALREADY_EXISTS on a duplicate id. get/update/delete: NOT_FOUND for a missing id, INVALID_ARGUMENT when the request has no id.
- update merges the provided non-default fields (nested objects deep-merged, id immutable); a \`google.protobuf.FieldMask\` field limits it to the masked paths (a masked field absent from the entity is cleared).
- list: \`page_size\`/\`limit\`/\`per_page\` and \`page_token\` (an offset as a string; \`next_page_token\` and \`total_size\`/\`total\`/\`count\` are filled when the response has them), equality filters on any top-level scalar entity field in the request, and \`filter: "owner=ann AND qty=2"\`. A server-streaming List streams the entities.
- State survives config hot reload (new tables are added, existing ones keep their rows); \`POST /reset\` restores the seeds; \`--state-file FILE\` writes every change to FILE and loads it at start (it wins over seeds). \`GET /tables\` on the admin port shows the rows.

### Verify, gRPC-Web, CORS

- \`POST /verify\` on the admin port: \`{"method": "pkg.Svc/M", "match": {"field.path": "value" | {"regex": ".."}}, "status": "NOT_FOUND"?, "times": {"atLeast": 1, "atMost": 3}}\` returns \`{"pass", "count", "expected", "matching": [calls]}\`. \`times\` may also be \`{"exactly": n}\` or a number; the default is at least once; \`atMost\` alone means at least 0. It reads the last 2000 calls; \`POST /reset\` clears them. 400 for an unknown method or a bad regex.
- gRPC-Web: \`application/grpc-web\` and \`application/grpc-web-text\` (base64) are served on the same listener as native gRPC. The trailers (grpc-status, grpc-message) come as a final \`0x80\` frame in the body; a failed call is an HTTP 200 with just that frame. The request body is read whole, so client streaming in gRPC-Web is one batch; server streaming works.
- \`--cors\` (library: \`builder.cors(true)\`): answers \`OPTIONS\` preflight (204, allow-origin = the request origin or \`*\`, allow-methods POST/OPTIONS, allow-headers echoed, max-age) and adds \`access-control-allow-origin\` and \`access-control-expose-headers: grpc-status, grpc-message, ...\` to every response. Without it OPTIONS is not a gRPC call (415).

## What it does

- Framing, trailers: 5-byte message framing, `grpc-status` and percent-encoded `grpc-message` in trailers (trailers-only when it fails before any message). Identity encoding only (a compressed message or `grpc-encoding` other than identity is UNIMPLEMENTED).
- Deadlines: `grpc-timeout` is enforced for the whole call (DEADLINE_EXCEEDED), also mid-stream.
- Cancellation: RST_STREAM or a dropped connection cancels the handler (`Ctx::cancelled()`; streams are dropped).
- Limits: per-message limit checked from the length prefix before buffering (RESOURCE_EXHAUSTED); a response message over the send limit also fails with RESOURCE_EXHAUSTED; per-connection concurrent streams and total request bytes.
- Log: a `handshake` JSON line per connection (group, cipher, policy, post_quantum) and a `call` line per RPC: method, key_exchange, post_quantum, peer, grpc_status, grpc_message, ms (a call the client abandoned logs CANCELLED).
- Graceful shutdown: stop accepting, GOAWAY, wait for in-flight calls up to `--grace`.

## As a library

```rust
let server = GrpcServer::builder()
    .unary("pkg.Svc/Method", |ctx, bytes| async move { Ok(bytes) })   // server_stream / client_stream / bidi likewise
    .with_builtin()                       // echo + health + reflection
    .max_message_size(8 << 20).log_calls(true).build()?;
let running = grpc_server::start(server, ListenOpts::default()).await?;      // TLS, or tls: false for h2c
```

`GrpcServer::handle(request, ConnInfo, budget)` serves one call from any hyper/axum h2 connection and `serve_connection` serves a whole h2 connection, so `unicomm server` can mount it later (not wired in this change).

## Honest limits

- Simulator: only methods of the `--desc` set are tracked in the admin views (echo, health and reflection are not). Client-streaming and bidi methods are not recorded or replayed (bidi answers each request like a unary call; a client stream is answered from its first message); with a gRPC backend and no explicit mock they pass through untouched. Chaos drops are a real h2 stream reset (RST_STREAM, INTERNAL_ERROR; for server streams after the first message), not a closed TCP connection. CRUD state is one process, one lock; bidi/client-streaming CRUD actions are not supported, and list order is insertion order (no order_by). Config hot reload is by polling; descriptors are fixed at start. OpenAPI-derived mappings are consumed as `methods.*.http` entries; there is no OpenAPI parser here. HTTP upstream is one HTTP/1.1 connection per call (no pooling, no redirects, no HTTP/2).

- Prototype; no auth, no per-call interceptors, no compression, no HTTP/3 or HTTP/1.1 (grpc-web) support, no client-side load balancing.
- Backend forwarding is one pooled h2 connection; the backend's initial response metadata is not forwarded (trailers and messages are); a request cancelled by the client resets the backend stream.
- The Echo reply field `forwarded_key_exchange` repeats the `x-unicomm-key-exchange` request header; only trust it behind `unicomm serve`, which strips client-supplied `X-UniComm-*` headers.
- Tested on macOS loopback only. `unicomm grpc serve` dispatch lives in bin/unicomm.rs; these tests drive `grpc_server::run` and the library directly, not the binary subcommand.