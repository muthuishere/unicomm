# Competitive notes: mock and test servers (features only)

Date: 7 December 2026. This compares what the products do, not the companies. The competitor column comes from the public feature lists of MockServer (mock-server.com) and mockd (github.com/getmockd/mockd) read on 2026-12-07; it was **not** checked by running either tool, so a gap in that column means "not on the page I read", not "does not exist". The UniComm column is what `unicomm` 0.1.x does today, from the guides and tests in this repo (macOS loopback only, prototype).

## What each offers, by feature

| Feature | MockServer | mockd | UniComm (`grpc serve` / `mcp`) |
|---|---|---|---|
| Protocols mocked | HTTP/1.1, h2, HTTPS, gRPC, GraphQL, SOCKS, DNS, AsyncAPI messaging, SSE, WebSocket (experimental HTTP/3) | HTTP/HTTPS, gRPC, GraphQL, WebSocket, MQTT, SSE, SOAP | gRPC (plus gRPC-Web), echo; REST only as a backend a gRPC method calls. No GraphQL, MQTT, SOAP, WebSocket mock |
| gRPC from a schema | yes | yes, `.proto` via `--proto` | yes: `.desc`, `.proto` (protoc), server reflection, OpenAPI, JSON samples, Postman, HAR (`grpc pull`) |
| Generated data | templates (Velocity, Mustache, JavaScript) | not stated | field-name-aware generator, deterministic with `--seed` |
| Request matching | headers, body, query, more | not stated | `match` on request fields (loose equality, regex), `sequence` per method |
| Stateful behaviour | scenarios, CRUD data store | stateful CRUD | in-memory CRUD tables (get, list with paging and filters, create, update with FieldMask, delete), `--state-file`, `/reset` |
| Chaos and latency | latency, error codes, dropped or reset connections, malformed responses (HTTP, gRPC, TCP) | profiles (flaky, slow, offline), latency, errors, circuit breakers, throttling | latency, jitter, error rate, `--chaos` with real RST_STREAM; no TCP reset, no throttling |
| Record and replay | record proxied traffic to expectations | proxy recording imported as mocks | `--record` / `--replay` for unary and server-stream; recording is an editable config |
| Verification | assert requests were or were not sent | stated for its MCP tools | `POST /verify` on the admin port and `unicomm grpc verify` (at least, at most, exactly) |
| Forward to the real service | forward, proxy, HTTPS tunnelling | proxy | gRPC backend, HTTP backend (REST transcoding with `google.api.http`, `--map`) |
| Import | OpenAPI, WSDL, Postman, HAR, Pact | OpenAPI 3 and Swagger 2 | OpenAPI 3 and Swagger 2 (JSON and YAML), Postman and HAR (best effort); no WSDL, no Pact |
| Admin and UI | REST API, dashboard | admin REST API, dashboard | read-mostly admin JSON API (`/methods /calls /config /connections /tables`); no dashboard |
| Expose as MCP tools | MCP server for assistants | MCP server (18 tools) to manage mocks | `unicomm mcp`: exposes the gRPC and HTTP APIs themselves as tools, with credentials the model never sees, read-only default, audit log |
| Key exchange | TLS; no post-quantum statement on the page read | same | X25519MLKEM768 by default, `pq-required` fails closed, every call logs the negotiated group |
| Readiness score for a server | none stated | none stated | `unicomm check`: score, level 0 to 4, CI gate, badge, SSH check |

## Where UniComm is genuinely different

- Every connection (client, server, admin, MCP upstream) runs one TLS policy and reports the negotiated key exchange; a mock that cannot show that is no use for testing post-quantum rollout.
- One config file (`unicomm-grpc.json`) is pulled once and then drives the fake server, the smoke test (`grpc call --all`), the saved calls and the MCP gateway.
- `unicomm check` tests the thing you deploy, not only the mock.

## Where they are ahead (do not hide it)

- Protocol breadth: MockServer and mockd mock far more than gRPC.
- Dynamic responses: MockServer has response templates and custom matchers; UniComm has JSON templates for HTTP bodies only.
- Maturity: both have users and years of fixes; UniComm is a prototype tested on macOS loopback.
- Dashboards, load injection, drift detection (MockServer), circuit breakers and throttling (mockd) are not built here.

## How we build it better, in order

1. gRPC compression (identity only today) and client-streaming / bidi record, replay and CRUD.
2. A dashboard over the admin API.
3. TCP-level fault injection and bandwidth throttling.
4. Re-run this table against their current releases before quoting it anywhere.
