# ADR-0024: MCP gateway on ToolNexus

Status: Proposed (2026-12-07) · Date: 2026-12-07

## Context
The networking proposal (docs/proposals/UniComm_Networking_Proposal.md, "Scope exclusions") excluded MCP, ToolNexus and a tool registry from UniComm. **The owner has overridden that exclusion**: UniComm now exposes gRPC, HTTP/OpenAPI and other backends as MCP tools, with per-source credentials, and builds this on ToolNexus (the owner's agent SDK, Rust crate `toolnexus` 0.30 on crates.io). The proposal text is left as history; this ADR supersedes its MCP/ToolNexus exclusion only. Workflows, a media server, WebRTC and a general agent runtime stay out of scope.

## Decision
`unicomm mcp serve|list|call|config` (code in `mvp/src/mcp.rs`, `mvp/src/mcp/*`, tests `mvp/tests/mcp.rs`, guide docs/guides/mcp.md).

### What is taken from ToolNexus, and what is not
| ToolNexus part | Used? | Why |
|---|---|---|
| `Tool` / `ToolResult` / `ToolAnnotations` | yes | every source, introspection tool and aggregated tool is a `Tool`; `ToolResult.meta` carries `_meta.keyExchange` |
| `Toolkit::mcp_handler` (MCP server over streamable HTTP, 2026-07-28 and legacy 2025-11-25/2025-06-18 wires, sessions, `authenticate`, per-request `list_tools`, `before_call`, `on_call`, `max_body_bytes`) | yes | we mount it on our own hyper listener instead of re-implementing the protocol; per-token allowlists are `list_tools`, the endpoint 401 is `authenticate`, the audit log is `on_call` |
| `create_toolkit` with `mcp_config` (MCP client: stdio and streamable HTTP, OAuth for remote servers) | yes | `--mcp-config mcp.json` re-exports other MCP servers; their tools pass through our safety/redaction wrapper |
| `Toolkit::serve` (its own listener) | no | no Origin/Host checks, rate limit or PQ TLS; we need `server_config_with` |
| stdio MCP server | does not exist in the Rust port | we bridge newline-delimited JSON-RPC from stdin into `McpHandler::handle()` as in-process POSTs (JSON and SSE replies unwrapped, 202 silent, session id and protocol version carried, 2026 headers synthesised from `_meta`). Lifecycle messages are handled in order; `tools/call` runs concurrently |
| `http_tool` and the built-in HTTP/webfetch tools | no | they use reqwest: no `--policy`, no negotiated-group reporting. Upstream HTTP, OpenAPI and OAuth2 token calls use `client_tls_auth` + hyper (`mcp/http.rs`) so X25519MLKEM768 is offered, `pq-required` fails closed and the group is reported |
| skills, agents, builtins | no | not needed by a gateway (builtins are switched off) |
| auth/elicitation | partly | remote MCP servers in `--mcp-config` use toolnexus's own client auth. Elicitation is not used: write tools are gated by flags, not by asking |

### Dependency fit (checked 2026-12-07)
`toolnexus = "0.30.0"` (default features) added to `mvp/Cargo.toml`. `cargo tree -d` shows no duplicate `rustls` (0.23.47), `hyper`, `tokio`, `h2`, `quinn`, `aws-lc-rs` or `reqwest`; the `ring` feature of rustls is not enabled (ring was already in the tree through quinn). toolnexus brings reqwest 0.13 and rmcp 3.12 (rustls with the same aws-lc provider), which our code never uses for UniComm's own connections: those build their own `ClientConfig`/`ServerConfig` (`client_tls_auth`, `server_config_with`), so the X25519MLKEM768 negotiation is untouched. `tests/mcp.rs::pq_tls_listener_negotiates_x25519mlkem768` and `upstream_policy_is_enforced_and_reported` assert this in the same process; the existing `grpc_client`, `grpc_server`, `proxy_it`, `proxy_grpc` and `check_grpc` suites still pass. (`tests/downgrade.rs` fails on the QUIC "stock quinn" rows with `UnknownIssuer`, identically on the commit before this change.) Cost: ~750 lines of `Cargo.lock`, a larger binary and build time.

### Credentials
Referenced by name only: `$ENV`, `env:NAME`, an upper-case bare `NAME`, or `sec:NAME`. A literal on the command line is refused and never echoed. A config file (`--mcp-config`, `unicomm-grpc.json`, `--policy-file`, `--auth-file`) is rejected when a secret-looking key (authorization, token, secret, password, api-key, cookie ...) holds anything else. Values resolve once at start (`sec get NAME --out FILE` into a 0700 temp dir: `sec run` scrubs child output, so it cannot return a value), are bound to the host of the source, and are injected below the tool interface. They are never in tool arguments, schemas, results, logs or errors: raw, base64, base64url, hex and percent-encoded forms (and `user:pass`, fetched OAuth2 access tokens) are registered with a process-wide redactor applied to every tool result, error, audit line and CLI output. Parameters that carry credentials (OpenAPI `Authorization`, apiKey headers) are removed from the tool schema when a credential is configured.

### Access control and safety
Endpoint: loopback bind by default (non-loopback requires a token), Host and Origin checks (DNS rebinding), bearer tokens from env/sec only, per-token allow/deny globs, per-caller rate limit, request-size cap, optional PQ TLS (`--tls`, `server_config_with`), audit log (tool, caller id, status, latency, bytes; arguments only with `--log-args`, redacted). Tools: read-only by default (methods named Get/List/Search/Describe/Check at a camel-case word boundary, HTTP GET/HEAD); other tools are not exposed unless `--allow-write` or `--allow GLOB`; `--deny` always wins; MCP annotations readOnlyHint/destructiveHint/idempotentHint/openWorldHint; per-call timeout and result-size cap.

## Consequences
- One more subcommand and a large dependency; the protocol is not ours to maintain.
- Upstream key exchange is reported on every gateway-made call (`_meta.keyExchange`); calls made by toolnexus's own MCP client (`--mcp-config`) are not covered by `--policy` and carry no `_meta.keyExchange`.

## Gaps
- mTLS (`mtls:CERT:KEY`) works for HTTP/OpenAPI upstreams only; the gRPC client has no client-certificate option yet.
- OpenAPI documents must be JSON (no YAML parser is a dependency). Only `application/json` bodies; cookie parameters, multipart and XML are not handled.
- Client-streaming and bidirectional gRPC methods are not exposed (listed by `mcp list`); server streaming is collected up to `--max-messages`.
- The gRPC upstream connection is cached per source; a credential from `oauth2-cc` is refreshed per call, but the reflection pull at start uses the token of that moment.
- Rate limiting is per process and in memory; the stdio transport has no access control (the parent process owns it).
- Windows is untested (the `sec` temp-dir permissions and stdio paths).
