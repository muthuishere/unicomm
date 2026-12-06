# unicomm mcp: expose gRPC and HTTP APIs as MCP tools

`unicomm mcp` turns backends into [MCP](https://modelcontextprotocol.io) tools for Claude, Cursor, VS Code and any MCP client, with credentials the model never sees. It is built on [ToolNexus](https://github.com/muthuishere/toolnexus) (its `Tool` interface, MCP server and MCP client); the decision is in [ADR-0024](../adr/0024-mcp-gateway-on-toolnexus.md). All upstream connections follow the UniComm TLS policy (`--policy`, ADR-0020) and tool results report the negotiated key exchange in `_meta.keyExchange`.

```
unicomm mcp serve [--stdio | --listen 127.0.0.1:PORT] SOURCES... [flags]
unicomm mcp list  SOURCES...                      # what would be exposed (--json for machines)
unicomm mcp call  SOURCES... TOOL '{json}'        # run one tool locally
unicomm mcp config claude|cursor|vscode SOURCES... # a ready client config snippet
```

## Sources

| Source | Becomes |
|---|---|
| `host:port` or `grpc://host:port` | reflection; every unary and server-streaming method is a tool `pkg_Svc_Method`; the input schema is JSON Schema generated from the request message (comments become descriptions when the descriptor has source info) |
| `--desc f.desc --target host:port` | the same, from a descriptor set instead of reflection |
| a pulled directory or `unicomm-grpc.json` (or `--config`) | `{ "desc": "x.desc", "backend": {"grpc": "host:port"} \| {"http": "https://base"}, "methods": {"pkg.Svc/M": {"http": {"method","url","headers","body"}}} }`; with an HTTP backend only mapped methods are tools, `{field}` in the URL comes from the request |
| `openapi:URL_OR_FILE` | OpenAPI 3 / Swagger 2 (JSON): one tool per operation, parameters and body schema from the spec, base URL from `servers[0]` or `--base-url` |
| `http:METHOD:URL` (+ `--schema f.json`) | one endpoint tool; `{name}` in the URL comes from the arguments, the rest is the query (GET/HEAD/DELETE) or the JSON body |
| `--mcp-config mcp.json` | other MCP servers re-exported through toolnexus (aggregation) |

Always added: `list_services`, `describe`, `example_request`. Prefix a source with `NAME=` to name it (needed to attach `--auth`, and when two sources would produce the same tool name).

```sh
# 1. see what a gRPC server would expose (reflection), then serve it to Claude over stdio
unicomm mcp list --plaintext 127.0.0.1:50051
unicomm mcp config claude --plaintext 127.0.0.1:50051 > mcp-snippet.json

# 2. an OpenAPI API with a bearer token read from the environment
export PETSTORE_TOKEN=...            # never put the value on the command line
unicomm mcp serve --stdio api=openapi:https://petstore.example/openapi.json --auth api=bearer:PETSTORE_TOKEN

# 3. over HTTP, for remote clients: token required, loopback by default
export MCP_TOKEN=...
unicomm mcp serve --listen 127.0.0.1:8765 --require-token MCP_TOKEN 127.0.0.1:50051
curl -s -X POST http://127.0.0.1:8765/mcp -H "authorization: Bearer $MCP_TOKEN" \
  -H 'content-type: application/json' -H 'accept: application/json, text/event-stream' \
  -d '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}'

# 4. call one tool without an MCP client
unicomm mcp call --plaintext --allow-write 127.0.0.1:50051 unicomm_demo_Echo_Say '{"text":"hi"}'
```

The server speaks the 2026-07-28 and the legacy (2025-11-25, 2025-06-18) streamable-HTTP wires at `/mcp`, and newline-delimited JSON-RPC on stdio.

## Credentials (never in the tool arguments, never echoed)

`--auth NAME=KIND:...`, where NAME is the source name (or `*` for all). Operands are environment variable NAMES or `sec:NAME`, never values.

| Form | Effect |
|---|---|
| `bearer:ENVVAR` | `Authorization: Bearer ...` (gRPC: metadata `authorization`) |
| `header:Name:ENVVAR` | any header |
| `basic:USER_ENV:PASS_ENV` | HTTP Basic |
| `query:param:ENVVAR` | query-string parameter |
| `grpc-metadata:key:ENVVAR` | gRPC call metadata |
| `oauth2-cc:TOKEN_URL:CLIENT_ID_ENV:CLIENT_SECRET_ENV[:scope]` | client credentials grant; the token is cached and refreshed before it expires (30 s early, or half of a short lifetime) |
| `mtls:CERT_FILE:KEY_FILE` | client certificate for HTTP/OpenAPI upstreams |
| `sec:NAME` (or `ENVVAR` position: `sec:NAME`) | the value comes from the `sec` vault (`sec get NAME --out FILE` into a private temp file; set `UNICOMM_SEC_BIN` to use another binary) |

Rules: a literal secret on the command line is refused (the error does not repeat it); a config file whose secret-looking keys hold anything but `$ENV`, `env:NAME` or `sec:NAME` is rejected (`--mcp-config`, `unicomm-grpc.json`, `--policy-file`, `--auth-file`); a credential is sent only to the host of its source (an OpenAPI document whose `servers[0]` is another host is refused unless `--base-url` says so; redirects are not followed; a client certificate belongs to its own source only); every tool result, error and log line is redacted (raw, base64, URL and hex forms); OpenAPI parameters that carry credentials are removed from the tool schema.

## Access control for `--listen`

| Flag | Meaning |
|---|---|
| (default) | binds loopback; only loopback `Host` names answer (DNS-rebinding protection); a browser `Origin` other than the page's own or `--allow-origin` gets 403; a non-loopback bind needs a token |
| `--require-token ENVVAR` | bearer token for MCP clients (401 + `WWW-Authenticate` otherwise) |
| `--policy-file f.json` | `{"tokens": {"alice": {"token": "env:ALICE_TOKEN", "allow": ["pkg_Svc_Get*"], "deny": []}}}`: per-token tool allow/deny globs |
| `--tls [--cert F --key F]` | serve over TLS (h2 and http/1.1) with the UniComm policy (hybrid: X25519MLKEM768 first); the local dev certificate when none is given |
| `--rate-limit N` | requests per minute per token (default 600; 0 = off) |
| `--max-request-bytes N` | largest request body (default 1 MiB; 413 above) |
| `--audit-log FILE` | JSON lines: tool, caller id, status, latency, bytes, plus an `upstream` line per call with the negotiated key exchange (stderr by default); `--log-args` adds redacted arguments |

`--require-token` and `--policy-file` protect `--listen`; with `--stdio` they are refused (the parent process owns stdio). Secret references in `--mcp-config` and `unicomm-grpc.json` (`"Bearer $TOKEN"`, `env:NAME`, `sec:NAME`) are resolved by the gateway.

## Tool safety

Read-only by default: methods named `Get*`, `List*`, `Search*`, `Describe*` (camel-case word boundary, so `Getaway` is a write; `Check*` is not on the list) and HTTP GET/HEAD are exposed. Anything else is hidden until `--allow-write` or `--allow GLOB` (repeatable); `--deny GLOB` always wins. `unicomm mcp list` shows each tool's state and why. Tools carry MCP annotations (`readOnlyHint`, `destructiveHint` for Delete*/Remove*/HTTP DELETE, `idempotentHint`). `--timeout 30s` bounds each call; `--max-result-bytes` truncates results; `--max-messages` bounds a server-streaming collection (the result says `truncated: true`).

## Policy and key exchange

`--policy hybrid|pq-required|cnsa2|classical` applies to every upstream connection the gateway makes (gRPC, HTTP, OpenAPI, OAuth2 token fetch). `pq-required` refuses plaintext and classical-only upstreams. Each result carries `_meta.keyExchange` and `_meta.upstream` (`protocol`, `keyExchange`, `postQuantum`, `policy`). Servers aggregated through `--mcp-config` use toolnexus's own HTTP client: they are not covered by `--policy` and carry no `_meta.keyExchange`.

## Limits

mTLS is HTTP/OpenAPI only (the gRPC client has no client-certificate option yet); OpenAPI documents must be JSON; client-streaming and bidirectional gRPC methods are not exposed; Windows is untested. See ADR-0024.
