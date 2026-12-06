---
name: unicomm
description: Create and manage TLS certificates with configurable post-quantum TLS (hybrid default) for UniComm on any OS — local CA, crypto inventory (CBOM), ML-DSA-87 release signing, certs for localhost or any internal domain, trust install/uninstall (macOS/Windows/Linux/NSS), encrypted bundles to a folder or S3, PQ test server and client. Trigger: set up local https, trust the dev CA, issue a cert for <domain>, move certs to a server, test post-quantum TLS, why is my cert untrusted.
---

# unicomm: instructions for agents

`unicomm` is a single binary. Every command is non-interactive except where noted. Exit code 0 means success, non-zero means failure (read stderr).
Run `unicomm agent` to print this file. Run `unicomm <cmd> --help` for flags.

## Decide first
| The user wants… | Do |
|---|---|
| https/wss on localhost | `unicomm ca init` → `unicomm cert issue localhost 127.0.0.1 ::1 --out ./certs` → ask the user to run `unicomm trust install` (needs sudo/UAC) |
| a cert for an internal/staging domain | `unicomm cert issue api.dev.example.com '*.dev.example.com' --out <dir>` (works only where the CA is trusted) |
| a **public** internet domain | do NOT use the local CA. Use ACME (Let's Encrypt). Visitors must never be asked to install a root |
| move certs to a server / CI / teammates | `UNICOMM_BUNDLE_PASSPHRASE=… unicomm bundle export <dir or s3://…> --encrypt` then `bundle import … --out <dir>` on the target |
| check post-quantum TLS | `pqcurl https://host/` (default: requires X25519MLKEM768, exit 3 if not PQ) or `pqcurl --http3 …` |
| see what is installed | `unicomm doctor` |
| crypto inventory / audit / "what weak crypto do we have" | `unicomm cbom` (table) or `unicomm cbom --json` (CycloneDX 1.6); add `--scan host:port` for live endpoints. Exit 4 = HIGH finding (for example a P-256 or classical-only endpoint) |
| is this site / API / repo / agent skill / MCP server post-quantum ready | `unicomm check <https URL \| host[:port] \| wss URL \| folder>` (`--json`, `--policy hybrid\|pq-required`, `--ws /path`, `--max N`). Separate handshakes: hybrid, PQ-only, classical-only, MLKEM1024; TLS, cert, HTTP/3, HSTS, WSS. Folder mode lists URLs, flags http:// and ws://, heuristic classical-crypto patterns, runs cbom, probes up to `--max` https endpoints. Exit 4 on any FAIL. JSON status "skip" covers info and skipped checks. The JSON has `score` (0-100, null when nothing could be scored), `level` (0-4) and `score_breakdown`. CI gate: `--min-score N --min-level N` (exit 4, reason on stderr). Badge: `--badge out.svg`. SSH: `unicomm check ssh://host[:port]` (banner + KEXINIT only, levels 0-3). Weights are judgement, not calibrated |
| sign or verify a release artefact | `unicomm sign keygen` (once) → `unicomm sign sign <file>` → `unicomm sign verify <file>` (ML-DSA-87, writes `<file>.sig`) |
| expose an existing HTTP API over PQ TLS (no code change) | `unicomm proxy http://127.0.0.1:8080 --listen 0.0.0.0:8446 --policy pq-required --cert C --key K` (+ `--client-ca CA` for mTLS, `--http3`, `--metrics-path P`; `unicomm proxy 8080` also works); the upstream sees `X-UniComm-PQ` / `X-UniComm-Key-Exchange`. Prototype; plain leg must stay on loopback or a private net |
| let a legacy http client / service call a remote API or TCP service over PQ TLS | `unicomm proxy https://api:8446 --listen 127.0.0.1:9000 --policy pq-required [--cacert F]`, then call http://127.0.0.1:9000; raw TCP: `proxy --tcp --connect host:port` paired with `proxy --tcp host:port`. pq-required answers 502 `PQ_REQUIRED` when the server is classical. Details: docs/api-to-api.md |
| call, serve or inspect a gRPC service over PQ TLS | `unicomm grpc call HOST:PORT pkg.Svc/Method -d '{...}' --policy pq-required`; `grpc list HOST:PORT [pkg.Svc -l]`, `grpc describe HOST:PORT pkg.Symbol`, `grpc health HOST:PORT`; server: `grpc serve --listen 127.0.0.1:50051` (echo, `--desc` + `--mock`, `--backend`). No compression |
| get a gRPC schema from what exists (server reflection, OpenAPI 3 / Swagger 2 JSON or YAML, .proto, .desc, JSON samples) | `unicomm grpc pull SOURCE --out DIR [--crud]` writes `<name>.proto`, `<name>.desc`, `unicomm-grpc.json`; then `unicomm grpc info DIR`, `unicomm grpc example --config DIR/unicomm-grpc.json pkg.Svc/Method --fill`. `.proto` needs protoc; Postman/HAR are best effort |
| fake a gRPC API (generated data, latency, errors, state) | `unicomm grpc serve --config DIR/unicomm-grpc.json --simulate [--crud] [--seed N] [--latency MS --jitter MS --error-rate F] [--chaos] [--admin 127.0.0.1:PORT] [--state-file F]`; REST backend: `--http-backend URL` or `--map 'pkg.Svc/M=GET /x/{id}'`; `--record DIR` / `--replay DIR`; gRPC-Web is on the same port, `--cors` for browsers. Config hot reloads (not desc/listen/policy/backend). Client-stream/bidi are not recorded or CRUD-bound |
| smoke-test or assert on a gRPC service | `unicomm grpc call HOST:PORT --config CFG --all` (PASS/FAIL table, exit 1 on a failure; it creates rows in CRUD tables); `unicomm grpc collection add\|list\|run`; `unicomm grpc verify HOST:PORT pkg.Svc/M --admin http://127.0.0.1:PORT --times N [--match '{json}']` |
| let Claude / Cursor / VS Code call a gRPC, HTTP or OpenAPI API | `unicomm mcp list SOURCES` to see the tools, `unicomm mcp config claude\|cursor\|vscode SOURCES` for the client snippet, `unicomm mcp serve --stdio SOURCES` or `--listen 127.0.0.1:PORT --require-token ENVVAR`. SOURCES: `host:port`, a pulled dir / `unicomm-grpc.json`, `openapi:FILE_OR_URL` (JSON only), `http:METHOD:URL`, `--mcp-config`. Read-only by default (`--allow-write`, `--allow GLOB`, `--deny GLOB`). Credentials: `--auth NAME=bearer:ENVVAR` etc. or `sec:NAME`; never put a secret value on the command line (it is refused). Audit: `--audit-log F` |
| convert or inspect payload formats (json, msgpack, cbor, protobuf, flatbuffers, raw, wire envelope) | `unicomm codec encode --to msgpack --hex`, `codec convert --from A --to B`, `codec decode --from A`, `codec envelope pack\|unpack --frame`, `codec list`. Protobuf needs `--desc set.desc --type pkg.Msg`; arbitrary .fbs unsupported |
| send bytes over tcp / tls / udp / unix / stdio | `unicomm net send\|listen\|ping <endpoint> [--frame]`, for example `net listen tls://127.0.0.1:7001 --echo --policy pq-required`. Only `tls://` is encrypted; the rest print "plaintext transport" and are refused under pq-required/cnsa2. npipe untested, stdio cannot listen |
| raw QUIC or WebTransport | `unicomm quic listen quic://0.0.0.0:4433 --echo`, `quic send\|ping quic://HOST:4433`, `quic wt listen\|send webtransport://HOST:4433/path`. TLS always; cnsa2 unsupported; WebTransport has no browser/Go interop test |
| call a PQ endpoint from code | use a binding (`bindings/{go,python,ts,csharp,java}`): `Client().request(url)`; same shape and error codes in each language |

## Rules
1. **Never run `trust install` / `trust uninstall` without the user's explicit OK.** They change the OS trust store and need sudo/UAC. Run `unicomm --dry-run trust install` first and show the commands.
2. **Never print, cat, or upload `ca-key.pem` or `key.pem`.** Pass them by path. Don't add `--include-ca-key` unless the user asks for a shared team CA.
3. **Bundles that leave the machine must use `--encrypt`.** Get `UNICOMM_BUNDLE_PASSPHRASE` from the user's secret store (e.g. `sec run UNICOMM_BUNDLE_PASSPHRASE -- unicomm bundle export …`), never inline it in a command you show, and never write it to a file.
4. TLS policy is configurable per client, listener and request: `hybrid` (DEFAULT: X25519MLKEM768 first, classical fallback, result always reports `post_quantum`), `pq-required` (X25519MLKEM768 only; classical peers fail closed with `PQ_REQUIRED`), `cnsa2` (MLKEM1024 + AES-256 + ML-DSA-87/P-384, TCP only), `classical` (explicit opt-in for legacy interop/benchmarks). When `post_quantum` is false under hybrid, report it and point the peer at a PQ-capable stack (OpenSSL 3.5+, Go 1.24+, current browsers). Use `pq-required` where policy forbids downgrade (NSA PP-26-4956).
5. The classical :8444 and plaintext :8088 listeners (`pq-mvp --demo-insecure`) are for comparison only. Never deploy them.
6. Compliance: default = X25519MLKEM768 (RFC 10024; NIST IR 8547 / EO 14412 / NSA advisory PP-26-4956 OK). For US national security systems, CNSA 2.0 requires ML-KEM-1024 only, AES-256 and ML-DSA-87 (policy `cnsa2`, ADR-0016; it does not work with browsers). Say so if the user mentions DoD/NSS. Certificates should be P-384 (ADR-0015). The pq-mvp server and `unicomm ca init` / `cert issue` / `ca rotate` all issue P-384. Report the HIGH/MEDIUM findings from `cbom` for reissue.
7. Never print or upload `$UNICOMM_HOME/signing/mldsa87.key`.

## Commands
```
unicomm ca init [--name N]          create the local CA in $UNICOMM_HOME (default ~/.unicomm); no-op if it exists
unicomm ca show
unicomm cert issue <names…> [--out DIR] [--days N≤397]   DNS names, wildcards, IPs; writes cert.pem (chain), key.pem (0600), ca.pem
unicomm cert list                   name, validity (verified with webpki), SANs
unicomm trust install|uninstall     macOS keychain / Windows Root / Linux anchors / NSS  (sudo/UAC)   [--dry-run]
unicomm trust status
unicomm bundle export DEST [--encrypt] [--include-ca-key]   DEST = folder or s3://bucket/prefix (needs aws CLI)
unicomm bundle import SRC [--out DIR] [--name CERT]
unicomm doctor
unicomm cbom [--json] [--scan HOST:PORT…] [--dir DIR…]   inventory vs CNSA 2.0; exit 4 on HIGH
unicomm check TARGET [--json] [--policy hybrid|pq-required] [--ws PATH] [--max N] [--timeout S] [--allow-private] [--ssh] [--min-score N] [--min-level N] [--badge F.svg]   PQ readiness of a URL/host, ssh://host or a folder: score, level; exit 4 on FAIL or a missed gate
unicomm sign keygen|pubkey|sign FILE|verify FILE          ML-DSA-87 detached signatures (FILE.sig)
unicomm proxy http://H:P|PORT [--listen A] --policy hybrid|pq-required|cnsa2 [--cert F --key F] [--client-ca F] [--http3] [--tcp] [--metrics-path P] [--cert-dir D]   TLS-terminating reverse proxy (wrap mode) (HTTP/1.1, h2, WebSocket, SSE; JSON handshake log); prints a ready JSON line
unicomm proxy https://HOST:PORT [--listen 127.0.0.1:9000] --policy hybrid|pq-required|cnsa2|classical [--cacert F] [--server-name N] [--tcp --connect]   (connect mode) local plain-HTTP (or TCP) proxy to a remote PQ API; response headers X-UniComm-Key-Exchange / X-UniComm-PQ
unicomm grpc call|list|describe|health HOST:PORT ... [--policy P] [--cacert F] [--desc F | --proto F] [-d JSON] [--timeout 5s]   gRPC client; exit 64+status on a gRPC error, 3 plaintext refused
unicomm grpc serve [--listen 127.0.0.1:50051] [--echo] [--desc F --mock JSON | --mock-file F] [--backend TARGET] [--policy P] [--client-ca F]   gRPC server over PQ TLS
unicomm grpc serve --config unicomm-grpc.json [--simulate] [--crud] [--seed N] [--latency MS] [--chaos] [--http-backend URL] [--map 'S/M=GET /p'] [--record D|--replay D] [--admin ADDR] [--state-file F] [--cors] [--no-watch]   simulator / REST backend / CRUD / record-replay; admin: /methods /calls /config /connections /tables, POST /verify /reset /reload
unicomm grpc pull SOURCE [--out DIR] [--crud] | init NAME [--from SOURCE] | info [SOURCE] [--json] | example SOURCE pkg.Svc/M [--fill] | collection add|list|run | verify HOST:PORT pkg.Svc/M --admin URL --times N | call HOST:PORT --config CFG --all   schema tooling
unicomm mcp serve [--stdio | --listen A] SOURCES... [--require-token ENVVAR] [--policy-file F] [--tls] [--allow-write] [--allow G] [--deny G] [--auth NAME=KIND:...] [--audit-log F] [--policy P]   MCP gateway on toolnexus; mcp list|call|config for local use
unicomm codec encode|decode|convert|envelope pack|unpack|list [--to C] [--from C] [--hex] [--desc F --type T] [--frame]   json msgpack cbor protobuf flatbuffers raw
unicomm net send|listen|ping ENDPOINT [-d TEXT] [--frame] [--echo] [--exec CMD] [--policy P]   tcp:// tls:// udp:// unix:// npipe:// stdio:// ; only tls:// is encrypted
unicomm quic listen|send|ping quic://H:P [--echo] [-d TEXT] [--streams N] [--datagram] [--policy P]   raw QUIC (ALPN unicomm/1)
unicomm quic wt listen|send webtransport://H:P/path [--echo] [-d TEXT]   WebTransport (ALPN h3)
unicomm agent                       print these instructions
pq-mvp --profile cnsa2              adds the CNSA 2.0 listener on :8445 (MLKEM1024, AES-256-GCM-SHA384, ML-DSA-87 leaf); metrics at https://localhost:8443/metrics
(other new flags: see `unicomm --help`, `pqcurl --help`; pq-mvp has no --help, it starts the server)
pqcurl [--http3] [--policy hybrid|pq-required|cnsa2|classical] [--require-pq] [-d MSG] [--cacert F] URL   prints key_exchange + post_quantum on stderr; exit 0 ok, 1 refused/error, 2 usage, 3 PQ policy not met
pq-mvp [--demo-insecure] [--profile cnsa2] [--policy NAME]   test server: :8443 hybrid (or --policy), :8446 pq-required (https/wss/h3), UI at https://localhost:8443/ui
```

## Verify your work
- After `cert issue`: `unicomm cert list` shows `valid`.
- After deploying certs: `pqcurl https://<host>:<port>/` prints `key_exchange=X25519MLKEM768 post_quantum=true`.
- After `trust install`: `unicomm trust status` says trusted; the browser opens https://localhost:8443 without a warning (restart the browser first).

## Troubleshooting
| Symptom | Cause, fix |
|---|---|
| browser "not private" | CA not trusted → user runs `unicomm trust install`, restarts browser |
| ERR_INVALID_HTTP_RESPONSE | stale HTTP/3 alt-svc from an old run → chrome://net-internals/#sockets flush or restart Chrome |
| `invalid peer certificate: BadSignature` | cert.pem and ca.pem from different CAs → reissue with `cert issue … --out` |
| `PQ_REQUIRED` (bindings) / `HandshakeFailure` | policy pq-required/cnsa2 and the peer has no matching ML-KEM group (or pq-required vs cnsa2 mismatch) → upgrade the peer, use the same policy on both ends, or `hybrid` if fallback is acceptable |
| `NoKxGroupsInCommon` | the peer has no ML-KEM (expected on pq-required/cnsa2 listeners); use a PQ-capable client (pqcurl, OpenSSL ≥3.5, current browsers) |
| macOS curl shows X25519 | system curl uses LibreSSL without ML-KEM; use pqcurl |
| `wrong passphrase or corrupted bundle` | wrong UNICOMM_BUNDLE_PASSPHRASE |
| Linux: trust install says unsupported distro | copy ca.pem into the distro's anchor dir manually and run its refresh command |
