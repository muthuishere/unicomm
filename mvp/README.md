# UniComm MVP: configurable TLS policy (HTTP, HTTPS, WSS, HTTP/3)

Rust: rustls 0.23 + aws-lc-rs, quinn + h3, axum. No custom crypto. **TLS policy is configurable** per client, per server
listener and per request: `hybrid` (DEFAULT: X25519MLKEM768 first, classical fallback, result always reports post_quantum),
`pq-required` (X25519MLKEM768 only, fail closed with PQ_REQUIRED), `cnsa2` (MLKEM1024 + AES-256 + ML-DSA-87/P-384, TCP only),
`classical` (explicit opt-in for legacy interop and benchmarking).

## Server: `unicomm server`
| Port | Plain HTTP + ws | HTTPS h1/h2 + WSS | HTTP/3 (UDP) | Key exchange | Default? |
|---|---|---|---|---|---|
| **8443** | — | yes | yes | policy **hybrid** (X25519MLKEM768 first, classical accepted and logged); `--policy NAME` overrides (cnsa2: no UDP) | **always on** |
| 8446 | — | yes | yes | policy **pq-required**: X25519MLKEM768 only, classical clients refused | **always on** |
| 8445 | — | yes | — | policy **cnsa2**: MLKEM1024, AES-256-GCM-SHA384, ML-DSA-87 leaf | only with `--profile cnsa2` |
| 8444 | — | yes | yes | policy classical (X25519 / P-256 / P-384) | only with `--demo-insecure` |
| 8088 | yes | — | — | none (plaintext) | only with `--demo-insecure` |

Every handshake is logged with its group and `post_quantum`, so classical clients on :8443 are visible. Ports 8088 and 8444 are for side-by-side comparison only and never run by default.

## Local console: plain HTTP, no certificate needed
`unicomm server` also starts a console on **http://localhost:<random port 21118-21218>/** (printed at start; `--ui-port N` pins it, `--ui-port 0` turns it off). It binds 127.0.0.1 only. It serves the same UI plus **Request any URL**: method, URL, headers, body, policy, HTTP/3, CA file and timeout, run through the core library (`POST /api/request`, same options and response as `uni_request_json`). It works against any host, for example `https://cloudflare.com/cdn-cgi/trace`. The API refuses a request unless the Host is localhost and the Content-Type is `application/json`, so other websites can't drive it from your browser. ADR-0010 (TLS everywhere) still applies to every service hop; this is a loopback-only developer console.

## Certificates on your machine: `unicerts` (Go CLI, `mvp/tools/unicerts`)
`unicerts` is the certificate CLI. It is separate from UniComm, the Rust library. Build it with `cd mvp/tools/unicerts && go build -o ../../target/unicerts .` (Go 1.24+, standard library only). Cross-compile it with `GOOS=linux|windows|darwin`.

Everything is stored in **`~/data/unicerts/`** (`UNICERTS_HOME` overrides): `ca/` holds the local CA, and each cert gets its own `<domain>/` folder with cert.pem (the chain), key.pem (0600) and ca.pem.
```sh
unicerts setup            # one step: CA + localhost cert + trust in the OS and every browser
unicerts remove           # one step: untrust everywhere (--purge also deletes ~/data/unicerts)
unicerts status
unicerts help             # the few advanced commands (generate, import, bundle); unicerts agent for AI agents
```
`install` puts the CA in:
- the OS store: the macOS System keychain, Windows Root, and the Linux anchors on Debian/Ubuntu, Fedora/RHEL and Arch;
- NSS, for Chrome/Chromium on Linux and every Firefox profile (needs `certutil`);
- Firefox enterprise roots on macOS and Windows.

Chrome, Edge and Safari read the OS store. It needs sudo (admin on Windows). Restart the browser afterwards. Bundles use the same format as the Rust `unicomm bundle`, so they can be read across tools.

## UI: https://localhost:8443/ui
- **Build your own combination:** choose protocol (https / wss / h3 / http / ws), port (8443 hybrid / 8446 pq-required / 8445 cnsa2 / 8444 classical / 8088 plain / any), and client policy (hybrid / pq-required / cnsa2 / classical). The server runs that exact combination and shows the negotiated group, time and response.
- **Server-side matrix:** the 22 standard cases (`probe::CASES`), with a Run all button.
- **Your browser → server:** what your own browser negotiates (Chrome/Edge/Firefox/Safari 26 show X25519MLKEM768).
- **First time (once):** the server creates a local CA (`certs/ca.pem`, like mkcert) and a localhost cert signed by it. Trust it with `unicerts install` (sudo; macOS keychain, Linux anchors, Windows Root, plus NSS/Firefox when `certutil` exists), then restart the browser. Undo: `unicerts remove`. Check: `unicerts status`.
- If Chrome shows ERR_INVALID_HTTP_RESPONSE from an older run, clear its cached HTTP/3 hint at chrome://net-internals/#sockets → "Flush socket pools", or restart Chrome.
- APIs: `/api/cases`, `/api/run/{id}`, `/api/custom?proto=&port=&kx=&path=&msg=`.

## unicomm CLI: certificates and trust on any OS (ADR-0012)
Install (one of):
```sh
install/install.sh [--setup]                # macOS / Linux
install\install.cmd [--setup]                # Windows cmd   
```
`--setup` = `ca init` + `trust install` (sudo/UAC) + `cert issue localhost 127.0.0.1 ::1`. Uninstall: `install.sh --uninstall [--purge]`.

```sh
unicomm ca init
unicomm cert issue localhost 127.0.0.1 ::1 --out ./certs           # the MVP server reads ./certs
unicomm cert issue api.dev.acme.test '*.dev.acme.test'             # any internal/staging domain
unicomm trust install | uninstall | status       [--dry-run]
UNICOMM_BUNDLE_PASSPHRASE=… unicomm bundle export s3://bucket/team/certs --encrypt
UNICOMM_BUNDLE_PASSPHRASE=… unicomm bundle import s3://bucket/team/certs --out ./certs --name api.dev.acme.test
unicomm doctor
```
Home: `~/.unicomm` (or `$UNICOMM_HOME`). Local-CA certificates only work where the CA is trusted (dev, staging, internal mTLS). Public domains use Let's Encrypt.

### API-to-API: `unicomm proxy` and `unicomm proxy` (prototype, [docs/api-to-api.md](../docs/api-to-api.md))
Put post-quantum TLS in front of an existing plain-HTTP API, or let a legacy client reach a remote one over PQ TLS, without changing either program:
```sh
unicomm proxy http://127.0.0.1:8080 --listen 0.0.0.0:8446 --policy pq-required --cert fullchain.pem --key key.pem [--client-ca ca.pem] [--http3] [--metrics-path /_unicomm/metrics]
unicomm proxy https://api.example:8446 --listen 127.0.0.1:9000 --policy pq-required [--cacert ca.pem] [--cert c.pem --key k.pem]
unicomm proxy --tcp 127.0.0.1:5432 …      # any TCP service; pair with: unicomm proxy --tcp --connect host:8446 …
```
`serve`: HTTP/1.1 + h2 (+ HTTP/3), WebSocket and SSE passthrough, adds `X-Forwarded-For/Proto` and `X-UniComm-Key-Exchange` / `X-UniComm-PQ` to the upstream request and strips any client-sent `X-UniComm-*`, one JSON log line per handshake, optional mTLS. `connect` with `pq-required` refuses a server that negotiates classical (502, `PQ_REQUIRED`, logged). Limits: the plain legs are unencrypted (loopback/private network only), no connection pooling, no gRPC, no auth or rate limiting; see the doc. Test: `cargo test --release --test proxy_it -- --nocapture` (starts a tiny upstream plus real serve/connect processes).

## Post-quantum primitives beyond TLS: `unicomm pqc`, `uni_pqc_json`, `/playground`

ML-KEM-768/1024, ML-DSA-65/87, AES-256-GCM and a hybrid sealed box (ML-KEM-1024 [+ X25519] -> HKDF-SHA384 -> AES-256-GCM), all from aws-lc-rs, for apps
that need them directly. Rust module `src/pqc.rs`, C function `uni_pqc_json` (additive, ABI stays 2), wrappers in the five bindings, CLI
`unicomm pqc keygen|encrypt|decrypt|sign|verify`, and a labelled server-side demo at `/playground` (no WebAssembly build exists; see the doc).
Prototype, not audited. Standards mapping (FIPS 203, FIPS 204, CNSA 2.0), formats and what the tests do and do not prove: `../docs/pqc.md`.

## TLS policy (MVP 0.3)
- **Policy:** configurable on every listener, client, the C ABI and every binding; default `hybrid`. Use `pq-required` (or `cnsa2`) where downgrade is forbidden, e.g. NSA advisory PP-26-4956 (Dec 2026): "exclusively use the approved cryptography profile". `profile: "default"` is an alias of `hybrid`.
- **Policies:** `hybrid` = X25519MLKEM768, X25519, secp256r1, secp384r1 (TLS 1.3, 1.2 allowed over TCP). `pq-required` = X25519MLKEM768 only (RFC 10024). `classical` = X25519, secp256r1, secp384r1. `cnsa2` = MLKEM1024 only, TLS_AES_256_GCM_SHA384, and ML-DSA-87 certificates where the stack allows (ADR-0016). It is for NSS and native/internal links; browsers can't do it. The bindings accept `policy: "cnsa2"`. `unicomm server --profile cnsa2` adds a cnsa2 listener on **:8445** (MLKEM1024, TLS13_AES_256_GCM_SHA384, an ML-DSA-87 leaf under the P-384 root).
- **Certificates:** ECDSA P-384/SHA-384 roots and leaves, with an ML-DSA path (ADR-0015). The `unicomm server` and `unicomm cert setup` / `cert issue` / `cert rotate` all issue P-384. Run `unicomm cbom` to find older P-256 certificates and reissue them.
- **Inventory (CBOM):** `unicomm cbom [--json] [--scan host:port …] [--dir DIR …]`. It covers local certificates plus live TLS endpoints, checked against CNSA 2.0. `--json` = CycloneDX 1.6. Exit 4 on any HIGH finding (ADR-0018).
- **Validator:** `unicomm check <target> [--json] [--policy hybrid|pq-required] [--ws /path] [--max N] [--timeout S] [--allow-private]`. The target is an https/wss URL, `host[:port]` or a local folder (repo, agent skill, MCP server). For an endpoint it runs separate handshakes (hybrid, PQ-only, classical-only, MLKEM1024) and reports TLS version, cipher, certificate signature/key/expiry/trust, Alt-Svc plus a QUIC handshake and its group, HSTS and an optional WSS upgrade, each as PASS/WARN/FAIL/INFO with a one-line fix. Accepting a classical-only client is WARN under `hybrid` and FAIL under `pq-required`; no PQ key exchange is FAIL under both. A classical certificate signature is INFO (PQ certificates are not yet browser-trusted). Folder mode lists URLs, flags `http://` and `ws://`, runs string-match heuristics for classical crypto (RSA/ECDSA keygen, X25519-only curve configs, `tls.Config` without X25519MLKEM768: heuristics, not a code analysis), runs the cbom inventory and probes up to `--max` (default 20) https endpoints (private addresses skipped unless `--allow-private`). `--json` prints `{"target","checks":[{"id","label","status","detail","fix"}],"summary":{"pass","warn","fail"},"post_quantum"}`; status is `pass|warn|fail|skip` (info and skipped checks are both `skip`). Exit 4 on any FAIL. Prototype, not audited.
- **Web tools (public mode only):** `unicomm server --public` also serves `GET /api/check?url=&policy=`, `POST /api/request` (JSON: url, method, headers, body, policy, protocol auto|h1|h2|h3|ws), `GET /api/cbom?url=` and `GET /api/compare?url=`. SSRF guard on all of them: https/wss only, ports 443 and 8443-8446, the host is resolved once, every address must be public (private, loopback, link-local, CGNAT, metadata, multicast, reserved refused, v4 and v6) and the connection goes to that validated IP; 10 s timeout, 3 runs at once globally, 20 requests per minute per IP (IPv6 per /64), response bodies capped at 256 KiB. Refusals are HTTP 400 `{"ok":false,"error_code":"REFUSED"}`, 429 `RATE_LIMITED`, 503 `BUSY`.
- **Release signing:** `unicomm sign keygen | pubkey | sign <file> | verify <file>`. These are ML-DSA-87 detached signatures written to `<file>.sig` (ADR-0019). Keys live in `$UNICOMM_HOME/signing` (0600). Never print the key.
- **Live detection:** the server logs one JSON line per handshake and serves Prometheus metrics at `https://localhost:8443/metrics`: `unicomm_handshakes_total{group,cipher,proto,policy,pq}` and `unicomm_handshake_refused_total{reason,policy}` (ADR-0018).
- **Library, C ABI v2** (`include/unicomm.h`, ADR-0017; `uni_abi_version()` returns 2): `uni_request_json(opts_json, &out)` + `uni_version_json()`, with stable error codes (`PQ_REQUIRED`, `TLS_HANDSHAKE`, `CERT_UNTRUSTED`, `TIMEOUT`, `BAD_INPUT`, `CONNECT`, `HTTP`, `LIBRARY`), each with a hint. v1 `uni_request` stays: mode 0 = pq-required, 1 = hybrid, 2 = classical.
- **Bindings** (`bindings/{go,python,ts,csharp,java}`, `bindings/test-all.sh`): every language has the same shape. `Client()` defaults to policy `hybrid` and the OS trust store, takes a per-request policy override, and offers `request(url, options)`, `get`, `post` and `version()`. Errors carry the same codes. See `bindings/README.md`.

## Protocols and codecs (ADR-0023)
Every example below was run against `cargo build --bin unicomm` on macOS loopback. Run them from a directory that has `certs/` (the servers create the local dev CA there on first start; clients trust `certs/ca.pem` if present). Only `tls://`, gRPC over TLS, `quic` and `webtransport` are encrypted and post-quantum under the policy; tcp, udp, unix, npipe and stdio are plaintext and say so.

**gRPC** (hyper h2, no tonic; `docs/guides/grpc.md`, `grpc-server.md`). Compression is not supported.
```sh
unicomm grpc serve --listen 127.0.0.1:50051                          # echo + health + reflection; --desc/--mock/--backend, --policy, --client-ca
unicomm grpc list     127.0.0.1:50051                                # services via reflection
unicomm grpc list     127.0.0.1:50051 unicomm.demo.Echo -l           # methods with signatures
unicomm grpc describe 127.0.0.1:50051 unicomm.demo.Echo
unicomm grpc call     127.0.0.1:50051 unicomm.demo.Echo/Say -d '{"text":"hi"}' --policy pq-required   # {"keyExchange":"X25519MLKEM768","text":"hi"}
unicomm grpc health   127.0.0.1:50051                                # {"status":"SERVING"}
```
**gRPC tooling** (ADR-0025, `docs/guides/grpc.md`, `grpc-server.md`). Pull a schema from what you have, fake it, call it, check it. The commands below were run against the built binary on macOS loopback (output abbreviated). Gaps: compression, bidi record/replay, hot reload of `desc`/`listen`/`policy`/`backend`.
```sh
unicomm grpc pull 127.0.0.1:50051 --out api                          # from reflection: api/echo.proto, echo.desc, unicomm-grpc.json
unicomm grpc pull petstore.json --out pets --crud                    # OpenAPI 3 / Swagger 2 (JSON or YAML, file or URL) -> proto + http mappings + CRUD tables
unicomm grpc pull --from-json a.json --from-json b.json --name pkg.Msg --service pkg.Svc --method Get --out api   # from JSON samples
unicomm grpc info pets                                               # services, methods, http mappings, message trees
unicomm grpc example --config pets/unicomm-grpc.json pets.PetsService/CreatePet --fill   # a ready request JSON
unicomm grpc serve --config pets/unicomm-grpc.json --simulate --crud --seed 7 --listen 127.0.0.1:50052 --admin 127.0.0.1:50053 --latency 5
unicomm grpc call 127.0.0.1:50052 --config pets/unicomm-grpc.json pets.PetsService/CreatePet -d '{"name":"rex","age":3}'   # {"age":3,"id":"pet_...","name":"rex"}
unicomm grpc call 127.0.0.1:50052 --config pets/unicomm-grpc.json --all     # smoke-call every unary method: PASS/FAIL table, exit 1 on a failure (it also creates rows in the CRUD tables)
unicomm grpc collection add mk 127.0.0.1:50052 pets.PetsService/ListPets --config pets/unicomm-grpc.json   # saved in ./unicomm-grpc-calls.json
unicomm grpc collection run mk --config pets/unicomm-grpc.json
curl -s http://127.0.0.1:50053/tables                                # admin API (loopback, plain): /methods /calls /config /connections /tables, POST /verify /reset /reload
unicomm grpc verify 127.0.0.1:50052 pets.PetsService/CreatePet --admin http://127.0.0.1:50053 --times 1 --match '{"name":"rex"}'   # {"pass":true,...}, exit 0
```
Other `grpc serve` switches (see `unicomm grpc serve --help`, covered by `tests/grpc_sim.rs`, not re-run by hand here): `--http-backend URL` / `--map 'pkg.Svc/M=GET /x/{id}'` (REST transcoding), `--chaos` (random errors and real RST_STREAM), `--record DIR` / `--replay DIR`, `--state-file F`, `--no-watch`, `--cors` (gRPC-Web is always on the same port).

**MCP gateway** (ADR-0024, `docs/guides/mcp.md`). Built on toolnexus. Read-only by default; write tools need `--allow-write` or `--allow GLOB`. Credentials are env or `sec:NAME` references, never values.
```sh
unicomm mcp list 127.0.0.1:50051                                     # tools, read/write, why hidden
unicomm mcp call --allow-write 127.0.0.1:50051 unicomm_demo_Echo_Say '{"text":"hi"}'   # {"keyExchange":"X25519MLKEM768","text":"hi"}
unicomm mcp list openapi:petstore.json                               # OpenAPI as tools (JSON only here)
unicomm mcp config claude 127.0.0.1:50051                            # a ready `mcpServers` snippet (cursor, vscode too)
export MCP_TOKEN=...                                                 # never the value on the command line
unicomm mcp serve --listen 127.0.0.1:8765 --require-token MCP_TOKEN --audit-log mcp-audit.jsonl 127.0.0.1:50051
```
**Readiness check** (ADR-0026, `docs/guides/check.md`). Score 0-100, level 0-4, weights are judgement, not calibrated.
```sh
unicomm check example.com --json --min-score 80 --min-level 3        # exit 4 when below (reason on stderr: "gate: ...")
unicomm check example.com --badge pq.svg                             # SVG: "post-quantum | level 3 · score 91"
unicomm check ssh://host                                             # SSH: banner + KEXINIT only; levels 0-3
```
**Codecs** (`docs/guides/codecs.md`). FlatBuffers is the envelope and a schemaless wrap; arbitrary `.fbs` needs flatc.
```sh
echo '{"a":1}' | unicomm codec encode --to msgpack --hex             # 81a16101
echo '{"a":1}' | unicomm codec encode --to msgpack | unicomm codec convert --from msgpack --to cbor | unicomm codec decode --from cbor   # {"a":1}
echo '{"hi":1}' | unicomm codec envelope pack --op echo.Say --kind request --codec json --frame | unicomm codec envelope unpack --frame
unicomm codec list
```
**Raw transports** (`docs/guides/transports.md`). `stdio://` cannot listen; `npipe://` is Windows only and untested.
```sh
unicomm net listen tcp://127.0.0.1:7000 --echo --frame               # shell 1
unicomm net send   tcp://127.0.0.1:7000 -d hello --frame             # shell 2: hello
unicomm net ping   tcp://127.0.0.1:7000 --frame -c 2
unicomm net listen tls://127.0.0.1:7001 --echo --policy pq-required  # shell 1
unicomm net send   tls://127.0.0.1:7001 -d hi --policy pq-required --hex   # * tls key_exchange=X25519MLKEM768 post_quantum=true ...
```
**QUIC and WebTransport** (`docs/guides/quic-webtransport.md`). `cnsa2` is unsupported over QUIC; WebTransport is tested UniComm to UniComm only (no browser or Go interop).
```sh
unicomm quic listen quic://127.0.0.1:4433 --echo                     # shell 1
unicomm quic send   quic://127.0.0.1:4433 -d hello                   # shell 2: * quic key_exchange=X25519MLKEM768 ... alpn=unicomm/1
unicomm quic ping   quic://127.0.0.1:4433 -c 2
unicomm quic wt listen webtransport://127.0.0.1:4434 --echo          # shell 1
unicomm quic wt send   webtransport://127.0.0.1:4434/x -d hi         # shell 2
```

## Clients
- `client`: the test matrix (run the server with `--demo-insecure`).
- **`unicomm curl`**: a curl-like client that always prints key_exchange and post_quantum. It trusts the OS roots plus `certs/ca.pem`.
  ```sh
  unicomm curl https://localhost:8443/                # policy hybrid (default)
  unicomm curl --require-pq https://localhost:8446/   # = --policy pq-required; classical servers refused
  unicomm curl --policy classical https://localhost:8444/
  unicomm curl --http3 https://localhost:8443/
  unicomm curl wss://localhost:8443/ws -d hello
  unicomm curl --policy cnsa2 https://localhost:8445/    # CNSA 2.0 (server started with --profile cnsa2; TCP only)
  unicomm curl http://localhost:8088/                 # plaintext, warns (refused with exit 3 under pq-required/cnsa2)
  unicomm curl https://cloudflare.com/cdn-cgi/trace   # real-world PQ check (look for kex=)
  ```
  Exit codes: 0 ok (check post_quantum) · 1 error or handshake refused · 2 usage · 3 PQ policy not met (plaintext under pq-required/cnsa2).

## Run
```sh
cargo run --bin unicomm -- server --demo-insecure      # first run creates certs/cert.pem
cargo run --bin client
cargo run --bin unicomm -- curl https://localhost:8443/
```

## unicomm relay: the OwnShop relay data plane (ADR-0021)
A Rust server that keeps a shop app reachable at `<name>.ownshopai.store` with no inbound port on the shop. It is the data plane of the relay in
OwnShop `linkservice/API.md` section 3a, byte-for-byte the same wire protocol as the Go link service, so the pure-Go shop client works unchanged.
Accounts, Postgres, the offline queue and cache (API.md 3b) and node-to-node routing stay in the Go link service, which sends visitor requests to this relay's forward leg.

```
visitor -> front (Cloudflare / link service) --HTTP, loopback or unix socket--> FORWARD LEG --yamux stream--> shop
                                                                                    ^
shop app --wss://HOST/v1/relay?name=<name>  (Bearer app key, ownshop-relay.v1)--> SHOP LEG (TLS = UniComm policy)
```

**Shop leg** (public). `GET /v1/relay?name=<name>` with `Authorization: Bearer <app key>` and `Sec-WebSocket-Protocol: ownshop-relay.v1`. Before the upgrade:
`401 unauthorized`, `404 link_not_found`, `403 link_disabled` (Go error shape `{"error":{"code","message","request_id"}}`; with `--auth-url` the auth service's own status and body are passed straight through; an unreachable auth service is 503, never "allow"; `426` for a non-websocket request). After the upgrade the websocket's binary messages are one byte stream that carries a
**yamux** session (hashicorp/yamux v0.1.2 default config on the wire). **The relay is the yamux client, the shop is the server.** A newer connection for the same name replaces
the older one (the old one is closed; its teardown never evicts its successor). Keepalive: the relay sends a websocket Ping every 10 s and closes a link that was silent for 25 s (worst case about 30 s to notice, Go's 30 s ping plus 10 s write timeout is about 40 s) (the yamux crate sends no keepalive on an idle session, so this is what finds a vanished shop); it answers the shop's yamux keepalive pings.
Drain: when the shop sends GoAway (Go `Stop()`) its in-flight requests finish and no new ones are sent to it; on SIGTERM the relay stops listening, waits up to `--drain-secs` for in-flight requests, then sends GoAway to every shop.

**Forward leg** (loopback `127.0.0.1`/`::1` or `unix:/path` only; a public bind is refused). Any HTTP request with `X-Relay-Name: <name>` is checked, written to a new yamux stream as one HTTP/1.1 request, and the response is streamed back (never buffered).
- **Allowlist** (port of Go `publicRoute`): `GET|HEAD /, /chat, /products, /style.css, /manifest.webmanifest, /sw.js, /icon-192.png, /icon-512.png, /api/me, /api/messages, /api/push/key, /img/{file}, /api/image/{id}`; `POST /api/signin, /api/signout, /api/send, /api/push/subscribe, /api/push/unsubscribe`. Everything else (including `/api/queue`, which the link service answers itself) is `404 {"error":"not_found"}` and never reaches the shop. Matching is on the raw path: any `%` in a file or image id is refused.
- **Rewrite** (what the shop sees): `Host: <name>.<zone>`, `X-Forwarded-Host: <name>.<zone>`, `X-Forwarded-Proto: https`, `Connection: close`, `CF-Connecting-IP: <visitor>` (the value the front sent in `CF-Connecting-IP`, else the peer address; any visitor-supplied value is replaced). Stripped: hop-by-hop headers, `X-Relay-Name`, `X-Forwarded-For`, `Forwarded`, `X-Real-Ip`, `X-Links-Relay-Hop`, `X-Ownshop-Host`, `CF-Ray`, `Cdn-Loop`, `CF-Visitor`, `CF-IPCountry`. `X-Ownshop-Replay` is NOT stripped here: this leg is trusted, so the front must strip it from visitor requests and set it for queue replays (API.md 3b).
- **Limits per shop** (flags in brackets): request body 1 MiB (`413`), response 10 MiB (declared length over the cap: `502`; streamed over the cap: the body is cut), 64 concurrent streams (the 65th is an immediate `503 {"error":"shop_busy"}`, not queued; the slot is held until the stream is gone), 3000 requests/min per shop and 300/min per visitor address (`429`; the per-address limit applies when the front sends `CF-Connecting-IP`), 30 s per request (headers and body).
- **Offline:** no live session `=>` `503 {"error":"shop_offline",...}` with `X-Relay-Offline: 1`, `Retry-After: 30` and `X-Relay-Reason` (no_session, open_failed, stream_error, timeout). If the shop dropped less than 2 minutes ago (or is draining), the request first waits up to 15 s for it to redial (node-wide cap 256 waiting). A stream that fails before response headers is also `shop_offline` so the link service can run its 3b queue.
- `GET /up` is `200 ok`, `GET /metrics` is Prometheus text (without `X-Relay-Name`). Metrics: `unicomm_relay_sessions`, `_sessions_total`, `_sessions_replaced_total`, `_streams`, `_held_requests`, `_holds_total`, `_requests_total{outcome}`, `_refused_total{status}`, `_added_latency_seconds` (histogram: request received -> handed to the yamux stream), `_request_duration_seconds`, `_tls_handshakes_total{group,pq}`.

**TLS:** the shop leg uses the same code as every UniComm listener (`server::server_config_with`, ADR-0020): `--policy hybrid` (default; X25519MLKEM768 first, classical clients accepted, counted and logged as not post-quantum) or `--policy pq-required` (classical shops refused). ALPN is `http/1.1` only (a websocket cannot upgrade over h2). Certificates: `--cert F --key F`, or `--cert-dir D` for the local dev PKI. `--plain` serves ws:// and refuses non-loopback binds (ADR-0010).

### Run
```sh
cargo build --release --bin unicomm
# production shape: TLS on the shop leg, key check by the link service, forward leg on a unix socket
unicomm relay --listen 0.0.0.0:8443 --cert fullchain.pem --key key.pem --policy hybrid \
              --auth-url https://linksapi.internal/v1/relay-auth --forward-listen unix:/run/relay.sock
# local / tests: ws:// on loopback, ports picked by the OS, keys from a file {"rosa":"<app key>"}
unicomm relay --plain --listen 127.0.0.1:0 --forward-listen 127.0.0.1:0 --keys-file keys.json
```
Startup prints one JSON line on stdout (tools read the bound addresses from it):
`{"event":"ready","service":"unicomm-relay","shop":"127.0.0.1:51999","scheme":"ws","policy":"hybrid","forward":"127.0.0.1:52000","zone":"ownshopai.store","ts":...}`,
then one JSON line per event (`shop_connected`, `shop_closed`, `shop_revoked`, `draining`). Flags (`unicomm relay --help`): `--listen`, `--plain`, `--policy`, `--cert`, `--key`, `--cert-dir`, `--forward-listen`, `--auth-url`, `--auth-ca`, `--keys-file`, `--zone`, `--hold-secs`, `--dropped-window-secs`, `--max-streams`, `--per-minute`, `--ip-per-minute`, `--request-secs`, `--max-request-body`, `--max-response-body`, `--max-held`, `--ping-secs`, `--idle-secs`, `--recheck-secs`, `--drain-secs`.
`--auth-url` POSTs `{"name","key"}` (200 allows; any other status refuses the dial with that status) and re-checks every live session every `--recheck-secs` (default 300 s, like the Go server); a refusal closes the session.

### How it stays fast
One yamux driver task per shop session owns the connection; a request costs one channel hop to open a stream, then hyper's HTTP/1.1 codec writes the request straight onto it and the response body is passed through frame by frame (no buffering, no copy of the body in the relay besides the websocket framing). TCP_NODELAY on every socket. Each flush is one websocket message (yamux header and payload travel together). Yamux windows start at the 256 KiB wire default and auto-tune to the bandwidth-delay product: the connection cap is 96 streams x 256 KiB + 8 MiB of growth budget (the yamux crate only grows a window into cap - streams x 256 KiB, so a cap with no headroom silently pins every stream at 256 KiB); data frames are 64 KiB, and a websocket message may be up to 8.3 MiB because hashicorp writes a frame as big as the window. Over a 40 ms RTT link (injected in `big_response_speeds_up_over_a_slow_link_window_autotune`) an 8 MiB response takes 0.31 s (26 MiB/s) instead of 1.52 s (5.3 MiB/s) with the fixed window.
**Measured** (release build, this machine, loopback, kept-alive connections, instant shop, 4000 to 16000 requests; `cargo test --release --test relay_it relay_hop_latency -- --nocapture`), what the relay hop adds over the same response served directly by hyper:
| shop leg | visitors | added p50 | added p99 |
|---|---|---|---|
| ws:// | 1 (sequential) | 42 us | 41 us |
| wss, hybrid policy (X25519MLKEM768) | 1 (sequential) | 48 us | 62 us |
| wss, hybrid policy | 16 concurrent | 117 us | 179 us |

The budget is 1 ms p99; the relay's own `added_latency` histogram reads p50 <= 50 us, p99 <= 100 us. These are loopback figures, not WAN. An 8 MiB response streams through at roughly 650 to 700 MiB/s on loopback.
**Idle sessions** (the real binary, `idle_sessions_footprint`): 10,000 shop sessions use 151 MiB resident over ws:// (14 KiB each) and 229 MiB over wss with the hybrid policy (22 KiB each), and a request still reaches one of them through the full set.

### Tests
- `cargo test`: unit tests (allowlist table, GoAway frame filter across every chunk boundary, histogram, auth) and `tests/relay_it.rs` (27 tests plus 1 ignored footprint test, a Rust fake shop speaking yamux server over a websocket): header rewrite, allowlist, pre-upgrade 401/403/404/426, auth-url passthrough and re-check, replace-on-reconnect, hold-then-serve and hold-expiry, the 65th request, rate limits, size limits, 8 MiB both ways, request time limit, visitor abort frees the slot, shop GoAway and relay shutdown drain, dead-shop detection, 600 concurrent requests, unix socket, window auto-tune over a 40 ms-RTT link, TLS hybrid and pq-required (the negotiated group is checked), explicit `--cert/--key`, /up and /metrics.
- **Interop with the real Go shop client** (the pure-Go `relay` package on hashicorp/yamux v0.1.2 + coder/websocket) was run against this binary: round trip with header rewrite, a 1.5 s handler (the relay does not half-close the stream, so Go does not cancel it), 8 MiB response and 1 MiB upload, 14 s with `PingInterval: 1s` and no reconnect, `Stop()` with a request in flight (real GoAway; the request completes, new ones get 503), 401/404 refusals, replace-on-reconnect, `Kick()` redial held and served. All pass over ws:// AND over wss with the hybrid policy (the Go client negotiated X25519MLKEM768; the relay's `/metrics` shows `pq="true"`). Without the GoAway filter the Stop test fails (503), which is why the filter exists (ADR-0021). The Go harness is not committed (the conformance work owns Go interop); it lives at `/private/tmp/claude-501/s/445674478601/scratchpad/gointerop/` (run: `RELAY_BIN=<path to the relay binary> [RELAY_TLS=1] GOFLAGS=-mod=mod GOPROXY=off go test -v ./...`).
- Footprint (ignored by default): `ulimit -n 40000; RELAY_IDLE_N=10000 [RELAY_IDLE_TLS=1] cargo test --release --test relay_it idle_sessions_footprint -- --ignored --nocapture`.


## unitunnel: our own HTTP tunnel on the relay (ADR-0022)
`unicomm relay` also runs in **tunnel mode** (`--public-listen ADDR --tokens-file F --zone Z`): a public TLS listener (UniComm policy, `--public-policy hybrid|pq-required`) routes `Host: <name>.<zone>` straight to the session of `<name>`, with WebSocket/Upgrade passthrough, streaming bodies, per-name limits, X-Forwarded-* headers, friendly 404/502 pages, `/up`, and `/metrics` on the loopback forward leg. Names are a JSON file of sha256(token) managed by `unicomm relay tokens add|rotate|revoke|list --file F` (no database); a revoke cuts the live session within seconds. The Go client is `mvp/tools/unitunnel` (`unitunnel http 3000 --name myapp --server wss://tunnel.example.com --token-file F`, pure Go, CGO off). Without `--public-listen` the OwnShop relay above is unchanged. Tests: `cargo test --release --test tunnel_it`, `task unitunnel-test`; demo: `task unitunnel-demo`.
## Verified 2026-12-03
```
plain      http GET / ws echo                     PASS  key_exchange=none
classical  https / wss / h3  :8444                PASS  X25519
PQ         https / wss / h3  :8443 hybrid client  PASS  X25519MLKEM768
hybrid     https / h3 :8443 classical client      PASS  X25519, post_quantum false (interop)
pq-req     https / h3 :8446 classical client      PASS  refused (HandshakeFailure / NoKxGroupsInCommon)
unicomm curl     https://localhost:8443 (also --http3, wss)       X25519MLKEM768
unicomm curl     https://localhost:8444 (require)                 refused (HandshakeFailure)
unicomm curl     https://cloudflare.com  HTTPS and HTTP/3         Cloudflare reports kex=X25519MLKEM768
openssl 4.1 s_client -groups X25519MLKEM768 :8443           Negotiated TLS1.3 group: X25519MLKEM768
```

## Not yet
- HTTP/2 is offered through ALPN, but the clients use HTTP/1.1.
- quinn exposes the negotiated QUIC group only behind its `__rustls-post-quantum-test` feature (enabled here; it adds just that field). The QUIC cipher is still not exposed.
- No load balancer, mTLS to replicas or config file yet (docs ADR-0010/0011). The cnsa2 chain has a P-384 root, so it is not yet fully CNSA 2.0 (ADR-0016).- macOS system curl (LibreSSL) can't do the hybrid. Use `unicomm curl`, OpenSSL 3.5+ or a current browser.

## Roadmap (open issues)

Agentic-first contract (global --json, structured errors, exit-code table, help that never blocks, unicomm as MCP tools): #27-#31. Hand verification and interop of the gRPC tooling: #32-#34. Test port hygiene: #35.
