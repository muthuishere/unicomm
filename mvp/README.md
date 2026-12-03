# UniComm MVP: configurable TLS policy (HTTP, HTTPS, WSS, HTTP/3)

Rust: rustls 0.23 + aws-lc-rs, quinn + h3, axum. No custom crypto. **TLS policy is configurable** per client, per server
listener and per request: `hybrid` (DEFAULT: X25519MLKEM768 first, classical fallback, result always reports post_quantum),
`pq-required` (X25519MLKEM768 only, fail closed with PQ_REQUIRED), `cnsa2` (MLKEM1024 + AES-256 + ML-DSA-87/P-384, TCP only),
`classical` (explicit opt-in for legacy interop and benchmarking).

## Server: `pq-mvp`
| Port | Plain HTTP + ws | HTTPS h1/h2 + WSS | HTTP/3 (UDP) | Key exchange | Default? |
|---|---|---|---|---|---|
| **8443** | — | yes | yes | policy **hybrid** (X25519MLKEM768 first, classical accepted and logged); `--policy NAME` overrides (cnsa2: no UDP) | **always on** |
| 8446 | — | yes | yes | policy **pq-required**: X25519MLKEM768 only, classical clients refused | **always on** |
| 8445 | — | yes | — | policy **cnsa2**: MLKEM1024, AES-256-GCM-SHA384, ML-DSA-87 leaf | only with `--profile cnsa2` |
| 8444 | — | yes | yes | policy classical (X25519 / P-256 / P-384) | only with `--demo-insecure` |
| 8088 | yes | — | — | none (plaintext) | only with `--demo-insecure` |

Every handshake is logged with its group and `post_quantum`, so classical clients on :8443 are visible. Ports 8088 and 8444 are for side-by-side comparison only and never run by default.

## Local console: plain HTTP, no certificate needed
`pq-mvp` also starts a console on **http://localhost:<random port 21118-21218>/** (printed at start; `--ui-port N` pins it, `--ui-port 0` turns it off). It binds 127.0.0.1 only. It serves the same UI plus **Request any URL**: method, URL, headers, body, policy, HTTP/3, CA file and timeout, run through the core library (`POST /api/request`, same options and response as `uni_request_json`). It works against any host, for example `https://cloudflare.com/cdn-cgi/trace`. The API refuses a request unless the Host is localhost and the Content-Type is `application/json`, so other websites can't drive it from your browser. ADR-0010 (TLS everywhere) still applies to every service hop; this is a loopback-only developer console.

## Certificates on your machine: `unicerts` (Go CLI, `mvp/tools/unicerts`)
`unicerts` is the certificate CLI. It is separate from UniComm, the Rust library. Build it with `cd mvp/tools/unicerts && go build -o ../../target/unicerts .` (Go 1.24+, standard library only). Cross-compile it with `GOOS=linux|windows|darwin`.

Everything is stored in **`~/data/unicerts/`** (`UNICERTS_HOME` overrides): `ca/` holds the local CA, and each cert gets its own `<domain>/` folder with cert.pem (the chain), key.pem (0600) and ca.pem.
```sh
unicerts install [CA.pem]        # trust a CA (default: mvp/certs/ca.pem). See the list below for where.
unicerts remove  [CA.pem]        # undo, matched by fingerprint
unicerts status  [CA.pem]
unicerts generate api.dev.test '*.dev.test' 10.0.0.5 [--out DIR] [--days N]   # issue a P-384 cert into ~/data/unicerts/api.dev.test/, and trust the CA if needed
unicerts import --cert c.pem --key k.pem [--ca ca.pem [--trust]] [--name DOMAIN]   # bring a cert from anywhere into ~/data/unicerts/<domain>/
UNICOMM_BUNDLE_PASSPHRASE=… unicerts bundle export DEST [--encrypt] [--include-ca-key]   # DEST = folder or s3://bucket/prefix
UNICOMM_BUNDLE_PASSPHRASE=… unicerts bundle import SRC [--out DIR] [--name DOMAIN]       # on the target machine
unicerts list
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
install\install.cmd [-Setup]                # Windows cmd   (or: powershell install\install.ps1 -Setup)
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

## TLS policy (MVP 0.3)
- **Policy:** configurable on every listener, client, the C ABI and every binding; default `hybrid`. Use `pq-required` (or `cnsa2`) where downgrade is forbidden, e.g. NSA advisory PP-26-4956 (Dec 2026): "exclusively use the approved cryptography profile". `profile: "default"` is an alias of `hybrid`.
- **Policies:** `hybrid` = X25519MLKEM768, X25519, secp256r1, secp384r1 (TLS 1.3, 1.2 allowed over TCP). `pq-required` = X25519MLKEM768 only (RFC 10024). `classical` = X25519, secp256r1, secp384r1. `cnsa2` = MLKEM1024 only, TLS_AES_256_GCM_SHA384, and ML-DSA-87 certificates where the stack allows (ADR-0016). It is for NSS and native/internal links; browsers can't do it. The bindings accept `policy: "cnsa2"`. `pq-mvp --profile cnsa2` adds a cnsa2 listener on **:8445** (MLKEM1024, TLS13_AES_256_GCM_SHA384, an ML-DSA-87 leaf under the P-384 root).
- **Certificates:** ECDSA P-384/SHA-384 roots and leaves, with an ML-DSA path (ADR-0015). The pq-mvp server and `unicomm ca init` / `cert issue` / `ca rotate` all issue P-384. Run `unicomm cbom` to find older P-256 certificates and reissue them.
- **Inventory (CBOM):** `unicomm cbom [--json] [--scan host:port …] [--dir DIR …]`. It covers local certificates plus live TLS endpoints, checked against CNSA 2.0. `--json` = CycloneDX 1.6. Exit 4 on any HIGH finding (ADR-0018).
- **Release signing:** `unicomm sign keygen | pubkey | sign <file> | verify <file>`. These are ML-DSA-87 detached signatures written to `<file>.sig` (ADR-0019). Keys live in `$UNICOMM_HOME/signing` (0600). Never print the key.
- **Live detection:** the server logs one JSON line per handshake and serves Prometheus metrics at `https://localhost:8443/metrics`: `unicomm_handshakes_total{group,cipher,proto,policy,pq}` and `unicomm_handshake_refused_total{reason,policy}` (ADR-0018).
- **Library, C ABI v2** (`include/unicomm.h`, ADR-0017; `uni_abi_version()` returns 2): `uni_request_json(opts_json, &out)` + `uni_version_json()`, with stable error codes (`PQ_REQUIRED`, `TLS_HANDSHAKE`, `CERT_UNTRUSTED`, `TIMEOUT`, `BAD_INPUT`, `CONNECT`, `HTTP`, `LIBRARY`), each with a hint. v1 `uni_request` stays: mode 0 = pq-required, 1 = hybrid, 2 = classical.
- **Bindings** (`bindings/{go,python,ts,csharp,java}`, `bindings/test-all.sh`): every language has the same shape. `Client()` defaults to policy `hybrid` and the OS trust store, takes a per-request policy override, and offers `request(url, options)`, `get`, `post` and `version()`. Errors carry the same codes. See `bindings/README.md`.

## Clients
- `client`: the test matrix (run the server with `--demo-insecure`).
- **`pqcurl`**: a curl-like client that always prints key_exchange and post_quantum. It trusts the OS roots plus `certs/ca.pem`.
  ```sh
  pqcurl https://localhost:8443/                # policy hybrid (default)
  pqcurl --require-pq https://localhost:8446/   # = --policy pq-required; classical servers refused
  pqcurl --policy classical https://localhost:8444/
  pqcurl --http3 https://localhost:8443/
  pqcurl wss://localhost:8443/ws -d hello
  pqcurl --policy cnsa2 https://localhost:8445/    # CNSA 2.0 (server started with --profile cnsa2; TCP only)
  pqcurl http://localhost:8088/                 # plaintext, warns (refused with exit 3 under pq-required/cnsa2)
  pqcurl https://cloudflare.com/cdn-cgi/trace   # real-world PQ check (look for kex=)
  ```
  Exit codes: 0 ok (check post_quantum) · 1 error or handshake refused · 2 usage · 3 PQ policy not met (plaintext under pq-required/cnsa2).

## Run
```sh
cargo run --bin pq-mvp -- --demo-insecure      # first run creates certs/cert.pem
cargo run --bin client
cargo run --bin pqcurl -- https://localhost:8443/
```

## Verified 2026-12-03
```
plain      http GET / ws echo                     PASS  key_exchange=none
classical  https / wss / h3  :8444                PASS  X25519
PQ         https / wss / h3  :8443 hybrid client  PASS  X25519MLKEM768
hybrid     https / h3 :8443 classical client      PASS  X25519, post_quantum false (interop)
pq-req     https / h3 :8446 classical client      PASS  refused (HandshakeFailure / NoKxGroupsInCommon)
pqcurl     https://localhost:8443 (also --http3, wss)       X25519MLKEM768
pqcurl     https://localhost:8444 (require)                 refused (HandshakeFailure)
pqcurl     https://cloudflare.com  HTTPS and HTTP/3         Cloudflare reports kex=X25519MLKEM768
openssl 4.1 s_client -groups X25519MLKEM768 :8443           Negotiated TLS1.3 group: X25519MLKEM768
```

## Not yet
- HTTP/2 is offered through ALPN, but the clients use HTTP/1.1.
- quinn exposes the negotiated QUIC group only behind its `__rustls-post-quantum-test` feature (enabled here; it adds just that field). The QUIC cipher is still not exposed.
- No load balancer, mTLS to replicas or config file yet (docs ADR-0010/0011). The cnsa2 chain has a P-384 root, so it is not yet fully CNSA 2.0 (ADR-0016).- macOS system curl (LibreSSL) can't do the hybrid. Use pqcurl, OpenSSL 3.5+ or a current browser.
