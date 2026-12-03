# UniComm Phase 1 MVP: plain vs classical vs post-quantum (HTTP, HTTPS, WSS, HTTP/3)

Rust: rustls 0.23 + aws-lc-rs, quinn + h3, axum. TLS 1.3 only. **Post-quantum is mandatory**: no prefer, no off.

## Server: `pq-mvp`
| Port | Plain HTTP + ws | HTTPS h1/h2 + WSS | HTTP/3 (UDP) | Key exchange | Default? |
|---|---|---|---|---|---|
| **8443** | — | yes | yes | TCP and UDP: **X25519MLKEM768 only** (classical clients refused) | **always on** (cannot be turned off) |
| 8444 | — | yes | yes | classical only (X25519 / P-256 / P-384) | only with `--demo-insecure` |
| 8088 | yes | — | — | none (plaintext) | only with `--demo-insecure` |

Both TCP and UDP on :8443 are require-only. There is no flag to relax that. Ports 8088 and 8444 are for side-by-side comparison only. They break ADR-0010 (TLS everywhere) and ADR-0004 (PQ always on), so they never run by default.

## UI: https://localhost:8443/ui
- **Build your own combination:** choose protocol (https / wss / h3 / http / ws), port (8443 PQ / 8444 classical / 8088 plain / any), and client key exchange (require PQ, or prefer/classical as demo-only comparisons that a real UniComm client cannot select). The server runs that exact combination and shows the negotiated group, time and response.
- **Server-side matrix:** the 10 standard cases, with a Run all button.
- **Your browser → server:** what your own browser negotiates (Chrome/Edge/Firefox/Safari 26 show X25519MLKEM768).
- **First time (once):** the server creates a local CA (`certs/ca.pem`, like mkcert) and a localhost cert signed by it. Trust the CA once with `./trust.sh` (it needs sudo and changes only your System keychain). Then quit and reopen the browser. Undo: `sudo security delete-certificate -c "UniComm PQ MVP Local CA" /Library/Keychains/System.keychain`.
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

## Post-quantum is mandatory (MVP 0.2)
- **Policy:** every listener, client, the C ABI and every binding require hybrid ML-KEM. Classical-only peers are refused, with no fallback and no switch (docs ADR-0014). This follows the NSA advisory PP-26-4956 (Dec 2026): "exclusively use the approved cryptography profile".
- **Profiles:** `default` = X25519MLKEM768 only (RFC 10024). `cnsa2` = MLKEM1024 only, TLS_AES_256_GCM_SHA384, and ML-DSA-87 certificates where the stack allows (ADR-0016). It is for NSS and native/internal links; browsers can't do it. The bindings already accept `profile: "cnsa2"`. `pq-mvp --profile cnsa2` adds a cnsa2 listener on **:8445** (MLKEM1024, TLS13_AES_256_GCM_SHA384, an ML-DSA-87 leaf under the P-384 root).
- **Certificates:** ECDSA P-384/SHA-384 roots and leaves, with an ML-DSA path (ADR-0015). The pq-mvp server and `unicomm ca init` / `cert issue` / `ca rotate` all issue P-384. Run `unicomm cbom` to find older P-256 certificates and reissue them.
- **Inventory (CBOM):** `unicomm cbom [--json] [--scan host:port …] [--dir DIR …]`. It covers local certificates plus live TLS endpoints, checked against CNSA 2.0. `--json` = CycloneDX 1.6. Exit 4 on any HIGH finding (ADR-0018).
- **Release signing:** `unicomm sign keygen | pubkey | sign <file> | verify <file>`. These are ML-DSA-87 detached signatures written to `<file>.sig` (ADR-0019). Keys live in `$UNICOMM_HOME/signing` (0600). Never print the key.
- **Live detection:** the server logs one JSON line per handshake and serves Prometheus metrics at `https://localhost:8443/metrics`: `unicomm_handshakes_total{group,cipher,proto}` and `unicomm_handshake_refused_total{reason}` (ADR-0018).
- **Library, C ABI v2** (`include/unicomm.h`, ADR-0017; `uni_abi_version()` returns 2): `uni_request_json(opts_json, &out)` + `uni_version_json()`, with stable error codes (`PQ_REQUIRED`, `TLS_HANDSHAKE`, `CERT_UNTRUSTED`, `TIMEOUT`, `BAD_INPUT`, `CONNECT`, `HTTP`, `LIBRARY`), each with a hint. v1 `uni_request` stays and refuses any mode but 0.
- **Bindings** (`bindings/{go,python,ts,csharp,java}`, `bindings/test-all.sh`): every language has the same shape. `Client()` defaults to the `default` profile, the OS trust store and mandatory PQ, and offers `request(url, options)`, `get`, `post` and `version()`. Errors carry the same codes. See `bindings/README.md`.

## Clients
- `client`: the test matrix (run the server with `--demo-insecure`).
- **`pqcurl`**: a curl-like post-quantum client. It trusts the OS roots plus `certs/ca.pem`.
  ```sh
  pqcurl https://localhost:8443/                # hybrid REQUIRED by default
  pqcurl --http3 https://localhost:8443/
  pqcurl wss://localhost:8443/ws -d hello
  pqcurl --profile cnsa2 https://localhost:8445/   # CNSA 2.0 (server started with --profile cnsa2; TCP only)
  pqcurl http://localhost:8088/                 # plaintext, warns, exit 3
  pqcurl https://cloudflare.com/cdn-cgi/trace   # real-world PQ check (look for kex=)
  ```
  Exit codes: 0 ok · 1 error or handshake refused · 3 succeeded but not post-quantum (in the default require mode).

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
PQ         https :8443 classical client           PASS  X25519 (pre-0.2 result: :8443 TCP is now require-only and refuses this client)
PQ         h3 :8443 classical client              PASS  refused: NoKxGroupsInCommon
pqcurl     https://localhost:8443 (also --http3, wss)       X25519MLKEM768
pqcurl     https://localhost:8444 (require)                 refused (HandshakeFailure)
pqcurl     https://cloudflare.com  HTTPS and HTTP/3         Cloudflare reports kex=X25519MLKEM768
openssl 4.1 s_client -groups X25519MLKEM768 :8443           Negotiated TLS1.3 group: X25519MLKEM768
```

## Not yet
- HTTP/2 is offered through ALPN, but the clients use HTTP/1.1.
- quinn doesn't expose the negotiated group, so HTTP/3 PQ is proven by offering only the hybrid.
- No load balancer, mTLS to replicas or config file yet (docs ADR-0010/0011). The cnsa2 chain has a P-384 root, so it is not yet fully CNSA 2.0 (ADR-0016). `pqcurl --prefer/--classical` were removed.
- macOS system curl (LibreSSL) can't do the hybrid. Use pqcurl, OpenSSL 3.5+ or a current browser.
