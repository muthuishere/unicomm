# How UniComm does post-quantum TLS: local, server, and deployment

**Status: PROTOTYPE.** Not audited, not certified. Everything below was checked on macOS with `task check`. Linux passed earlier in Docker. Windows does not build yet.

## 1. The post-quantum part in one page

- **What is protected:** the TLS key exchange. Under X25519MLKEM768 (RFC 10024) the session key mixes classical X25519 with ML-KEM-768 (FIPS 203). Traffic recorded today can't be decrypted later by a quantum computer ("harvest now, decrypt later"), as long as ML-KEM holds. If ML-KEM fails, X25519 still protects it.
- **What is not yet post-quantum:** certificate signatures. We issue ECDSA P-384 certificates, because browsers and the WebPKI don't accept ML-DSA certificates yet. The `cnsa2` listener serves an ML-DSA-87 leaf under a P-384 root. An attacker would need a quantum computer *during* the handshake to forge a certificate, so key exchange is the urgent part.
- **No custom crypto:** rustls 0.23 with the aws-lc-rs provider. ML-KEM and ML-DSA come from AWS-LC. UniComm only picks which groups, cipher suites and versions to allow (`mvp/src/lib.rs`: `Policy`, `provider()`, `tls_versions()`).

### Policies (ADR-0020)

| Policy | Key exchange groups | TLS | When a peer can't do PQ |
|---|---|---|---|
| `hybrid` (default) | X25519MLKEM768, then X25519, P-256, P-384 | 1.3 (1.2 over TCP) | connects; result says `post_quantum: false`; server logs and counts it |
| `pq-required` | X25519MLKEM768 only | 1.3 | refused, error `PQ_REQUIRED` |
| `cnsa2` | MLKEM1024 only, AES-256-GCM only | 1.3, TCP only | refused |
| `classical` | X25519, P-256, P-384 | 1.2/1.3 | explicit opt-in, for legacy and benchmarks |

The same `Policy` drives the server listeners, the CLI clients, the C ABI and all five bindings. A downgrade is therefore always either reported (hybrid) or refused (pq-required, cnsa2), never silent.

## 2. How it is built

```
              mvp/src/lib.rs  (Policy, provider, client_tls, quic_client, probe)
                 |                 |                    |
   mvp/src/server.rs        mvp/src/ffi.rs          mvp/src/bin/*
   unicomm server:          C ABI v2:               unicomm (server, curl, cert, proxy, relay, cbom, sign, update)
   listeners, console       uni_request_json        unicomm curl  (curl that reports the key exchange)
                                 |                  client  (test matrix)
              bindings/{go,python,ts,csharp,java}  (same Client / Response / error codes)
```

- **One Rust core** (crate `unicomm_core`, built as rlib + cdylib), exposed as a C ABI (`include/unicomm.h`). Every language binding is a thin loader: Go via purego, Python via ctypes, TypeScript via koffi, C# via LibraryImport, Java via FFM. That is why the error codes and behaviour match across languages.
- **Transports:** HTTPS (HTTP/1.1 and HTTP/2 via ALPN), WSS, and HTTP/3 over QUIC (quinn + h3). HTTP/3 reports its group through quinn's `__rustls-post-quantum-test` feature. That is an internal quinn feature, a known risk.
- **Visibility:** each handshake writes one JSON log line, and `/metrics` serves Prometheus counters `unicomm_handshakes_total{group,cipher,proto,policy,pq}` and `unicomm_handshake_refused_total`. `unicomm cbom` inventories certificates and live endpoints as CycloneDX 1.6, and exits 4 on any HIGH finding.

## 3. Running it locally (your machine)

```sh
cd mvp && cargo build --release
./target/release/unicomm server --demo --profile cnsa2
```

| What | Where |
|---|---|
| Local console (plain HTTP, 127.0.0.1 only, no certificate needed) | `http://localhost:<21118-21218>/`, printed at start; `--ui-port N` pins it |
| hybrid listener (https, wss, h3) | `https://localhost:8443` |
| pq-required | `https://localhost:8446` |
| cnsa2 (TCP) | `https://localhost:8445` |
| classical / plaintext demos | `:8444` / `:8088` (only with `--demo-insecure`) |

The console's **Request any URL** panel sends any method, headers and body to any URL with any policy. It goes through the same core as the bindings (`POST /api/request` with `uni_request_json` options), so what you see there is what your code gets.

### Certificates so your browser and machine trust localhost

`unicerts` is a small Go app in `mvp/tools/unicerts`. Build it once: `cd mvp/tools/unicerts && go build -o ../../target/unicerts .` (Go 1.24+, no dependencies; cross-compile with `GOOS=linux|windows`).

```sh
unicerts setup            # trust the demo CA (mvp/certs/ca.pem): macOS keychain, Linux anchors, Windows Root, NSS/Firefox
unicerts status
unicerts add myapp.test 127.0.0.1 --out ./myapp-certs   # a cert for any local name, from the unicomm CA (~/data/unicerts)
unicerts remove             # undo, matched by fingerprint
```

Restart the browser after install or remove. Chrome, Edge, Firefox and Safari 26 all negotiate X25519MLKEM768 with the hybrid listener. macOS system curl (LibreSSL) can't, so use `unicomm curl` or OpenSSL 3.5+.

### Calling it from code

```python
from unicomm import Client
r = Client(policy="pq-required").get("https://localhost:8446/")
print(r.status, r.key_exchange, r.post_quantum)
```

Go, TypeScript, C# and Java have the same shape (`mvp/bindings/README.md`).

## 4. Deploying it somewhere

**Be clear about today's limits:** `unicomm server` is a demo server. It binds 127.0.0.1, has no config file and no load balancer, and there is no container image yet (issues #2 and #4). Don't expose it to the internet. These deployment paths work now:

### A. Public website or API (internet users)

1. **Certificates:** use ACME (Let's Encrypt), never the local CA. Visitors must never be asked to install a root.
2. **Terminate TLS with a PQ-capable stack**, set to the equivalent of `hybrid`:
   - Cloudflare in front: hybrid PQ to browsers is already on by default.
   - nginx or HAProxy built against OpenSSL 3.5+: `ssl_ecdh_curve X25519MLKEM768:X25519:secp256r1;` (nginx).
   - Caddy, or any Go 1.24+ server: X25519MLKEM768 is on by default.
3. **Verify from outside:** `unicomm curl https://your.domain/` should print `key_exchange=X25519MLKEM768 post_quantum=true`, and `unicomm cbom --scan your.domain:443` should report no HIGH findings.
4. **Hop from proxy to service:** keep TLS on it (ADR-0010). Use `pq-required` there, since you control both ends.

### B. Internal services, staging, service-to-service

1. Create the CA once (`unicomm ca init`) and issue per-service certificates: `unicerts add api.internal.example '*.svc.internal' --out ./out`.
2. Move them to the server encrypted: `UNICOMM_BUNDLE_PASSPHRASE=… unicomm bundle export s3://bucket/certs --encrypt`, then `bundle import` on the target. Keep the passphrase in your secret store (`sec`).
3. Trust the CA only on machines that need it: `unicerts setup /path/ca.pem`.
4. Use **`pq-required`** between your own services, because both ends are yours. Use **`cnsa2`** for US national security system workloads (TCP only; browsers can't do it).
5. Clients use the bindings with `policy: "pq-required"`. A misconfigured peer then fails loudly with `PQ_REQUIRED` instead of quietly going classical.

### C. A Rust service of your own

Build your server's rustls config from UniComm's provider, so it follows the same policy:

```rust
let provider = unicomm_core::provider(unicomm_core::Policy::Hybrid.kx());
let cfg = rustls::ServerConfig::builder_with_provider(provider)
    .with_protocol_versions(unicomm_core::tls_versions(unicomm_core::Policy::Hybrid.kx()))?
    .with_no_client_auth().with_single_cert(chain, key)?;
```

### Operate

- Scrape `/metrics` and alert on `unicomm_handshakes_total{pq="false"}` (classical clients still connecting) and on `unicomm_handshake_refused_total`.
- Run `unicomm cbom --scan host:port` in CI. Exit 4 means reissue or reconfigure.
- Release artefacts are signed with ML-DSA-87 (`unicomm sign`). The installers verify the signature when `UNICOMM_SIGN_PUBKEY` is set. Production key custody is still open (issue #5).

## 5. Still missing before production

Windows build (#1), CI (#2), an interop and downgrade lab (#3), the load balancer (#4), signing key custody (#5), benchmarks (#6), an independent audit (#7), and SDK packaging (#8).
