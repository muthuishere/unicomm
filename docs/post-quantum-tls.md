# Post-quantum TLS in UniComm

Status: prototype. Everything marked *verified* below runs in `task check`; everything else is design or plan.

## Goals
- A general-purpose communication library whose TLS policy is configurable per client, per server listener and per request (ADR-0020).
- A secure default: `hybrid` offers X25519MLKEM768 first on every TLS 1.3 and QUIC connection (ADR-0001).
- Never silent: every result reports `policy`, `post_quantum` and `key_exchange`; classical sessions are logged and counted in metrics.
- Strict post-quantum on demand: `pq-required` and `cnsa2` fail closed with `PQ_REQUIRED`, with no downgrade.
- One core, one API shape in every language (ADR-0017).
- An honest inventory of what is and is not post-quantum (ADR-0002, ADR-0018).

## Non-goals
- **No custom cryptography.** Only vetted libraries (rustls, aws-lc-rs).
- **No DTLS or media.** Media/RTC is a separate project and out of scope here.
- **No government certification.** The `cnsa2` profile aligns with CNSA 2.0; it is not certified, and the product is not FIPS-validated.
- **No silent downgrade.** `hybrid` may fall back to a classical group for interop, but it always says so; strict policies never fall back.

## Architecture
- **Rust core:** rustls 0.23 with the aws-lc-rs crypto provider (ADR-0003); quinn + h3 for HTTP/3; axum for the server. TLS 1.3 only.
- **C ABI v2** (`mvp/include/unicomm.h`): `uni_request_json` with JSON options and stable error codes (ADR-0017).
- **Five bindings:** Go, Python, TypeScript, C#, Java, all thin wrappers over the C ABI (`mvp/bindings/`).
- **CLI `unicomm`:** local CA, certificates, OS trust install, bundles (ADR-0012), CBOM (ADR-0018), release signing (ADR-0019).
- **`unicomm curl`:** a curl-like client that requires post-quantum key exchange.
- TLS on every hop, including behind a gateway (ADR-0010); a load balancer design is in ADR-0011 but not built.

## TLS policies
Wire names are used in config, the CLI and the ABI v2 JSON (`"policy"`; `"profile":"default"` is accepted as an alias of `hybrid`, and `"require_pq": true` as sugar for `pq-required`).

| Policy | Key exchange groups | TLS | Default | Tradeoff |
|---|---|---|---|---|
| `hybrid` | X25519MLKEM768 first, then X25519, secp256r1, secp384r1 | 1.3 preferred (1.3 only for QUIC) | **yes** (demo port 8443) | Interop with old clients, but those sessions are not post-quantum; they are reported (`post_quantum: false`) and counted in metrics |
| `pq-required` | X25519MLKEM768 (or MLKEM1024) only | 1.3 | no (demo port 8446) | No downgrade; refuses old clients with `PQ_REQUIRED` |
| `cnsa2` | MLKEM1024 only; TLS13_AES_256_GCM_SHA384 only; P-384 / ML-DSA-87 signatures | 1.3, TCP only | no (demo port 8445) | Strict NSS profile; browsers do not offer MLKEM1024; no HTTP/3 |
| `classical` | X25519, secp256r1, secp384r1 only | 1.3 | no (demo port 8444) | Explicit opt-in only, for legacy interop and benchmarking; never post-quantum |

Port 8088 is a plaintext demo port for comparison only.

## Algorithms
| Use | `hybrid` / `pq-required` | `cnsa2` |
|---|---|---|
| Key exchange | X25519MLKEM768 (hybrid, RFC 10024); `hybrid` may fall back to classical | ML-KEM-1024 |
| Cipher suite | TLS 1.3 AEADs | TLS_AES_256_GCM_SHA384 only |
| Server certificate | ECDSA P-384 leaf, P-384 CA (ADR-0015) | ML-DSA-87 leaf under a P-384 root (ADR-0016) |
| Release signing | ML-DSA-87 detached signatures (ADR-0019) | same |

P-256 is not used for new certificates (ADR-0015). Policies are described in ADR-0020, ADR-0013 and ADR-0016.

## Threat model
- **Harvest-now-decrypt-later** is the threat today: traffic recorded now can be decrypted once a large quantum computer exists. Hybrid ML-KEM in the handshake defeats this. Under `hybrid`, a session that fell back to a classical group is not protected; it is reported, and endpoints that must not accept that use `pq-required` or `cnsa2`.
- **December 2026 guidance:** the NSA advisory *Immediate Actions to Push Toward Post-Quantum* (PP-26-4956) says to use TLS 1.3 with PQC exclusively and not leave non-PQC defaults in place; per endpoint, UniComm meets that with `pq-required` or `cnsa2`. A joint ONCD/NSA/CISA statement reported that AI models found weaknesses in some cryptography in use, assessed as not an immediate, widespread threat. Some commentators read this as possibly weakening 256-bit curves classically. A hybrid key exchange stays safe as long as ML-KEM holds. See `compliance/us-government-guidance.md`.
- **Protected:** confidentiality of HTTPS, WSS and HTTP/3 traffic against recording and later decryption.
- **Not protected:**
  - Authentication outside `cnsa2` is still classical (ECDSA P-384). That is acceptable until a quantum computer can forge live, but it is not post-quantum.
  - The `cnsa2` chain still has a P-384 root, so it is not fully CNSA 2.0.
  - Anything outside TLS: application data at rest, raw TCP/UDP/IPC, the host itself.

## Interoperability
- **Negotiates X25519MLKEM768:** current Chrome, Edge, Firefox and Safari; OpenSSL 3.5+; Go 1.24+; Cloudflare's edge.
- **Older clients without ML-KEM** (for example macOS system curl with LibreSSL): connect under `hybrid` with a classical group (reported as `post_quantum: false`); refused with `PQ_REQUIRED` under `pq-required` and `cnsa2`.
- **cnsa2 over HTTP/3 is unsupported:** rustls requires TLS_AES_128_GCM_SHA256 to be negotiable for QUIC, which CNSA 2.0 forbids. Use HTTPS over TCP with `cnsa2`.
- **HTTP/3 cipher and group are not observable:** quinn does not expose them, so HTTP/3 PQ is proven by offering only the hybrid group.

## Status
| Item | Status |
|---|---|
| Server matrix over HTTPS / WSS / HTTP/3 (plain, classical, post-quantum; classical clients refused on the strict port) | verified (22-case server matrix); policy-per-listener matrix being updated for ADR-0020 |
| C ABI v2 and 5 bindings, same shape and error codes | verified (30 checks) |
| `cnsa2` profile over HTTPS | verified |
| CBOM generation and live scan | verified |
| ML-DSA-87 release signing | implemented, not independently reviewed |
| Interop with browsers, OpenSSL 3.5+, Cloudflare | checked ad hoc, no interop lab |
| Performance | unverified, no benchmarks |
| Security | unverified, no independent audit |
| Windows build | builds (cross-built from macOS and native on a GitHub Windows runner); matrix, Go demo and cbom pass there; other bindings, unicerts and install scripts untested on Windows |
| Load balancer, mTLS to replicas | planned |

## Roadmap
1. Windows: run the remaining binding suites, unicerts and the install scripts.
2. Load balancer (ADR-0011) and mTLS behind it (ADR-0010).
3. Interop matrix against browsers, OpenSSL, Go, BoringSSL and CDNs.
4. Benchmarks: hybrid vs classical, full and resumed handshakes.
5. Independent security audit.
6. SDK packaging (crates, PyPI, npm, NuGet, Maven, Go module).
7. ML-DSA root for the `cnsa2` chain (ADR-0015, ADR-0016).
