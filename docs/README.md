# UniComm: post-quantum cryptography docs

Date: 3 December 2026. Status: proposed design, not implemented. Nothing here is benchmarked.

## Layout

| Path | Holds |
|---|---|
| `architecture/pqc-architecture.md` | The coverage matrix (every crypto surface, its class and status), layers, handshake flows, the config schema and the metrics |
| `architecture/library-ux.md` | Library developer experience: one API shape across the Go, Python, TypeScript, C# and Java bindings (ADR-0017) |
| `architecture/how-chrome-did-it.md` | How Chrome, Cloudflare, OpenSSH, Go/Caddy and Let's Encrypt rolled out PQ, and what we copy from them for the MVP |
| `adr/` | Architecture decision records 0001–0021, except 0006 (list below) |
| `compliance/us-government-guidance.md` | US guidance (NIST IR 8547 final, EO 14412, OMB M-26-15, CISA, NSA CNSA 2.0, the Dec 2026 NSA advisory PP-26-4956, NSA press release and ONCD/NSA/CISA joint statement), a requirement-by-requirement mapping to UniComm features with honest status, and compliance profiles |
| `references/pqc-references.md` | Standards, specs and implementation references |
| `references/research-log-2026-12-03.md` | What was checked live on 2026-12-03, with the source for each finding and anything still unverified |

## The short version

1. **Key exchange: configurable policy, hybrid default** (ADR-0020): `hybrid` offers **X25519MLKEM768 first** on every TLS 1.3 / QUIC surface (HTTPS, WSS, gRPC-TLS, HTTP/3, WebTransport, OTLP, Prometheus TLS), falls back to classical for interop and always reports `post_quantum`. `pq-required` refuses classical peers with `PQ_REQUIRED`; `classical` is explicit opt-in. The `cnsa2` profile uses MLKEM1024 only, AES-256-GCM-SHA384 and ML-DSA-87 where the stack allows (ADR-0016). Uses rustls with the aws-lc-rs provider. This defeats harvest-now-decrypt-later, and lets an endpoint meet the NSA advisory of Dec 2026 ("exclusively the approved profile") with `pq-required` or `cnsa2`.
2. **Signatures: P-384 now, ML-DSA where both ends are ours:** roots and leaves are ECDSA P-384, and never P-256 for new certificates (ADR-0015, following the NSA guidance on RSA-3072/P-384 roots). Public WebPKI moves to PQ with Merkle Tree Certificates (2027). ML-DSA-87 is used for release signing (ADR-0019), the cnsa2 private CA where the stack allows, and tokens (RFC 9964 JOSE/COSE).
3. **Symmetric is already fine:** HMAC-SHA-256 tokens, AES-256-GCM. Use 256-bit keys.
4. **Honest gaps:** plaintext container hops behind a gateway, raw TCP/UDP/IPC. Each one is stated, not glossed over. Media/RTC (WebRTC, DTLS-SRTP, SFrame/MLS) is a separate project and out of scope here.
5. **TLS everywhere and a load balancer are mandatory** (ADR-0010, ADR-0011): wss/https locally, mTLS gateway→replica, no plaintext hops, QUIC-aware LB.
6. **Phase 1 (owner decision):** UniComm Secure Web ships post-quantum hybrid on by default, with strict PQ selectable per endpoint (ADR-0020, ADR-0009).
7. **unicomm CLI** (ADR-0012): local CA, certs for any domain, cross-OS trust install/uninstall, encrypted bundles to a folder or S3.
8. **MVP:** runnable in `../mvp/`. The UniComm "Secure web" slice serves `hybrid` on :8443 (TCP and HTTP/3), `pq-required` on :8446 (fails closed for classical peers), `cnsa2` on :8445, and classical :8444 / plain :8088 demo ports. See ADR-0009 and ADR-0020.
9. **Inventory and detection** (ADR-0018): `unicomm cbom` (CycloneDX) plus a per-handshake log and `/metrics`, for the NSA's inventory and live-detection actions.
10. **Library UX** (ADR-0017): C ABI v2 with JSON options and stable error codes, and the same `request(url, options)` shape in Go, Python, TypeScript, C# and Java.

## ADRs
| # | Decision | Status |
|---|---|---|
| 0001 | Hybrid X25519MLKEM768 on all TLS 1.3 / QUIC surfaces (amended by 0014) | Proposed |
| 0002 | Classify every crypto surface; no blanket PQ claims | Proposed |
| 0003 | rustls + aws-lc-rs provider, FIPS optional | Proposed |
| 0004 | PQ policy: always on, fail closed, never silent (amended by 0014, then 0020) | Accepted |
| 0005 | Certificates: WebPKI until MTC, ML-DSA in the private CA (P-256 superseded by 0015) | Proposed |
| 0007 | Tokens, URLs, storage: HMAC, ML-DSA (RFC 9964), hybrid HPKE | Proposed |
| 0008 | Release signing and WASM dual signatures | Proposed |
| 0009 | MVP scope: the UniComm Secure Web slice first | Proposed |
| 0010 | TLS everywhere, no plaintext hop | Proposed |
| 0011 | Load balancer is mandatory (L4/L7, HTTP/3, gRPC) | Proposed |
| 0012 | unicomm CLI: CA, certs, trust, bundles | Proposed |
| 0013 | Compliance profiles (default, fips, cnsa2) and a CBOM | Proposed |
| 0014 | Post-quantum is mandatory: `require` everywhere | Superseded by 0020 |
| 0015 | P-384 roots and leaves as interim classical auth, with an ML-DSA path | Proposed |
| 0016 | `cnsa2` profile: ML-KEM-1024, AES-256-GCM-SHA384, ML-DSA-87 | Proposed |
| 0017 | C ABI v2 (JSON options, error codes) and one API shape | Proposed |
| 0018 | CBOM and live weak-crypto detection | Proposed |
| 0019 | ML-DSA-87 release signing | Proposed |
| 0020 | Configurable TLS policy; hybrid default | Accepted |
| 0021 | `unicomm-relay`: Rust data plane for the OwnShop shop relay (websocket + yamux, forward leg, UniComm TLS policy) | Proposed |
