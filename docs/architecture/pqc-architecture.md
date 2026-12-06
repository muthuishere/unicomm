# Post-quantum architecture: UniComm

Media/RTC (WebRTC, DTLS-SRTP, SFrame/MLS) is a separate project and out of scope here.

Status: the MVP builds the surfaces marked built below (macOS loopback only); everything else is proposed. The classes are from ADR-0002. Protocol and codec coverage: ADR-0023; gRPC tooling: ADR-0025; MCP gateway: ADR-0024; readiness score: ADR-0026.

## 1. Threat model
| Threat | Time | Hits | Answer |
|---|---|---|---|
| Harvest-now-decrypt-later | **today** | anything recorded off the wire: API traffic, signaling, telemetry | hybrid KEM in the handshake |
| Live forgery with a quantum computer | after Q-day | certificates, tokens, release signatures, CA keys | PQ signatures, starting with the long-lived keys we control |
| Grover against symmetric crypto | after Q-day, marginal | AES-128, HMAC keys | prefer 256-bit keys |

Rule: key exchange is urgent. Authentication only has to be PQ before Q-day, but long-lived signing keys (release keys, root CA) should move early.

## 2. Coverage matrix: every crypto surface we have
| Surface | Product | Class | PQ mechanism | Status / gap |
|---|---|---|---|---|
| HTTPS h1/h2, WSS | both | A, PQ now | TLS 1.3 X25519MLKEM768 (rustls + aws-lc-rs) | MVP default |
| HTTP/3 | both | A | same group inside the QUIC handshake (quinn → rustls) | **built + tested** (`tests/downgrade.rs` `downgrade_suite`; flaky if stale servers hold :8444/:8446) |
| raw `quic://` | UniComm | A | same group, ALPN `unicomm/1` | **built + tested** (`tests/quicraw.rs`: `negotiates_x25519mlkem768`, `pq_required_refuses_classical_listener`); cnsa2 unsupported over QUIC |
| WebTransport | UniComm | A | same group, ALPN `h3`, wtransport on the same quinn/rustls | **built + tested, UniComm to UniComm only** (`webtransport_session_echo`, `webtransport_pq_required_refuses_classical_listener`); browser and Go interop **not tested** |
| gRPC TLS (h2) | UniComm | A | TLS 1.3 hybrid | **built + tested** (`tests/grpc_client.rs` `tls_hybrid_negotiates_x25519mlkem768`, `pq_required_refuses_classical_server_hybrid_falls_back`; `tests/grpc_server.rs` `unary_with_trailers_and_pq_key_exchange`) |
| `tls://` raw TLS (`unicomm net`) | UniComm | A | TLS 1.3 hybrid | **built + tested** (`tests/transport.rs` `tls_echo_negotiates_x25519mlkem768`, `pq_required_refuses_classical_only_listener`) |
| Prometheus TLS export | both | A | `/metrics` is served on the server's own TLS listeners | **built, not tested** as its own case |
| OTLP export | both | A | would be TLS 1.3 hybrid | **not built** (no exporter in the code) |
| Public WebPKI certs (ACME) | both | **B, ecosystem** | ECDSA P-384 (never P-256 for new issuance, ADR-0015); MTC when the CA and browsers support it | LE MTC: staging late 2026, prod 2027 |
| Local / private CA, internal mTLS | both | D, ours | ML-DSA-65 chain offered to native clients that advertise it; ECDSA chain for browsers | selected per handshake from `signature_algorithms` |
| Container: LB → app | both | A | **mandatory mTLS**, hybrid PQ, `pq-required` recommended (ADR-0010, ADR-0020) | no plaintext hop |
| SSH tunnel connector | UniComm | B | require mlkem768x25519-sha256 (OpenSSH ≥10 default) | validate the Rust SSH crate |
| Raw TCP/UDP, IPC (pipes, UDS, stdio) | UniComm | n/a | no crypto. Same-host IPC is protected by OS ACLs; for remote links use `tls://`, `https`/`quic` | **built + tested** for tcp, udp, unix, stdio (`tests/transport.rs`); `npipe` built for Windows, **untested**; each use prints "plaintext transport: not post-quantum, not encrypted" and `pq-required`/`cnsa2` refuse it |
| Codec layer (envelope, protobuf, flatbuffers, json, msgpack, cbor, raw) | UniComm | n/a | no crypto; payload format only, carried inside the TLS legs above | **built + tested** (`tests/codec.rs`, golden vectors); ADR-0023 |
| gRPC server simulation: generated data, match/sequence, chaos, CRUD tables, record/replay, HTTP backend | UniComm | A | the listener is the gRPC TLS leg above; an `https://` HTTP backend runs the same `--policy`; an `http://` backend is plaintext | **built + tested** (`tests/grpc_sim.rs`: `generated_is_deterministic_with_seed_and_fits_the_descriptor`, `chaos_can_reset_the_stream`, `crud_bindings_lifecycle_errors_paging_filters_and_masks`, `record_then_replay_and_edit_the_recorded_config`, `http_transcoding_path_query_body_headers_and_status_mapping`, `pq_tls_listener_reports_key_exchange_per_call`); ADR-0025; client-stream/bidi not recorded or CRUD-bound |
| gRPC-Web and CORS on `grpc serve` | UniComm | A | same TLS listener | **built + tested** (`grpc_web_binary_and_text_with_trailers_in_the_body`, `cors_preflight_and_exposed_headers`); no gRPC-Web client |
| gRPC admin API (`--admin`) | UniComm | A | plain HTTP on loopback only; any other address, or `--admin-tls`, is TLS with the server policy | **built + tested** (`admin_endpoint_reports_methods_calls_config_and_resets`, `admin_verify_counts_matching_calls_against_times`) |
| Schema pull (`grpc pull`: reflection, OpenAPI, proto, JSON samples) | UniComm | A for reflection (TLS under `--policy`) | URLs for OpenAPI/git are fetched with the system `curl`/`git`, **outside the UniComm policy** | **built + tested** (`tests/grpc_gen.rs`); Postman/HAR best effort |
| MCP gateway (`unicomm mcp`) | UniComm | A | `--listen --tls` is hybrid PQ TLS; gateway-made upstream calls (gRPC, HTTP, OpenAPI, OAuth2 token) follow `--policy` and report `_meta.keyExchange`; `--stdio` has no transport crypto; servers aggregated by `--mcp-config` use toolnexus's own client, **not covered by `--policy`** | **built + tested** (`tests/mcp.rs`: `pq_tls_listener_negotiates_x25519mlkem768`, `upstream_policy_is_enforced_and_reported`, `upstream_key_exchange_is_in_the_audit_log`, `tls_upstream_mtls`); ADR-0024 |
| `unicomm check` (TLS, HTTP/3, gRPC, WSS probes) and readiness score | UniComm | n/a (it measures) | reports what the peer offers; score and level are in ADR-0026 | **built + tested** (`tests/check_score.rs`, `tests/check_grpc.rs`); `/api/badge` renderer and cache tested, not in a running server |
| SSH check (`ssh://host`) | UniComm | B | reads the unencrypted KEXINIT only (no key exchange); reports `mlkem768x25519-sha256` / `sntrup761x25519-sha512` | **built + tested** (`tests/check_ssh.rs`); SSH level 4 cannot be shown |
| Room / API tokens (JWT) | both | C/D | HMAC (HS256/512) when the verifier holds the secret; **ML-DSA-44/65 (RFC 9964)** or a hybrid Ed25519+ML-DSA for third-party verification | header only; mind the 4 KB cookie limit |
| ACME account keys | both | B | ECDSA (no PQ ACME yet) | low risk |
| Release artifacts (.so/.dll/.dylib, wheels, npm, crates) | both | D | dual signature: classical (Sigstore) + **ML-DSA-87 or SLH-DSA** detached | Go `embed` loader checks a pinned SHA-384 |
| OS code signing (Apple, Windows) | both | B | vendor-controlled | tracked |
| Browser WASM app-level crypto | both | A | pure-Rust `libcrux-ml-kem` (formally verified) or RustCrypto `ml-kem`/`ml-dsa`; aws-lc-rs does not target wasm32 | TLS itself is the browser's job |

Classes: **A** = PQ now through vetted libraries · **B** = bound by a peer or the ecosystem · **C** = symmetric or hash, already adequate · **D** = PQ signatures, in our control.

## 3. Layers
```mermaid
flowchart TB
  APP[App code / SDKs] --> POL[uni-tls: TLS policy hybrid default / pq-required / cnsa2 / classical]
  POL --> RUSTLS[rustls 0.23 + aws-lc-rs provider\nX25519MLKEM768, opt FIPS]
  RUSTLS --> TCP[HTTPS / WSS / gRPC h2 / tls:// raw]
  RUSTLS --> QUIC[quinn: HTTP/3, raw quic://, WebTransport]
  APP --> GSRV[gRPC server: simulate, CRUD, record/replay, HTTP backend, gRPC-Web, admin]
  GSRV --> POL
  APP --> MCPG[MCP gateway on toolnexus: stdio bridge, tokens, audit]
  MCPG --> POL
  APP --> CHK[unicomm check: probes, score, level, SSH KEXINIT]
  CHK --> RUSTLS
  APP --> CODEC[codec layer: UniComm.Wire.Message envelope,\nprotobuf, flatbuffers, json, msgpack, cbor, raw]
  CODEC --> TCP
  CODEC --> QUIC
  APP --> PLAIN[tcp / udp / unix / npipe / stdio: no crypto, always labelled plaintext]
  POL --> DTLS[DTLS backend for WebRTC\n(dimpl: needs ML-KEM)]
  APP --> UC[uni-crypto: tokens RFC 9964, HPKE hybrid envelope, HMAC URLs]
  UC --> PURE[libcrux / RustCrypto ml-kem, ml-dsa\n(also wasm32)]
  POL --> OBS[metrics: negotiated group, pq ratio]
```

Raw transports (`unicomm net`) sit beside the TLS legs, not under the policy: only `tls://` is encrypted. The codec layer is above the transport and does not change what is on the wire at the TLS level.

## 4. Handshake flows
- **Browser → UniComm HTTPS:** ClientHello carries an X25519MLKEM768 key share (1,184 B) plus an X25519 share. The server picks the hybrid and returns a ciphertext (1,088 B) with its ECDSA cert. An old client offering only X25519 gets X25519 under `hybrid` (reported as not post-quantum) and is rejected with `PQ_REQUIRED` under `pq-required` / `cnsa2` (ADR-0020). TLS 1.3 transcript binding prevents a downgrade.
- **Go SDK → native:** both ends are rustls through the FFI, so both negotiate the hybrid group under the default `hybrid` policy; set `pq-required` to forbid fallback.
- **WebRTC:** signaling uses PQ TLS. Media DTLS is PQ only if both sides do DTLS 1.3 with the hybrid. The SFU logs the negotiated group per peer.

## 5. Config schema (proposed)
```toml
[tls.pq]
policy = "hybrid"                 # default; "pq-required" | "cnsa2" | "classical" (ADR-0020), per listener
# hybrid groups: X25519MLKEM768, X25519, secp256r1, secp384r1; pq-required: X25519MLKEM768; cnsa2: MLKEM1024
# groups = ["MLKEM1024"]          # CNSA 2.0 profile, internal links only
fips = false                      # aws-lc-rs FIPS provider
warn_on_classical = true          # log + metric when a peer negotiates non-PQ

[tls.certificates]
public = "acme"                   # ECDSA P-384 until MTC (ADR-0015)
private_pq = "ml-dsa-65"          # private CA chain offered to PQ-capable native peers

```
Rules: `require` fails closed with `TlsFailure{reason=KeyExchangePolicy}`. `off` must be set explicitly. Nothing downgrades silently.

## 6. Observability
- `unicom_tls_handshakes_total{group, pq="true|false", outcome}`. The `group` label is bounded to the configured list.
- `uni_pq_policy_rejections_total{surface}`
- Grafana panel: PQ share of handshakes per listener, the Cloudflare-style adoption number.
- `tls status` prints the negotiated group. `doctor` warns when the PQ share is below 100% on `require` links, or when the provider is ring.

## 7. Cost (from the standards; measure ours in M0)
| Item | Bytes |
|---|---|
| X25519MLKEM768 client share / server share | 1,216 / 1,120 |
| ML-KEM-768 enc key / ciphertext | 1,184 / 1,088 |
| ML-DSA-44 / 65 / 87 signature | 2,420 / 3,309 / 4,627 |
| ML-DSA-44 / 65 / 87 public key | 1,312 / 1,952 / 2,592 |
| SLH-DSA-128s signature | 7,856 |
| Ed25519 signature | 64 |
ML-KEM is fast in CPU terms. The cost is bytes. An ML-DSA chain of two certs plus the handshake signature adds about 10–17 KB, which exceeds TCP initcwnd (about 14.6 KB) and the QUIC 3× anti-amplification budget. That extra RTT is why public endpoints wait for MTC.

## 8. Developer tooling (ADR-0025, ADR-0024, ADR-0026)
Three groups of commands sit on top of the transports above. They are conveniences for people building and testing services; the PQ rule is unchanged: every connection they make or accept runs the UniComm policy and reports the negotiated group.

- **`unicomm grpc pull | init | info | example | collection | verify | call --all`**: get a schema from what exists, scaffold a project, print a ready request, save calls, assert on a running fake, smoke-call every unary method.
- **`unicomm grpc serve`**: one config file drives a simulator (generated data, match/sequence, latency, errors, chaos), a REST backend (`google.api.http` or `--map`), in-memory CRUD tables, and record/replay; admin API, gRPC-Web and CORS on the same listener.
- **`unicomm mcp serve | list | call | config`**: the same schemas exposed as MCP tools with credentials the model never sees.
- **`unicomm check`**: readiness score, level, CI gate, badge, SSH.

```mermaid
flowchart LR
  subgraph SRC[Sources]
    R[gRPC server reflection]
    O[OpenAPI 3 / Swagger 2 JSON+YAML]
    P[.proto / .desc / git dir]
    J[JSON samples, Postman, HAR]
  end
  R --> PULL[unicomm grpc pull]
  O --> PULL
  P --> PULL
  J --> PULL
  PULL --> CFG[(unicomm-grpc.json + .proto + .desc)]
  CFG --> SERVE{unicomm grpc serve}
  SERVE --> SIM[simulate: generated data, match, sequence, latency, errors, chaos]
  SERVE --> HB[http backend: google.api.http, --map]
  SERVE --> CRUD[crud tables: --crud, --state-file]
  SERVE --> REC[record / replay: --record, --replay]
  SIM --> ADM[admin API: /methods /calls /config /connections /tables /verify /reset /reload]
  HB --> ADM
  CRUD --> ADM
  REC --> ADM
  CFG --> CALL[grpc call / call --all / collection / example / info]
  ADM --> VER[grpc verify]
  CFG --> MCP[unicomm mcp serve: tools for Claude, Cursor, VS Code]
  SERVE -. target .-> CALL
  SERVE -. target .-> MCP
  HOST[any host] --> CHECK[unicomm check: score, level, badge, SSH]
```

What is not covered is in ADR-0025 and ADR-0026 (compression, bidi record/replay, hot reload of `desc`/`listen`/`policy`/`backend`, OpenAPI to proto limits, SSH level 4, calibration of the score weights).
