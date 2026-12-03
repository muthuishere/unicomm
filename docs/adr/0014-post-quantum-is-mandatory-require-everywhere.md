# ADR-0014: Post-quantum is mandatory: `require` everywhere

Status: Superseded by ADR-0020 (was Accepted, owner, 2026-12-03) · Date: 2026-12-03 · Supersedes: the `prefer` parts of ADR-0001 and ADR-0004

## Context
ADR-0001 offered X25519MLKEM768 "first" with a classical fallback, and ADR-0004 allowed `prefer` on public listeners. On 1 Dec 2026 the NSA CSA *Immediate Actions to Push Toward Post-Quantum* (PP-26-4956) told operators to configure products "to exclusively use the approved cryptography profile. Do not leave non-PQC defaults in place", and to remove weaker elliptic-curve options. The 2 Dec ONCD/NSA/CISA joint statement says frontier AI models found weaknesses in some cryptography in use (assessed as not an immediate, widespread threat). Filippo Valsorda reads the advisory as implying that 256-bit curves (P-256, X25519, Ed25519) may be weakened classically. Hybrid ML-KEM still protects key exchange even then. Owner decision: "post quantum is mandatory only then we will get traction".

## Decision
- Every UniComm listener and client (TLS 1.3 over TCP, QUIC/HTTP/3, WSS, gRPC-TLS, and the C ABI and all language bindings) uses `require`. Under `default` it offers and accepts **only X25519MLKEM768** (RFC 10024, code point 0x11EC). Under `cnsa2` it offers and accepts **only MLKEM1024** (ADR-0016).
- No `prefer`, no `off`, no feature flag, no environment variable and no API removes it. A classical-only peer fails the handshake: TLS `handshake_failure`, or QUIC `NoKxGroupsInCommon`. The error names the cause (`PQ_REQUIRED`, ADR-0017).
- The classical :8444 and plaintext :8088 ports exist only behind `--demo-insecure`, for side-by-side comparison. They are never a deployment mode.
- Media/RTC (WebRTC, DTLS-SRTP, SFrame/MLS) is a separate project and out of scope here. Its DTLS policy is not decided here.

## Consequences
Clients without hybrid ML-KEM cannot connect: OpenSSL older than 3.5, macOS LibreSSL curl, and old browsers. Current Chrome, Edge, Firefox, Safari 26, Go 1.24+, OpenSSL 3.5+, rustls and Cloudflare all negotiate it. That trade-off is the product position. Any remaining `prefer` text in older docs is history; this ADR wins.
