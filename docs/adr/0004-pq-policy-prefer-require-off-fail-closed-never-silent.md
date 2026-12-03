# ADR-0004: PQ policy: always on, prefer or require, fail closed, never silent

Status: Accepted (owner, 2026-12-03) · Date: 2026-12-03 · `prefer` superseded by ADR-0014; that amendment superseded by ADR-0020 (configurable policy, `hybrid` default)

## Context
OpenSSH 10.1 warns on non-PQ sessions. Owner decision: post-quantum is part of UniComm Secure Web in **Phase 1** with **no turning it down**.

## Decision
- Hybrid X25519MLKEM768 is always compiled in and always offered first. There is **no `off` value, no feature flag and no API** that removes it, and the ring provider is banned.
- `[tls.pq] key_exchange`: ~~`prefer` on public listeners~~ superseded 2026-12-03: `require` everywhere (see Amendment below).
- `doctor` reports any non-PQ handshake.

## Consequences
PQ is part of the security baseline, not a feature.

## Amendment 2026-12-03: post-quantum is mandatory (superseded by ADR-0020)

Owner decision: "post quantum is mandatory only then we will get traction". `prefer` is removed. Every UniComm listener and client runs `require`: X25519MLKEM768 only (ML-KEM-1024 under the cnsa2 profile). A classical-only peer fails the handshake (TLS handshake_failure / QUIC NoKxGroupsInCommon). There is no fallback and no switch.

Consequence: clients without hybrid ML-KEM (old browsers, OpenSSL < 3.5, old curl) cannot connect. That is accepted as the product position. Current Chrome, Edge, Firefox and Safari, Cloudflare, Go 1.24+, OpenSSL 3.5+ and rustls all negotiate it. The MVP enforces it: :8443 is require-only and `uni_request` refuses any mode but 0. The classical :8444 and plain :8088 ports exist only behind `--demo-insecure`, for comparison.
