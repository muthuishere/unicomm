# ADR-0009: MVP scope: PQ in the UniComm Secure-web slice first

Status: Accepted (owner, 2026-12-03): **Phase 1 = UniComm Secure Web with post-quantum, always on** · Date: 2026-12-03 · Amended by ADR-0020 (PQ hybrid on by default; strict PQ selectable)

## Context
The first MVP is the UniComm secure web milestone (M2/N2). Like Chrome and Cloudflare, ship key exchange first and measure adoption.

## Decision
MVP = ADR-0001, ADR-0003 and ADR-0004 on HTTPS/WSS/HTTP3, plus the metrics, `tls status`/`doctor` output and conformance tests (PQ↔PQ, PQ↔classical, require-rejects-classical, HRR avoidance, QUIC two-packet ClientHello, curl/Chrome/Firefox/Go interop). Benchmark hybrid vs classical full and resumed handshakes. Everything else follows the roadmap: tokens M3, private PQ CA M2+, release dual-signing M8.

## Consequences
The demo shows `X25519MLKEM768` negotiated with Chrome and with the Go no-cgo client.
