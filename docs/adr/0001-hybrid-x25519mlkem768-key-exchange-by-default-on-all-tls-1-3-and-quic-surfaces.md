# ADR-0001: Hybrid X25519MLKEM768 key exchange by default on all TLS 1.3 and QUIC surfaces

Status: Proposed · Date: 2026-12-03 · Amended by ADR-0014 (no classical fallback; itself superseded by ADR-0020, which restores this ADR's hybrid-first default as policy `hybrid`) and ADR-0016 (cnsa2: MLKEM1024 only)

## Context
Harvest-now-decrypt-later is live today. Chrome/Edge (131+), Firefox, Go 1.24+, Caddy 2.10+ and OpenSSL 3.5 already offer X25519MLKEM768. Cloudflare reports most human traffic is PQ. Servers are the missing half.

## Decision
Every UniComm TLS 1.3 and QUIC listener and client (HTTPS, WSS, gRPC-TLS, HTTP/3, raw QUIC, WebTransport, OTLP/Prometheus TLS) offers X25519MLKEM768 first, then X25519 and secp256r1. Hybrid only; pure ML-KEM is limited to an opt-in CNSA profile. Policy `require`: PQ is mandatory (amended 2026-12-03; superseded by ADR-0020: policy `hybrid` is the default, `pq-required` is opt-in).

## Consequences
ClientHello grows by about 1.2 KB, which affects middleboxes and puts the QUIC ClientHello across two Initial packets, so test it. CPU cost is negligible. It needs the aws-lc-rs provider (ADR-0003).
