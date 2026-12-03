# ADR-0005: Certificates: ECDSA for WebPKI until MTC; ML-DSA in the private CA

Status: Proposed · Date: 2026-12-03 · P-256 superseded by ADR-0015 (P-384 roots and leaves; ML-DSA path)

## Context
ML-DSA chains add about 10–17 KB per handshake, which breaks initcwnd and QUIC amplification limits. Let's Encrypt plans Merkle Tree Certificates (staging late 2026, prod 2027), not standalone ML-DSA. Chrome's MTC program started in Feb 2026.

## Decision
ACME stays ECDSA P-256. The local/private CA can also issue an ML-DSA-65 chain, served only to peers that advertise ML-DSA in signature_algorithms; browsers get the ECDSA chain. Revisit when the CA and browsers support MTC. The root CA key should be ML-DSA-87 or SLH-DSA because it is long-lived.

## Consequences
The cert resolver chooses a chain per handshake. Validate that the rustls/webpki ML-DSA verification and rcgen generation paths exist; if not, that is an M0 blocker for the private-PQ chain only.
