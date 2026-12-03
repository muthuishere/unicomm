# ADR-0007: Tokens, URLs and storage: HMAC where symmetric works, ML-DSA (RFC 9964) and hybrid HPKE where it does not

Status: Proposed · Date: 2026-12-03

## Context
HMAC-SHA-256 with 256-bit keys is quantum-adequate. ML-DSA signatures (2.4–4.6 KB) don't fit query strings and strain cookies. RFC 9964 (May 2026) standardizes ML-DSA for JOSE/COSE.

## Decision
Signed URLs: HMAC-SHA-256, 256-bit keys. Tokens verified by the issuer: HS256/HS512. Tokens verified by third parties: ML-DSA-44 (or a hybrid Ed25519+ML-DSA) JWS, carried in headers. Optional at-rest envelope encryption: AES-256-GCM data keys wrapped by HPKE with a hybrid KEM. All of this lives in `uni-crypto`, built on vetted crates only.

## Consequences
JWT validators accept the RFC 9964 alg identifiers, and key rotation supports mixed algorithms.
