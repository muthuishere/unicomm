# ADR-0003: rustls with the aws-lc-rs crypto provider (FIPS optional)

Status: Proposed · Date: 2026-12-03

## Context
rustls supports X25519MLKEM768 only with aws-lc-rs. ring has no ML-KEM. The `prefer-post-quantum` feature makes the hybrid the top priority. aws-lc-rs has a FIPS 140-3 module (cert #4816).

## Decision
uni-tls pins rustls 0.23.x + aws-lc-rs with prefer-post-quantum. quinn, tokio-rustls, h3-quinn, tonic and the ACME crates must all resolve to the same rustls/provider; cargo-deny bans ring as a TLS provider. A `fips` Cargo feature switches to default_fips_provider().

## Consequences
Native C/asm build. Validate Windows, musl and cross-compiles, wheel/npm build matrices, the SBOM and licenses (Apache-2.0/ISC). It does not target wasm32 (see ADR-0008).
