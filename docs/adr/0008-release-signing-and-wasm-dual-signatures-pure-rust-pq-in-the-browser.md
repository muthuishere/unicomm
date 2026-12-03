# ADR-0008: Release signing and WASM: dual signatures, pure-Rust PQ in the browser

Status: Proposed · Date: 2026-12-03 · Algorithm fixed to ML-DSA-87 by ADR-0019

## Context
Release keys are long-lived, so a forged native library is a supply-chain compromise. aws-lc-rs does not build for wasm32-unknown-unknown.

## Decision
Every native asset gets a classical (Sigstore) signature plus a detached ML-DSA-87 or SLH-DSA-SHA2-128s signature. The Go embed loader checks a pinned SHA-384. Browser builds use libcrux-ml-kem (formally verified) or RustCrypto ml-kem/ml-dsa only for app-level crypto; browser TLS is left to the browser.

## Consequences
Signing tooling must be added to CI. WASM bundle size goes up a little.
