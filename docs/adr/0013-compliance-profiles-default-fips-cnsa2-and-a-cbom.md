# ADR-0013: Compliance profiles (default, fips, cnsa2) and a CBOM

Status: Proposed · Date: 2026-12-03 · Detailed by ADR-0016 (cnsa2) and ADR-0018 (CBOM, live detection) · Amended by ADR-0020 (`default` profile is now the `hybrid` policy; PQ strictness is configurable)

## Context
US guidance (docs/compliance/us-government-guidance.md): NIST IR 8547 final (deprecate in 2030, disallow in 2035); EO 14412 and OMB M-26-15 (TLS 1.3 by 2030, PQ key establishment by 2030 and signatures by 2031, CBOM); NSA CNSA 2.0 (ML-KEM-1024 only; X25519MLKEM768 not compliant); CISA (buy only PQC-capable web servers).

## Decision
Add `[tls] profile = "default" | "fips" | "cnsa2"`. **default:** X25519MLKEM768 (unchanged). **fips:** the aws-lc-rs FIPS provider; startup fails if `ServerConfig::fips()` is false. **cnsa2:** offers only MLKEM1024 (no X25519), TLS_AES_256_GCM_SHA384 only, an ML-DSA-87 private chain, and LMS or ML-DSA-87 release signing. The profile can only make things stricter: PQ stays always on (ADR-0004). Add `unicomm cbom`, which emits a CycloneDX CBOM listing algorithms, groups, certificates (algorithm, size, expiry) and listeners, for the M-23-02/M-26-15 inventories.

## Consequences
cnsa2 does not work with browsers (no MLKEM1024 there). It is for native and internal links. The provider must expose MLKEM1024 (aws-lc-rs has it; verify the rustls kx_group availability).
