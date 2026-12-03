# ADR-0016: The `cnsa2` profile: ML-KEM-1024, AES-256-GCM-SHA384, ML-DSA-87

Status: Proposed · Date: 2026-12-03 · Refines: ADR-0013

## Context
CNSA 2.0 (CNSSP 15, March 2025; the CSA appendix, Table I) requires ML-KEM-1024, ML-DSA-87, AES-256 and SHA-384/512. LMS/XMSS are allowed for firmware and software signing. X25519MLKEM768 is **not** CNSA 2.0 compliant. draft-becker-cnsa2-tls-profile-06 (30 Oct 2026; Independent Submission, Informational) requires MLKEM1024 (0x0202) only in supported_groups/key_share, TLS_AES_256_GCM_SHA384 only, and ML-DSA-87 (0x0906) first in signature_algorithms and for certificates. It does not permit HashML-DSA. RFC 10024 also defines SecP384r1MLKEM1024 (0x11ED, "not recommended") for those who want a hybrid.

## Decision
`profile = "cnsa2"` (config, CLI `--profile cnsa2`, ABI v2 JSON `"profile":"cnsa2"`) means:
- key exchange: **MLKEM1024 only** (rustls `aws_lc_rs::kx_group::MLKEM1024`). There is no X25519 and no hybrid.
- cipher suite: **TLS13_AES_256_GCM_SHA384 only**.
- signatures: **ML-DSA-87** wherever the stack allows it. MVP 0.2 serves an ML-DSA-87 leaf (rcgen `PKCS_ML_DSA_87`) signed by the P-384 root, on :8445 when started with `pq-mvp --profile cnsa2`. The chain is therefore **not yet CNSA 2.0**: the draft requires ML-DSA-87 for certificates as well. An ML-DSA-87 root is the next step. Where an ML-DSA chain is not possible, cnsa2 falls back to P-384/SHA-384 (CNSA 1.0, the interim path the CSA allows) and says so in the CBOM.
- release artefacts: ML-DSA-87 (ADR-0019). LMS is a later option for firmware.
The profile can only make things stricter: it never re-enables a classical group.

## Consequences
Browsers do not offer MLKEM1024, so `cnsa2` is for native-to-native and internal links (SDK, agents, gateway to replica). Public browser endpoints stay on `default`. Both ends must select the same profile, or the handshake fails with `PQ_REQUIRED`.
