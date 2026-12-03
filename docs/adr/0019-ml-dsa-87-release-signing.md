# ADR-0019: ML-DSA-87 release signing

Status: Proposed · Date: 2026-12-03 · Refines: ADR-0008

## Context
NSA CSA PP-26-4956 action 4 says to "re-sign software, firmware, and update packages using the new algorithms". CNSA 2.0 allows ML-DSA-87 for software and firmware signing (and LMS/XMSS). ADR-0008 planned dual signatures. aws-lc-rs ships ML-DSA-44/65/87 signing, which rustls's aws-lc-rs `sign.rs` uses.

## Decision
- `unicomm sign keygen | pubkey | sign <file> | verify <file>` (exact flags: see `unicomm sign --help`) produce and check detached **ML-DSA-87** signatures (aws-lc-rs `ML_DSA_87_SIGNING`, pure ML-DSA). The signed message is `"unicomm-sign-v1\0" || SHA-512(file)`: domain-separated, and it streams large files. The signature file is `<file>.sig`, whose first line is `unicomm-sig v1 ML-DSA-87`.
- Every release artefact (CLI binaries, `libunicomm_core` cdylib, binding packages) ships with a `.sig` (ML-DSA-87). During the transition it also ships an ECDSA P-384 signature, so that older verifiers keep working.
- The signing private key (`$UNICOMM_HOME/signing/mldsa87.key`, PKCS#8, 0600) never leaves its store; move it into `sec` or an HSM for CI. It is never printed or logged. The public key is published with the release and pinned in the installers.
- LMS (SP 800-208) is a later option for firmware-style targets.

## Consequences
Signatures are about 4.6 KB and public keys about 2.6 KB, which is fine for release files. Installers must verify the ML-DSA-87 signature before they install. The CLI signing and verification are in MVP 0.2. Release-pipeline signing and the installer check are planned.
