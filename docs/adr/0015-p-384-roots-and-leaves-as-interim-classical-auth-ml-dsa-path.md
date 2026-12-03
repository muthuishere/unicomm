# ADR-0015: P-384 roots and leaves as interim classical authentication, with an ML-DSA path

Status: Proposed · Date: 2026-12-03 · Amends: ADR-0005

## Context
The hybrid key exchange (ADR-0014) protects confidentiality. Authentication still rests on the certificate signature. NSA CSA PP-26-4956 action 3 says to "verify the use of RSA 3K or P-384 as the base size for roots". Action 1 flags "elliptic curves other than P-384 or P-521". Action 4 says to reissue certificates that rely on deprecated algorithms. CNSA 1.0 allows ECDSA P-384 with SHA-384. Valsorda's reading is that 256-bit ECC should not be trusted for new authentication, and that RSA-3072/P-384, or ML-DSA, is the stopgap. ADR-0005 chose ECDSA P-256. Public WebPKI still has no ML-DSA, and Merkle Tree Certificates arrive in 2027.

## Decision
- The local/private CA root and all leaves issued by `unicomm` and by the MVP server use **ECDSA P-384 with SHA-384** (rcgen `PKCS_ECDSA_P384_SHA384`). P-256 is no longer issued.
- For ACME/public certificates, request P-384 keys where the CA supports them (Let's Encrypt issues ECDSA P-384 chains). Never P-256 for new issuance.
- **ML-DSA path:** under `cnsa2`, the private CA issues an ML-DSA-87 root and leaves. Elsewhere it may issue ML-DSA-65, served only to peers that advertise ML-DSA in `signature_algorithms`. Status 2026-12-03: pq-mvp already issues an ML-DSA-87 leaf (rcgen `PKCS_ML_DSA_87`) under the P-384 root for its cnsa2 listener. The ML-DSA-87 root and the ML-DSA-65 dual chain are planned.
- `unicomm cbom` (ADR-0018) rates existing non-CNSA certificates (for example P-256 or Ed25519) as findings against CNSA 2.0, and they must be reissued.

## Consequences
Certificates and signatures are slightly larger, and verification is a little slower. Both are negligible next to the ML-KEM key share. Teams that hold P-256 bundles must run `cert issue` again. Status 2026-12-03: the pq-mvp server already issues P-384. The `unicomm` CLI (`ca init`, `cert issue`) still generates P-256, and switching it is open work.
