# ADR-0020: Configurable TLS policy; hybrid default

Status: Accepted (owner, 2026-12-03) · Date: 2026-12-03 · Supersedes: ADR-0014; the 2026-12-03 amendment of ADR-0004

## Context
ADR-0014 made post-quantum mandatory everywhere: X25519MLKEM768 only, no fallback, no switch. Owner correction (2026-12-03): UniComm is a general-purpose universal communication library, not a PQ-only product. A library that refuses every peer without ML-KEM cannot talk to old clients, legacy servers or most of the installed base, and cannot be benchmarked against classical TLS. The post-quantum work stays the secure default and the strict modes stay available, but the policy must be chosen by the operator per endpoint. No custom cryptography: rustls with the aws-lc-rs provider only (ADR-0003).

## Decision
The TLS policy is configurable **per client, per server listener and per request**. Wire names:

| Policy | Groups offered / accepted | Other constraints | Use |
|---|---|---|---|
| `hybrid` (**default**) | X25519MLKEM768 first, then X25519, secp256r1, secp384r1 | TLS 1.3 preferred (1.3 only for QUIC) | Secure default with interop: old peers fall back to a classical group |
| `pq-required` | X25519MLKEM768 (or MLKEM1024) only | TLS 1.3 | No downgrade; classical peers fail closed with `PQ_REQUIRED` |
| `cnsa2` | MLKEM1024 only | TLS13_AES_256_GCM_SHA384 only; P-384 / ML-DSA-87 signatures; TCP only | CNSA 2.0 alignment for National Security Systems (ADR-0016) |
| `classical` | X25519, secp256r1, secp384r1 only | explicit opt-in | Legacy interop and benchmarking |

- **Never silent.** Every result reports `policy`, `post_quantum` (true/false) and `key_exchange`. Classical sessions under `hybrid` are logged and counted in metrics (ADR-0018).
- **ABI v2 JSON** (ADR-0017): new request key `"policy"`. `"profile":"default"` is accepted as an alias of `hybrid` for back-compat, and `"require_pq": true` is sugar for `pq-required`. The response gains `"policy"`. `uni_version_json` lists the policies and the default, `hybrid`.
- **Demo ports** (`pq-mvp`): 8443 `hybrid`, 8446 `pq-required`, 8445 `cnsa2`, 8444 `classical` demo, 8088 plaintext demo.

## Consequences
- `hybrid` interoperates with old clients, but those sessions are **not** post-quantum. They are visible in every response, log and metric, never hidden.
- `pq-required` and `cnsa2` give no downgrade path, at the cost of refusing old clients. Endpoints that must follow the NSA advisory PP-26-4956 ("exclusively use the approved cryptography profile") set one of them.
- `cnsa2` stays TCP only (rustls QUIC needs TLS_AES_128_GCM_SHA256).
- `classical` is never a default and is labelled as non-PQ wherever it appears.
- ADR-0014 and the ADR-0004 amendment are kept as history and marked superseded.
