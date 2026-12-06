# US government post-quantum guidance, mapped to UniComm

Researched 2026-12-03 with chrome-agent. **P** = confirmed on the primary .gov page. **S** = detail from secondary summaries; re-read the primary before quoting it in a contract or audit.

## 1. The documents
| Document | Issuer, date | What it says (relevant parts) | Src |
|---|---|---|---|
| FIPS 203 / 204 / 205 | NIST, Aug 2024 | ML-KEM, ML-DSA, SLH-DSA: the approved PQ algorithms | P |
| SP 800-227 *Recommendations for KEMs* | NIST, final 18 Sep 2025 | How to use KEMs (including hybrid/combiner guidance) | P |
| SP 800-208 | NIST | LMS / XMSS stateful hash-based signatures (firmware/software signing) | P |
| **NIST IR 8547** *Transition to PQC Standards* | NIST, final **27 Oct 2026** | Quantum-vulnerable public-key crypto (RSA, ECDH, ECDSA, EdDSA) is **deprecated after 2030** (use only with formally accepted risk) and **disallowed after 2035**. The final version removed the draft's longer grace period for stronger keys. Hybrid schemes such as X25519MLKEM768 are permitted. AES-128/256 continue | P (doc, dates) / S (diff vs draft) |
| NSM-10 | White House, May 2022 | Mitigate as much quantum risk as feasible by 2035 | S |
| OMB M-23-02 | OMB, Nov 2022 | Agencies inventory quantum-vulnerable cryptography every year | P (exists) |
| **EO 14412** *Securing the Nation Against Advanced Cryptographic Attacks* | White House, **22 Jun 2026** | Moves federal deadlines earlier: PQ **key establishment by 31 Dec 2030** and PQ **signatures by 31 Dec 2031** on sensitive systems, everything else by 2035. Each agency names a PQC migration lead. NIST runs a migration pilot. The FAR Council writes **contractor PQC rules by end of 2030** | P (exists, date) / S (deadlines) |
| **OMB M-26-15** *Execution of the Migration to PQC* | OMB, **24 Jun 2026** | Migration plans due 22 Oct 2026. **TLS 1.3 across federal systems by 2 Jan 2030**. PQ key establishment on HVAs, high-impact systems and sensitive systems by 31 Dec 2030; PQ signatures by 31 Dec 2031. Requires a cryptographic inventory and a **CBOM**, crypto-agility, and hybrid where appropriate. NSS excluded (they follow NSA) | P (exists, date) / S (contents) |
| CISA *Product Categories for Technologies That Use PQC Standards* (EO 14306) | CISA, 23 Jan 2026 | **Web browsers, web servers, PaaS/IaaS, messaging and disk encryption are "widely available"**, so buy only PQC-capable products. Networking, IAM, PKI and HSMs are still transitioning. Key establishment is usually ahead of signatures | P |
| CNSA 2.0 + FAQ (Oct 2026 update), CNSSP 15 | NSA, 13 Oct 2026 | NSS: **ML-KEM-1024 only**, ML-DSA-87, LMS/XMSS for firmware, AES-256, SHA-384/512. **X25519MLKEM768 is not CNSA 2.0 compliant**: X25519 is not a CNSA algorithm and ML-KEM-768 is category 3, not 5. Hybrid is not required. New NSS acquisitions must comply from 1 Jan 2027; web/cloud must use CNSA 2.0 exclusively by 2033 | P (FAQ exists) / S (details) |
| **NSA CSA *Immediate Actions to Push Toward Post-Quantum*** (PP-26-4956, v1.0) | NSA, **1 Dec 2026** | Six ordered actions (mapped in §2a): (1) inventory crypto, flagging anything not in CNSA 2.0/1.0 (DSA, curves other than P-384/P-521, EdDSA, old DH groups); (2) TLS 1.3 with PQC, hybrid per **RFC 10024**, remove weaker EC/DH options; (3) PQC CAs and roots, base size RSA-3072 or P-384; (4) reissue certificates, re-sign software/firmware, remove old trust anchors; (5) update products, then "exclusively use the approved cryptography profile. Do not leave non-PQC defaults in place"; (6) isolate non-upgradable systems and deploy live detection of weak crypto. Appendix: CNSA 2.0 and CNSA 1.0 tables | P (full text read) |
| NSA press release *NSA Advises Immediate Transition to PQC to Protect National Security Systems* | NSA, 2 Dec 2026 | NSS owners prioritise CNSA 2.0; inventory, including firmware validation; quantum-resistant firmware signatures and roots of trust; CNSA 2.0 in acquisitions; crypto agility; track and report progress | S (nsa.gov returned 403 to our fetch; from the brief and secondary summaries) |
| Joint statement from ONCD, NSA and CISA on recent advances in cryptographic and AI capabilities | ONCD, NSA, CISA, 2 Dec 2026 | Frontier "SI" (super-intelligence) AI models disclosed discoveries affecting some cryptography in use; assessed as **not an immediate and widespread threat**; points to EO 14412 and says to accelerate upgrades | S (nsa.gov 403; quoted via words.filippo.io) |
| Filippo Valsorda, *NSA advisory* reading (independent, not government) | words.filippo.io, 2 Dec 2026 | Reads the exclusions as a hint that 256-bit curves (P-256, X25519, Ed25519) may be weakened by a classical attack; RSA not named. Hybrid ML-KEM keeps key exchange safe; authentication needs RSA-3072/P-384 or ML-DSA now | P (blog read); the interpretation is his, not NSA's |
| RFC 10024 *PQ/T Hybrid Key Agreement for TLS 1.3* | IETF, Aug 2026 (Proposed Standard) | Defines X25519MLKEM768 (0x11EC, recommended), SecP256r1MLKEM768 (0x11EB) and SecP384r1MLKEM1024 (0x11ED). No pure MLKEM1024 | P |
| draft-becker-cnsa2-tls-profile-06 | Independent Submission, 30 Oct 2026 (not IETF-endorsed) | CNSA 2.0 TLS 1.3: **MLKEM1024 (0x0202) only**, TLS_AES_256_GCM_SHA384 only, **ML-DSA-87** (0x0906) for CertificateVerify and certificates; nothing else accepted | P |
| FIPS 206 (FN-DSA / Falcon) | NIST | **Not yet published** (expected late 2026–2027) | S |
| HQC (FIPS 207, backup KEM) | NIST | Selected Mar 2025; draft not yet published; final expected 2027 | S |

## 2a. NSA CSA PP-26-4956, requirement by requirement

"MVP 0.2" means the item is in `mvp/` source and was checked on 2026-12-03. "Planned" means it is designed in an ADR but not yet in source.

| # | NSA requirement | UniComm feature | ADR | Status |
|---|---|---|---|---|
| 1 | Inventory crypto use; record algorithms; flag non-CNSA (curves other than P-384/521, EdDSA, DSA, old DH) | `unicomm cbom`: CycloneDX CBOM of the provider, profile, groups and suites per listener, and every cert (algorithm, size, expiry, owner), with HIGH/MEDIUM/LOW findings against CNSA 2.0 | 0018, 0013 | **implemented in MVP 0.2** (in source 2026-12-03): `unicomm cbom [--json] [--scan] [--dir]`, exit 4 on HIGH |
| 2 | TLS 1.3 with PQC; hybrid per RFC 10024 | TLS 1.3; X25519MLKEM768 (RFC 10024 0x11EC) offered first by the default `hybrid` policy on HTTPS/WSS/HTTP/3; `pq-required` per endpoint refuses classical peers | 0020, 0001 | **implemented** (branch configurable-policy, 2026-12-03): :8443 hybrid, :8446 pq-required, :8445 cnsa2; `task check` passes |
| 2 | Remove weaker EC and deprecated DH options | `pq-required` offers no X25519/P-256 on its own; `cnsa2` drops X25519 entirely (MLKEM1024 only). The default `hybrid` policy still offers classical groups for interop, so endpoints in scope for this action must set `pq-required` or `cnsa2`. `classical` is explicit opt-in (demo :8444) | 0020, 0016 | default: **implemented in MVP 0.2**; cnsa2: **partial in MVP 0.2** (in source 2026-12-03): `unicomm server --profile cnsa2` serves :8445 with MLKEM1024 and TLS13_AES_256_GCM_SHA384 and an ML-DSA-87 leaf. The chain is not yet CNSA 2.0, because the root is P-384 |
| 2 | TLS servers **and load balancers** | the mandatory L4/L7 load balancer terminates or passes TLS 1.3 with the same profile; mTLS gateway to replica | 0011, 0010 | **planned (still to build)** |
| 3 | PQC CA and roots; base size RSA-3072 or P-384 | local CA root ECDSA **P-384/SHA-384**; ML-DSA-87 root under cnsa2 | 0015 | `unicomm server` CA and leaf: **implemented in MVP 0.2** (in source 2026-12-03) (`PKCS_ECDSA_P384_SHA384`). `unicomm cert setup` / `cert issue` / `cert rotate`: **implemented in MVP 0.2** (P-384/SHA-384, verified 2026-12-03); ML-DSA root: planned |
| 4 | Reissue certs on deprecated algorithms; remove old anchors; track owners | `unicomm cert issue` issues P-384 leaves; `cbom` rates non-CNSA certs (for example P-256, Ed25519, RSA below 3072) as HIGH/MEDIUM findings for reissue; `unicomm cert remove` removes old anchors | 0015, 0018, 0012 | P-384 leaves: `unicomm server` CA and leaf: **implemented in MVP 0.2** (in source 2026-12-03) (`PKCS_ECDSA_P384_SHA384`). `unicomm cert setup` / `cert issue` / `cert rotate`: **implemented in MVP 0.2** (P-384, verified 2026-12-03); weak-cert flagging: **implemented in MVP 0.2** (in source 2026-12-03): `unicomm cbom [--json] [--scan] [--dir]`, exit 4 on HIGH |
| 4 | Re-sign software, firmware and update packages | **ML-DSA-87** detached signatures on every release artefact (`unicomm sign` / `verify`), plus ECDSA P-384 during the transition | 0019, 0008 | **implemented in MVP 0.2** (in source 2026-12-03): `unicomm sign keygen / sign / verify`; release-pipeline wiring planned |
| 5 | Exclusively use the approved profile; no non-PQC defaults | Achieved **per endpoint** by setting `policy` to `pq-required` or `cnsa2` (listener, client or request). The library default `hybrid` is PQ-first but allows classical fallback for interop and reports `post_quantum` on every result, so it alone does not meet "exclusively". `classical` is explicit opt-in only | 0020, 0017 | v1: **implemented in MVP 0.2**; ABI v2: **implemented in MVP 0.2** (in source 2026-12-03): `uni_request_json` / `uni_version_json` in `src/ffi.rs` and `include/unicomm.h`; all five bindings use them |
| 6 | Live detection of residual weak crypto | per-handshake log line (group, suite, pq) and Prometheus `/metrics` (`unicomm_handshakes_total{group,cipher,proto}`, `unicomm_handshake_refused_total{reason}`) | 0018 | log: **implemented in MVP 0.2** (`[warn]` line on a non-PQ handshake); /metrics: **implemented in MVP 0.2** (in source 2026-12-03): `GET /metrics` with `unicomm_handshakes_total{group,cipher,proto}` and `unicomm_handshake_refused_total{reason}`, plus one JSON log line per handshake |
| 6 | Isolate non-upgradable systems | classical peers cannot connect at all (fail closed). Legacy systems go behind a gateway that we run | 0014, 0011 | by design |

### CNSA 2.0 appendix (Table I), row by row
| CNSA 2.0 algorithm | UniComm | Status |
|---|---|---|
| AES-256 | `cnsa2`: TLS_AES_256_GCM_SHA384 only; default prefers AES-256-GCM | default: rustls defaults; cnsa2: **partial in MVP 0.2** (in source 2026-12-03): `unicomm server --profile cnsa2` serves :8445 with MLKEM1024 and TLS13_AES_256_GCM_SHA384 and an ML-DSA-87 leaf. The chain is not yet CNSA 2.0, because the root is P-384 |
| ML-KEM-1024 | `cnsa2`: MLKEM1024 only (aws-lc-rs `kx_group::MLKEM1024`) | **partial in MVP 0.2** (in source 2026-12-03): `unicomm server --profile cnsa2` serves :8445 with MLKEM1024 and TLS13_AES_256_GCM_SHA384 and an ML-DSA-87 leaf. The chain is not yet CNSA 2.0, because the root is P-384 |
| ML-DSA-87 | cnsa2 leaf (rcgen `PKCS_ML_DSA_87`) under a P-384 root; release signing | cnsa2 leaf: **implemented in MVP 0.2** (in source 2026-12-03) (chain not yet CNSA 2.0); ML-DSA-87 root: planned; release signing: **implemented in MVP 0.2** (in source 2026-12-03): `unicomm sign keygen / sign / verify`; release-pipeline wiring planned |
| SHA-384/512 | SHA-384 HKDF (cnsa2 suite); P-384/SHA-384 certs; SHA-512 digest for release signing | follows the items above |
| LMS/XMSS (firmware) | later option for firmware-style targets | planned |
| SHA-3 (hardware internal only) | not applicable | n/a |

Default `X25519MLKEM768` is **not** CNSA 2.0 (X25519 is not a CNSA curve, ML-KEM-768 is category 3). Its security comes from ML-KEM. For NSS, use `cnsa2`.

## 2. What this means for us
| Requirement | Our design | Status |
|---|---|---|
| TLS 1.3 (M-26-15, NSA) | TLS 1.3 only, all listeners | **meets** (MVP) |
| PQ key establishment (EO 14412, IR 8547) | `hybrid` (default) offers X25519MLKEM768 first; `pq-required` refuses classical peers (ADR-0020) | **meets** with `pq-required`; `hybrid` meets it for every peer that supports ML-KEM and reports the rest |
| Hybrid permitted (IR 8547, M-26-15) | hybrid by default | **meets** |
| CNSA 2.0 for NSS: ML-KEM-1024 only, ML-DSA-87, AES-256, SHA-384 | `cnsa2` profile: MLKEM1024 only, TLS_AES_256_GCM_SHA384, ML-DSA-87 leaf (ADR-0016) | **partial in MVP 0.2**: the KEM, suite and leaf are done (:8445, `--profile cnsa2`). The root is still P-384, so the chain is not yet CNSA 2.0 |
| FIPS 140-3 validated module | aws-lc-rs FIPS provider (cert #4816) behind a `fips` feature (ADR-0003) | designed, not built |
| PQ signatures by 31 Dec 2031 on sensitive systems | private CA ML-DSA chain (ADR-0005), RFC 9964 tokens, ML-DSA/SLH-DSA release signing (ADR-0008); public WebPKI waits for MTC | designed; WebPKI depends on the ecosystem |
| Cryptographic inventory / CBOM (M-23-02, M-26-15) | `unicomm cbom` (CycloneDX 1.6 CBOM, ADR-0018) and `unicomm doctor` | **implemented in MVP 0.2** |
| Buy PQC-capable web servers/browsers (CISA) | our server is PQC-capable by default | **meets** |
| No quantum-vulnerable algorithms after 2035 | classical-only listeners exist only behind `--demo-insecure`; ECDSA leaf certs are the remaining dependency (until MTC / ML-DSA) | track |
| Firmware/software signing: LMS/XMSS (CNSA) or ML-DSA/SLH-DSA | ADR-0008 dual signing; add LMS as a CNSA option | track |

## 3. Policies
| Policy | Key exchange | Certificates | Ciphers | For |
|---|---|---|---|---|
| `hybrid` (default; alias `default`) | X25519MLKEM768 first, then X25519, secp256r1, secp384r1; classical fallback reported (ADR-0020) | ECDSA P-384 (private CA and public where the CA allows; ADR-0015), optional ML-DSA-65 (private) | TLS 1.3 AES-256-GCM / ChaCha20 / AES-128-GCM | commercial, browsers, federal civilian |
| `pq-required` (or `require_pq: true`) | X25519MLKEM768 (or MLKEM1024) only; classical peers fail with `PQ_REQUIRED` | same as `hybrid` | same as `hybrid` | endpoints that must meet PP-26-4956 action 5 ("exclusively the approved profile") |
| `classical` | X25519, secp256r1, secp384r1 only; explicit opt-in, never PQ | same | same | legacy interop, benchmarking |
| `fips` | same, via the aws-lc-rs FIPS module | same | FIPS-approved only | FedRAMP / federal procurement |
| `cnsa2` | **MLKEM1024 only** (ADR-0016; the CNSA 2.0 TLS draft allows no hybrid) | ML-DSA-87 private chain where the stack allows it, otherwise P-384/SHA-384 (CNSA 1.0 interim) | TLS_AES_256_GCM_SHA384 only | national security systems, defence contractors |

Browsers do not offer MLKEM1024 today, so `cnsa2` is for native↔native and internal links. Public browser endpoints use `hybrid` or `pq-required`.

## 4. Primary sources
- EO 14412: https://www.whitehouse.gov/presidential-actions/2026/06/securing-the-nation-against-advanced-cryptographic-attacks/ (title and date confirmed through whitehouse.gov search results; exact URL path to verify)
- OMB M-26-15: https://www.whitehouse.gov/omb/information-resources/guidance/memoranda/ (listed as "M-26-15 Execution of the Migration to Post-Quantum Cryptography (June 24, 2026)")
- OMB M-23-02: https://www.whitehouse.gov/wp-content/uploads/2022/11/M-23-02-M-Memo-on-Migrating-to-Post-Quantum-Cryptography.pdf
- NIST IR 8547: https://csrc.nist.gov/pubs/ir/8547/final
- NIST SP 800-227: https://csrc.nist.gov/pubs/sp/800/227/final
- CISA product categories: https://www.cisa.gov/resources-tools/resources/product-categories-technologies-use-post-quantum-cryptography-standards
- NSA CNSA Suite / FAQ: https://www.nsa.gov/Cybersecurity/Post-Quantum-Cybersecurity-Resources/
- NSA CSA PP-26-4956 *Immediate Actions to Push Toward Post-Quantum* (1 Dec 2026): https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
- NSA press release (2 Dec 2026): https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
- ONCD/NSA/CISA joint statement (2 Dec 2026): https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/
- Filippo Valsorda's reading: https://words.filippo.io/nsa-advisory/
- RFC 10024: https://datatracker.ietf.org/doc/rfc10024/ · CNSA 2.0 TLS profile draft: https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/
- ASD ACSC / CISA / NSA, *Post-quantum questions to ask your vendors* (2026): https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors
