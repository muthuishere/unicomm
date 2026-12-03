# References

## Standards
- FIPS 203 ML-KEM: https://csrc.nist.gov/pubs/fips/203/final
- FIPS 204 ML-DSA: https://csrc.nist.gov/pubs/fips/204/final
- FIPS 205 SLH-DSA: https://csrc.nist.gov/pubs/fips/205/final
- NIST IR 8547 (final, 27 Oct 2026), transition to PQC: https://csrc.nist.gov/pubs/ir/8547/final
- RFC 10024, PQ/T hybrid key agreement for TLS 1.3 (Aug 2026; was draft-ietf-tls-ecdhe-mlkem): X25519MLKEM768 0x11EC, SecP256r1MLKEM768 0x11EB, SecP384r1MLKEM1024 0x11ED: https://datatracker.ietf.org/doc/rfc10024/
- draft-becker-cnsa2-tls-profile (-06, 30 Oct 2026, Independent Submission): CNSA 2.0 TLS 1.3 = MLKEM1024 only, TLS_AES_256_GCM_SHA384, ML-DSA-87: https://datatracker.ietf.org/doc/draft-becker-cnsa2-tls-profile/
- ML-KEM for TLS 1.3: https://datatracker.ietf.org/doc/draft-ietf-tls-mlkem/
- RFC 9964, ML-DSA for JOSE/COSE (May 2026): https://www.rfc-editor.org/rfc/rfc9964
- RFC 9147 DTLS 1.3 · RFC 9605 SFrame · RFC 9420 MLS · RFC 9180 HPKE · RFC 7714 SRTP AES-GCM · RFC 9001 QUIC-TLS
- X-Wing hybrid KEM: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
- NSA CNSA 2.0 (ML-KEM-1024, ML-DSA-87; web/cloud exclusive by 2033)
- EU coordinated PQC roadmap (June 2025): start by end of 2026, high-risk by 2030, medium-risk by 2035: https://digital-strategy.ec.europa.eu/en/policies/post-quantum-cryptography

## US government (see ../compliance/us-government-guidance.md)
- EO 14412, Securing the Nation Against Advanced Cryptographic Attacks (22 Jun 2026)
- OMB M-26-15, Execution of the Migration to PQC (24 Jun 2026) · OMB M-23-02 (Nov 2022) · NSM-10 (May 2022)
- NIST SP 800-227 (KEM recommendations, Sep 2025) · SP 800-208 (LMS/XMSS)
- CISA, Product Categories for Technologies That Use PQC Standards (23 Jan 2026)
- NSA CNSA 2.0 FAQ (Oct 2026 update), CNSSP 15 (Mar 2025)
- NSA CSA PP-26-4956, *Immediate Actions to Push Toward Post-Quantum* (1 Dec 2026): https://media.defense.gov/2026/Dec/01/2004039413/-1/-1/0/CSA_Immediate_Actions_Push_Toward_PQC.PDF
- NSA press release, *NSA Advises Immediate Transition to Post-Quantum Cryptography to Protect National Security Systems* (2 Dec 2026): https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662430/nsa-advises-immediate-transition-to-post-quantum-cryptography-to-protect-nation/
- Joint statement from ONCD, NSA and CISA on recent advances in cryptographic and AI capabilities (2 Dec 2026): https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/
- ASD ACSC, CISA, NSA, *Post-quantum questions to ask your vendors* (2026): https://www.cyber.gov.au/publication/post-quantum-questions-to-ask-your-vendors
- CISA/NSA/NIST, *Quantum-Readiness: Migration to PQC* (inventory tools, 2023): https://www.cisa.gov/resources-tools/resources/quantum-readiness-migration-post-quantum-cryptography
- Filippo Valsorda, reading of the NSA advisory (2 Dec 2026; independent analysis): https://words.filippo.io/nsa-advisory/

## Ecosystem
- Cloudflare, State of the post-quantum Internet 2025: https://blog.cloudflare.com/pq-2025/
- OpenSSH PQ: https://www.openssh.com/pq.html
- Let's Encrypt, A Post-Quantum Future (3 Jun 2026): https://letsencrypt.org/2026/06/03/post-quantum-future
- Google, Merkle Tree Certificates program (27 Feb 2026): Google Online Security Blog
- Chrome enterprise policy WebRtcPostQuantumKeyAgreement: https://chromeenterprise.google/policies/
- Caddy tls directive (x25519mlkem768 default): https://caddyserver.com/docs/caddyfile/directives/tls
- Go crypto/tls: https://pkg.go.dev/crypto/tls

## Implementation
- rustls defaults (X25519MLKEM768, prefer-post-quantum): https://docs.rs/rustls/latest/rustls/manual/_05_defaults/
- rustls FIPS: https://docs.rs/rustls/latest/rustls/manual/_06_fips/
- aws-lc-rs: https://github.com/aws/aws-lc-rs
- quinn: https://github.com/quinn-rs/quinn
- str0m: https://github.com/algesten/str0m · dimpl (DTLS): https://github.com/algesten/dimpl
- libcrux ML-KEM (formally verified): https://github.com/cryspen/libcrux
- RustCrypto ml-kem / ml-dsa: https://github.com/RustCrypto/KEMs · https://github.com/RustCrypto/signatures
- OpenMLS: https://github.com/openmls/openmls
