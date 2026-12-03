# Research log: 2026-12-03 (chrome-agent, public pages)

| Finding | Source | Confidence |
|---|---|---|
| rustls 0.23.47: X25519MLKEM768 only with aws-lc-rs; `prefer-post-quantum` makes it top priority; pure MLKEM768 off by default; AES-256 preferred for its PQ margin | docs.rs rustls manual _05_defaults | primary |
| aws-lc-rs FIPS 140-3 cert #4816; rustls `fips` feature | docs.rs rustls _06_fips | primary |
| Majority of human traffic to Cloudflare is PQ (Oct 2025) | blog.cloudflare.com/pq-2025 | primary |
| OpenSSH: PQ default since 9.0; mlkem768x25519 default in 10.0; warning in 10.1 | openssh.com/pq.html | primary |
| NIST IR 8547 finalized 27 Oct 2026; tied to EO 14412 and OMB M-26-15 | csrc.nist.gov | primary |
| RFC 9964, ML-DSA for JOSE/COSE, May 2026 | datatracker.ietf.org | primary |
| dimpl (str0m DTLS): DTLS 1.2 + 1.3; key exchange P-256/P-384/X25519 only; SRTP AES-256-GCM export | github.com/algesten/dimpl | primary |
| Go crypto/tls latest is go1.27.4 | pkg.go.dev | primary |
| Let's Encrypt: MTC staging late 2026, prod 2027; no standalone ML-DSA EE planned | search summary of the LE post (3 Jun 2026); the post page did not render | **secondary, re-read** |
| Chrome MTC program (Feb 2026); Cloudflare PQ CA Q1 2027 | search summary | secondary |
| Chrome PQ DTLS in WebRTC: policy from Chrome 140, rollout in Chrome 151; BoringSSL default DTLS 1.3 in early 2026 | search AI overview | **unverified, M0 task** |
| Caddy 2.10+ defaults to x25519mlkem768 | search + Caddy docs snippet | secondary/primary |
| CNSA 2.0 dates; EU roadmap 2026/2030/2035; EU Quantum Act proposed 25 Nov 2026 | search summaries | secondary |

Open checks: rustls-webpki ML-DSA verification; rcgen ML-DSA generation; whether quinn's Initial packet sizing works with the hybrid share; Rust SSH crate mlkem768x25519 support; which Safari version enables the hybrid.
