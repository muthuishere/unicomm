# How the ecosystem shipped post-quantum, and what we copy

Researched live on 2026-12-03 with chrome-agent (public pages). Sources are in `../references/research-log-2026-12-03.md`.

## Chrome / browsers
- **Key exchange first, hybrid only.** Chrome shipped Kyber as an experiment, then switched to the standardized **X25519MLKEM768** (codepoint 0x11EC), on by default from Chrome/Edge 131. It never shipped ML-KEM on its own. The hybrid stays secure if either half breaks.
- **Default on, with an enterprise policy to turn it off.** Large ClientHellos (about 1.2 KB more) broke some middleboxes. Google kept a policy switch for the transition instead of making PQ opt-in.
- **WebRTC follows TLS, but later.** PQ in WebRTC needs **DTLS 1.3**, because DTLS 1.2 has no hybrid groups. Chrome has a `WebRtcPostQuantumKeyAgreement` enterprise policy. BoringSSL moved its default maximum to DTLS 1.3 in early 2026. *The claim that it is on by default from Chrome 151 came only from a search summary. Verify it in M0 (see the research log).*
- **Authentication is deferred, not forced.** Chrome did not adopt ML-DSA X.509 chains, which add about 10 KB to every handshake. It announced the **Merkle Tree Certificates** program (Feb 2026) with Cloudflare, which cuts PQ authentication bytes by about 70%.

## Cloudflare
- Since Oct 2025, the majority of human-initiated traffic to Cloudflare uses PQ key agreement, because the servers turned it on and the browsers already had it. **The server side is the missing half. That is us.**

## OpenSSH
- PQ key exchange has been on by default since 9.0 (sntrup761x25519). **mlkem768x25519-sha256** has been the default since 10.0 (April 2025). From 10.1, OpenSSH warns when a session is not PQ. We copy that: a visible warning, not a silent downgrade.

## Go / Caddy
- Go 1.24+ `crypto/tls` and Caddy 2.10+ default to X25519MLKEM768, and Caddy advises leaving the curve defaults alone. So our container-behind-Caddy profile already gets PQ at the edge.

## Let's Encrypt
- No standalone ML-DSA end-entity certificates are planned. It is going with **MTCs: staging late 2026, production 2027**. Advice for 2026: enable hybrid key exchange now.

## rustls (our stack)
- X25519MLKEM768 is available **only with the aws-lc-rs provider**, not ring. The `prefer-post-quantum` feature makes it the top-priority group. Pure MLKEM768 exists but is not on by default. A FIPS provider is available (FIPS 140-3 cert #4816). rustls also prefers AES-256 for its post-quantum margin.

## What we copy into the MVP
1. Hybrid by default. Chrome/Cloudflare use `prefer` with classical fallback; UniComm does the same by default (`hybrid`, always reporting whether the session was PQ) and makes strict `pq-required` / `cnsa2` one setting away (ADR-0020).
2. A `require` policy that fails closed for native↔native links (our SDK on both ends).
3. Visible PQ status: a metric label, `tls status`, and a `doctor` warning, like OpenSSH 10.1.
4. No PQ signature chains on public endpoints. Track MTC. ML-DSA only where both ends are ours.
5. Send the hybrid key share first, so there is no HelloRetryRequest round trip.
