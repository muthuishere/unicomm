# Classical vs hybrid vs MLKEM1024 handshake benchmarks (readiness issue #6)

Tool: `mvp/src/bin/pqbench.rs` (Rust). Raw numbers: `docs/benchmarks.json` (run 1). Everything below is from real runs on one macOS arm64 laptop over loopback. Read "What was and was not measured" before quoting any number.

## Reproduce

```sh
cd mvp
cargo build --release --bin pqbench
./target/release/pqbench --iters 1000 --warmup 100 --rounds 5 --bulk-mib 512 --out ../docs/benchmarks.json   # about 35 s; tables on stdout
./target/release/pqbench --iters 20 --warmup 5 --rounds 1 --bulk-mib 16                                       # smoke run, seconds
```

No servers or certs to set up: the tool creates a throwaway P-384 CA, leaf and ML-DSA-87 leaf in a temp dir, spawns its own server child process per measurement on an ephemeral port, and deletes everything afterwards.

## Method (what is held constant)

- Key exchange is the only variable for the three clean rows: client and server both offer exactly one group (X25519, X25519MLKEM768 or MLKEM1024), TLS 1.3 only, so there is no negotiation and no HelloRetryRequest. Same P-384 ECDSA leaf + CA chain for all three. Same cipher: server order picks TLS13_AES_256_GCM_SHA384 (read from the client on TCP; quinn does not expose it on QUIC, so there it is inferred from the identical provider and server order).
- Every handshake is a full handshake: client resumption disabled, server sends no tickets and keeps no session storage. Each sample is a fresh connection.
- CPU note: client CPU per handshake covers the whole client loop iteration (TCP connect, handshake, the 8-byte request and the read to EOF that orders the teardown), not only the handshake; it is the same loop for every row, so differences between rows are still the key exchange, but the absolute client number is larger than the handshake alone.
- Latency = client wall time of the TLS handshake (TCP: after TCP connect; QUIC: the whole `connect()`), one connection at a time. p50/p90/p99 are nearest-rank over all samples pooled across rounds (5 rounds x 1000, after 100 warm-up handshakes per config per round, configs interleaved within a round).
- Server runs as a separate process; client CPU and server CPU come from getrusage (user+sys) of the respective process, server CPU divided by the server's own count of completed handshakes (CPU used since it announced readiness, so startup is excluded).
- Bytes on the wire: TCP = TLS bytes the client wrote and read at the socket until the handshake finished (no TCP/IP headers, no TCP handshake). QUIC = quinn UDP payload bytes at handshake completion, including Initial padding to 1200 B and ACK datagrams.
- Extra row "cnsa2 as shipped" (TCP only) = MLKEM1024 + AES-256 only + ML-DSA-87 leaf (the real cnsa2 policy). It changes the certificate and the signature as well as the key exchange, so it is NOT a clean key-exchange comparison, and QUIC cannot run it (rustls QUIC needs AES-128-GCM negotiable).

## Results (run 1, verbatim tool output)

Run: 2026-12-05 17:10:26 | Darwin 25.4.0 arm64 | Apple M5 Pro (18 cores) | rustc 1.99.0 (b940084d7 2026-09-28) | git bb610c5 | 1000 handshakes per config per round, 5 rounds, 100 warm-up

### Handshake latency (client wall time of the TLS/QUIC handshake, loopback, full handshakes, ms; pooled over all rounds)

| Transport | Key exchange | n | p50 | p90 | p99 | mean | max | p50 per round (min..max) | Cipher |
|---|---|---|---|---|---|---|---|---|---|
| tcp | classical X25519 | 5000 | 0.369 | 0.388 | 0.416 | 0.372 | 7.678 | 0.354..0.378 | TLS13_AES_256_GCM_SHA384 |
| tcp | hybrid X25519MLKEM768 | 5000 | 0.399 | 0.417 | 0.442 | 0.402 | 12.275 | 0.391..0.401 | TLS13_AES_256_GCM_SHA384 |
| tcp | MLKEM1024 (P-384 cert) | 5000 | 0.378 | 0.403 | 0.432 | 0.382 | 9.385 | 0.374..0.381 | TLS13_AES_256_GCM_SHA384 |
| tcp | cnsa2 as shipped (MLKEM1024+ML-DSA-87) | 5000 | 0.336 | 0.403 | 0.486 | 0.347 | 3.631 | 0.326..0.358 | TLS13_AES_256_GCM_SHA384 |
| quic | classical X25519 | 5000 | 0.419 | 0.455 | 0.494 | 0.425 | 0.563 | 0.414..0.448 | not exposed by quinn (same provider and server order as TCP) |
| quic | hybrid X25519MLKEM768 | 5000 | 0.460 | 0.494 | 0.534 | 0.464 | 0.791 | 0.454..0.483 | not exposed by quinn (same provider and server order as TCP) |
| quic | MLKEM1024 (P-384 cert) | 5000 | 0.464 | 0.484 | 0.509 | 0.463 | 0.619 | 0.456..0.466 | not exposed by quinn (same provider and server order as TCP) |

### Bytes on the wire for one full handshake (client's view, bytes)

TCP: TLS record bytes the client wrote/read until the handshake finished (no TCP/IP headers, no TCP handshake). QUIC: UDP payload bytes (quinn stats) at handshake completion, including Initial padding to 1200 B. Server certificate chain = leaf + CA (2 certs) except the cnsa2 row (ML-DSA-87 leaf + CA).

| Transport | Key exchange | client->server | server->client | total | vs classical |
|---|---|---|---|---|---|
| tcp | classical X25519 | 324 | 1304 | 1628 | +0 |
| tcp | hybrid X25519MLKEM768 | 1508 | 2392 | 3900 | +2272 |
| tcp | MLKEM1024 (P-384 cert) | 1860 | 2840 | 4700 | +3072 |
| tcp | cnsa2 as shipped (MLKEM1024+ML-DSA-87) | 1822 | 9859 | 11681 | +10053 |
| quic | classical X25519 | 3864 | 1527 | 5391 | +0 |
| quic | hybrid X25519MLKEM768 | 5064 | 2664 | 7728 | +2337 |
| quic | MLKEM1024 (P-384 cert) | 5064 | 3246 | 8310 | +2919 |

### CPU per handshake (getrusage user+sys, microseconds; client = this process during the measured loop, server = the separate server process / its own handshake count)

| Transport | Key exchange | client us/hs | server us/hs | client+server | server handshakes counted (all rounds, incl. warm-up) |
|---|---|---|---|---|---|
| tcp | classical X25519 | 297 | 134 | 432 | 5500 |
| tcp | hybrid X25519MLKEM768 | 317 | 144 | 461 | 5500 |
| tcp | MLKEM1024 (P-384 cert) | 312 | 132 | 443 | 5500 |
| tcp | cnsa2 as shipped (MLKEM1024+ML-DSA-87) | 246 | 166 | 411 | 5500 |
| quic | classical X25519 | 313 | 232 | 546 | 5495 |
| quic | hybrid X25519MLKEM768 | 340 | 239 | 579 | 5496 |
| quic | MLKEM1024 (P-384 cert) | 337 | 237 | 574 | 5496 |

### Bulk throughput after the handshake (server -> client, 512 MiB per run, 3 runs, loopback, MiB/s)

The key exchange only affects the handshake; the record/packet layer is the same AES-256-GCM, so differences here are noise or transport, not kx.

| Transport | Key exchange | median | runs |
|---|---|---|---|
| tcp | classical X25519 | 4876 | 4619, 4876, 4895 |
| tcp | hybrid X25519MLKEM768 | 4769 | 4769, 4903, 4601 |
| tcp | MLKEM1024 (P-384 cert) | 4680 | 4598, 4684, 4680 |
| tcp | cnsa2 as shipped (MLKEM1024+ML-DSA-87) | 4653 | 4656, 4653, 4634 |
| quic | classical X25519 | 347 | 347, 351, 231 |
| quic | hybrid X25519MLKEM768 | 401 | 288, 401, 405 |
| quic | MLKEM1024 (P-384 cert) | 390 | 390, 401, 374 |



## Run 2 (same command, no bulk), to show repeatability

Latency p50 / p99 in ms, run 1 then run 2:

| Transport | Key exchange | run 1 p50 / p99 | run 2 p50 / p99 |
|---|---|---|---|
| tcp | classical X25519 | 0.369 / 0.416 | 0.373 / 0.404 |
| tcp | hybrid X25519MLKEM768 | 0.399 / 0.442 | 0.401 / 0.442 |
| tcp | MLKEM1024 (P-384 cert) | 0.378 / 0.432 | 0.378 / 0.413 |
| tcp | cnsa2 as shipped | 0.336 / 0.486 | 0.328 / 0.476 |
| quic | classical X25519 | 0.419 / 0.494 | 0.414 / 0.464 |
| quic | hybrid X25519MLKEM768 | 0.460 / 0.534 | 0.457 / 0.514 |
| quic | MLKEM1024 (P-384 cert) | 0.464 / 0.509 | 0.467 / 0.499 |

CPU per handshake in run 2 (client / server, us): tcp classical 321 / 135, hybrid 334 / 145, MLKEM1024 308 / 131, cnsa2 246 / 165; quic classical 311 / 230, hybrid 339 / 239, MLKEM1024 336 / 239. Bytes in run 2 (median per row): client->server identical to run 1 on every row; server->client differs by 1 to 4 bytes (for example classical TCP 1305 vs 1304 B, hybrid QUIC 2666 vs 2664 B), which is the variable length of DER-encoded ECDSA signatures and ACK timing; every delta vs classical is within 5 B of run 1. The full run-2 output is not reproduced here; it is one command away.

## What the numbers say (derived from the tables above)

Handshake cost on loopback, hybrid X25519MLKEM768 vs classical X25519:

| | TCP | QUIC |
|---|---|---|
| p50 latency | +30 us (0.369 to 0.399 ms, +8%) | +41 us (0.419 to 0.460 ms, +10%) |
| p99 latency | +26 us (0.416 to 0.442 ms) | +40 us (0.494 to 0.534 ms) |
| client + server CPU | +29 us (432 to 461 us per handshake) | +33 us (546 to 579 us) |
| bytes on the wire | +2272 B (1628 to 3900, 2.4x): +1184 B client->server (ML-KEM-768 encapsulation key) and +1088 B server->client (ciphertext) | +2337 B (5391 to 7728): the ClientHello no longer fits one Initial, so the client sends one more padded 1200 B datagram |

MLKEM1024 alone (P-384 cert) vs classical: TCP p50 +9 us, +3072 B (+1536 B each way, exactly the 1568 B encapsulation key and ciphertext minus the 32 B X25519 share); QUIC p50 +45 us, +2919 B. MLKEM1024 alone is not slower than the hybrid on TCP; a likely reason is that the hybrid also pays the X25519 half, but that was not isolated.

The per-round p50 ranges in the latency table do not overlap between classical and hybrid on either transport, so the gap is real on this machine even though it is only tens of microseconds. The bytes are exact and deterministic on TCP.

cnsa2 as shipped sends about +10 KB (11681 B total on TCP): the MLKEM1024 share/ciphertext (+3072 B) plus the ML-DSA-87 public key in the leaf certificate and the ML-DSA-87 CertificateVerify signature, which are several kilobytes each. Its p50 latency here is lower than the P-384 rows. That is measured, not explained: a plausible cause is that ML-DSA-87 verification is cheaper than the P-384 ECDSA verifications it replaces in this aws-lc build (client CPU is lower: 246 vs 297 us), while the server pays more to sign (166 vs 134 us); this was not isolated. Do not read it as "post-quantum is faster".

Bulk throughput after the handshake is the same AES-256-GCM record layer for every key exchange. TCP loopback medians sit in a 4653 to 4876 MiB/s band (within about 5%); QUIC medians 347 to 401 MiB/s with single-run dips (231, 288) that coincide with other processes on the machine. Key exchange does not change throughput. QUIC is roughly 12x slower than TCP here; a likely reason is that quinn runs packet protection and UDP I/O in user space without GSO on macOS, but that cause was not isolated.

## What was and was not measured

Measured: handshake latency (p50/p90/p99/mean/max), handshake bytes on the wire, client and server CPU per handshake, and bulk download throughput, for X25519, X25519MLKEM768 and MLKEM1024, on TCP (TLS 1.3, rustls + aws-lc-rs) and QUIC (quinn), plus the cnsa2 policy on TCP. One machine: Apple M5 Pro, 18 cores, AC power, macOS (Darwin 25.4.0), rustc 1.99.0, built --release, commit bb610c5 plus the pqbench commit.

Not measured, and not claimed:
- Any real network: no RTT, loss, jitter, MTU or bandwidth limit. Loopback hides the main real-world cost of the extra ~2.3 KB: whether the larger flights add a round trip. From the byte counts the hybrid server flight (2.4 KB) is well inside a 10-segment initial TCP window and inside the 3x QUIC anti-amplification limit, so no extra round trip is expected, but that is an inference from the byte counts, not a measurement.
- Linux and Windows. Issue #6 asks for macOS, Linux and Windows; only macOS arm64 was run.
- Concurrency and server saturation: all handshakes are sequential, one connection at a time. No handshakes-per-second ceiling, no memory or per-connection state, no behaviour under load.
- Other stacks: no OpenSSL, Go or BoringSSL numbers, no browsers.
- Variants: TLS 1.2, resumption and 0-RTT, HelloRetryRequest cost (every row negotiates a single group on the first flight), other certificate or signature algorithms, mTLS, HTTP/3 request framing (raw QUIC streams were used), cnsa2 over QUIC (not possible).
- p99.9 and beyond (5000 samples per row); max values (3 to 51 ms) are scheduler noise from other processes and are not a property of the protocols.
- Controlled conditions: the machine was not idle. The load average was about 4 to 5 (other sessions running builds and agents) during both runs, macOS cannot pin cores, and CPU frequency was not fixed. The repeat run agrees to within a few microseconds at p50, which is the only evidence of stability offered.
