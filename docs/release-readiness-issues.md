# Release-readiness issues (drafts — not yet filed: no GitHub remote exists)

Priority: P0 = blocks any release, P1 = blocks GA, P2 = after GA.

## 1. [P0] Baseline commit + build/test automation
Accept: repo under version control with .gitignore excluding target/, certs/ and keys; secret scan clean; `task check` builds and runs server matrix (14), bindings (30) and cbom; CI runs it on macOS + Linux.
Status: local baseline committed 2026-12-03 (branch main), Taskfile added. CI pending a remote.

## 2. [P0] Windows build
Accept: unicomm, pqcurl, pq-mvp, unicomm_core.dll build for x86_64-pc-windows-msvc; client matrix + bindings pass on Windows.
Blocker: Windows node lacks the MSVC C++ linker (needs admin). Option: cross-build from macOS with cargo-xwin (no admin). Owner decision.

## 3. [P0] TLS interop + downgrade prevention
Accept: handshake matrix vs Chrome, Firefox, Safari, curl/OpenSSL 3.5+, Go 1.24+, Cloudflare; classical-only, TLS 1.2 and HRR-downgrade attempts refused with PQ_REQUIRED/TLS_HANDSHAKE; results recorded.
Known gap: HTTP/3 cipher not observable (quinn); cnsa2 over HTTP/3 unsupported (rustls requires AES-128 for QUIC).
Status: partly done 2026-12-05 (macOS arm64). Matrix vs curl 8.23/OpenSSL 4.1.1, OpenSSL 3.6.5, Apple curl (LibreSSL), Go crypto/tls, rustls/quinn, hand-built ClientHellos and Cloudflare; classical-only, TLS 1.2 and HRR downgrade attempts refused on pq-required/cnsa2. Results: docs/interop-matrix.md. NOT done: Chrome/Firefox/Safari (manual steps listed there), Cloudflare connecting to our server (needs a tunnel), Linux/Windows.

## 4. [P1] Load balancer compatibility (ADR-0011)
Accept: TLS 1.3 + X25519MLKEM768 end to end through the LB (terminate-and-reencrypt and passthrough), mTLS to backends, WSS and HTTP/3 verified.
Question: own Rust LB vs Envoy/HAProxy/Caddy with OpenSSL 3.5.

## 5. [P0] Release signing key selection
Accept: owner-approved ML-DSA-87 release key held in an HSM/sec; public key pinned in install.sh/install.ps1; rotation + revocation documented. Owner decision only.

## 6. [P1] Classical vs hybrid performance benchmarks
Accept: reproducible handshake latency, throughput, bytes-on-wire and CPU for X25519 vs X25519MLKEM768 vs MLKEM1024 over TCP and QUIC, with p50/p99, on macOS/Linux/Windows.
Status: partly done 2026-12-05: macOS arm64 only, loopback only, sequential handshakes. Tool mvp/src/bin/pqbench.rs, results and exact command in docs/benchmarks.md. NOT done: Linux, Windows, real-network RTT/loss, concurrency/saturation.

## 7. [P1] Independent security audit
Accept: external firm reviews core TLS config, FFI boundary, CLI trust/bundle handling and signing; findings tracked. Self-review/agent review is NOT a substitute and is labelled as such.

## 8. [P1] SDK packaging + publishing
Accept: per-OS native libs bundled; Go module, PyPI wheel, npm package, NuGet, Maven artifacts build in CI; publish only after owner approval.
