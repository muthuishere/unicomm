# Release-readiness issues

Filed on GitHub (muthuishere/unicomm) as [#1](https://github.com/muthuishere/unicomm/issues/1) to [#8](https://github.com/muthuishere/unicomm/issues/8), numbered as below. The issues are the live tracker; this page is the readable summary, last reconciled 2026-12-05.

Priority: P0 = blocks any release, P1 = blocks GA, P2 = after GA. Issues #2, #4 and #5 also carry the `owner-decision` label.

## 1. [P0] Baseline commit + build/test automation (#1)
Accept: repo under version control with .gitignore excluding target/, certs/ and keys; secret scan clean; `task check` builds and runs server matrix (22 cases), bindings (30 checks) and cbom; CI runs it on macOS + Linux.
Status 2026-12-05: baseline is public on GitHub; `task check` passes locally. PR #12 adds a local gate, no hosted CI (kernel rule: no GitHub Actions in a public repo), that runs `mvp/ci/check.sh` (also `task check-core`): cargo build, clippy, test, go vet/test, the 22-case server matrix, the Go binding demo and the cbom scan. It was green on ubuntu, macos and windows when run once as a hosted workflow before that was removed. Not in CI yet: the Python, TypeScript, C# and Java binding suites (run locally with `task check`). Caveats: the crate has no Rust unit tests and the Go modules have no `_test.go` files, so the matrix and demos are the real coverage; `cargo fmt --check` fails (code never rustfmt'd; advisory in CI until one coordinated reformat); clippy has 6 non-blocking warnings. Fixed on the way: `client` exited 0 even when a matrix case printed FAIL, so `task check` could never fail on the matrix.

## 2. [P0] Windows build (#2)
Accept: unicomm, pqcurl, pq-mvp, unicomm_core.dll build for x86_64-pc-windows-msvc; client matrix + bindings pass on Windows.
Status 2026-12-05: the build works, no code change was needed to compile. Cross-built from macOS with `cargo xwin build --release --target x86_64-pc-windows-msvc` (unicomm.exe, pqcurl.exe, pq-mvp.exe, client.exe, unicomm_core.dll exporting the uni_* C ABI), and `GOOS=windows` builds of the Go binding, its demo and unicerts (amd64; unicerts also arm64). Those cross-built files were not run (no Windows machine here). Run for real on a GitHub-hosted windows-latest runner (PR #12): native build, clippy, go vet/test, the 22-case server matrix (22 of 22 pass), the Go binding demo (all pass, one SKIP: no echo route) and the cbom scan. Still unverified on Windows: Python, TypeScript, C# and Java bindings, unicerts trust-store install/remove (needs admin), install.ps1/install.cmd, browser behaviour. The old blocker (no MSVC linker on the owner's Windows node) no longer matters for CI or cross-builds.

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
