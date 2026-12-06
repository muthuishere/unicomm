# UniComm

**Status: PROTOTYPE.** Not production-ready, not audited, not certified.

UniComm is a general-purpose universal communication library and CLI (HTTPS, WSS, HTTP/3). Its TLS policy is configurable per client, per server listener and per request. The secure default, `hybrid`, offers the X25519MLKEM768 post-quantum key exchange first and still falls back to classical groups for old peers; every result reports `post_quantum` and `key_exchange`, so a classical session is never silent. Strict post-quantum is one setting away: `pq-required` refuses classical peers with `PQ_REQUIRED`, and `cnsa2` uses ML-KEM-1024 only. `classical` exists as an explicit opt-in for legacy interop and benchmarking. The goal is to close the harvest-now-decrypt-later gap on the server side, where most deployments still lag behind browsers, while using only vetted cryptography (rustls with the aws-lc-rs provider) and no custom crypto. One Rust core is exposed through a C ABI and thin bindings for Go, Python, TypeScript, C# and Java.

## What is verified

All of this runs locally with one command:

```sh
task check        # builds, starts the server, runs every suite below, stops the server; exit 0 = pass
task check-core   # the Rust + Go half only (what CI runs on macOS, Linux and Windows); no Python, Node, .NET or Java needed
```

- Server matrix: 22 cases (plain, classical and post-quantum over HTTPS, WSS and HTTP/3; classical clients refused on the pq-required port).
- Language bindings: 5 bindings (Go, Python, TypeScript, C#, Java), 30 checks, same API shape and error codes.
- CBOM: `unicomm cbom` produces a CycloneDX cryptographic bill of materials and scans a live endpoint.

## What is not verified

- No independent security audit.
- No performance benchmarks.
- No interoperability lab (only ad hoc checks against browsers, OpenSSL and Cloudflare).
- Windows: the Rust binaries, the C library and the Go parts build, and the server matrix, the Go binding demo and the cbom scan pass on a GitHub-hosted Windows runner. Not verified on Windows: the Python, TypeScript, C# and Java bindings, `unicerts` trust-store changes, and the install scripts.
- CI covers the Rust and Go parts only; the other four binding suites run locally with `task check`.
- The Rust crate and the Go modules have no unit tests; the matrix and the binding demos are the tests. `cargo fmt` is not applied and clippy still reports a few warnings.

**Not certified by any government.** The CNSA 2.0 profile (`cnsa2`) is an alignment target, not a certification. Nothing here is FIPS-validated as a product.

## Quick start

Requires Rust (stable). The full check also needs Go, Python 3, Node 24, .NET 10 and Java 22+.

```sh
cd mvp
cargo build --release
./target/release/unicomm server --demo-insecure          # :8443 hybrid, :8446 pq-required, :8445 cnsa2 (with --profile cnsa2), :8444 classical and :8088 plain demo ports
./target/release/unicomm curl https://localhost:8443/  # curl-like client; reports whether the session is post-quantum
./target/release/unicomm curl --http3 https://localhost:8443/
./bindings/test-all.sh                           # all five bindings against the running server
./target/unicerts setup                        # one step: trust local https in the OS and every browser (unicerts remove undoes it)
```

The server also prints a plain-HTTP local console, `http://localhost:211xx/` (127.0.0.1 only), where you can send any request with any policy through the library. On first run the server creates a local CA in `mvp/certs/` (never committed). See [mvp/README.md](mvp/README.md) for ports, the UI and the `unicomm` CLI.

## Examples

[examples/](examples/README.md): two sample apps you can run in under a minute. `pq-hello` shows hybrid, pq-required and classical policies against the demo server (including the `PQ_REQUIRED` refusal); `relay-demo` runs a shop behind NAT through the relay in one script.

## Docs

- [docs/post-quantum-tls.md](docs/post-quantum-tls.md): goals, architecture, algorithms, threat model, interop, status and roadmap
- [docs/README.md](docs/README.md): design docs and ADRs
- [mvp/bindings/README.md](mvp/bindings/README.md): the language bindings

## License

Apache License 2.0. See [LICENSE](LICENSE).

Article: [UniComm: post-quantum by default, your call per endpoint](docs/articles/unicomm-post-quantum-by-default.md)
