# UniComm

**Status: PROTOTYPE.** Not production-ready, not audited, not certified.

UniComm is a networking library and CLI whose TLS is post-quantum only. Every HTTPS, WSS and HTTP/3 connection uses a hybrid ML-KEM key exchange (X25519MLKEM768 by default, ML-KEM-1024 in the `cnsa2` profile), and peers that cannot do post-quantum are refused instead of silently downgraded. The goal is to close the harvest-now-decrypt-later gap on the server side, where most deployments still lag behind browsers, while using only vetted cryptography (rustls with the aws-lc-rs provider) and no custom crypto. One Rust core is exposed through a C ABI and thin bindings for Go, Python, TypeScript, C# and Java.

## What is verified

All of this runs locally with one command:

```sh
task check   # builds, starts the server, runs every suite below, stops the server; exit 0 = pass
```

- Server matrix: 14 cases (plain, classical and post-quantum over HTTPS, WSS and HTTP/3; classical clients refused on the PQ port).
- Language bindings: 5 bindings (Go, Python, TypeScript, C#, Java), 30 checks, same API shape and error codes.
- CBOM: `unicomm cbom` produces a CycloneDX cryptographic bill of materials and scans a live endpoint.

## What is not verified

- No independent security audit.
- No performance benchmarks.
- No interoperability lab (only ad hoc checks against browsers, OpenSSL and Cloudflare).
- The Windows build does not work yet.

**Not certified by any government.** The CNSA 2.0 profile (`cnsa2`) is an alignment target, not a certification. Nothing here is FIPS-validated as a product.

## Quick start

Requires Rust (stable). The full check also needs Go, Python 3, Node 24, .NET 10 and Java 22+.

```sh
cd mvp
cargo build --release
./target/release/pq-mvp --demo-insecure          # PQ on :8443; demo classical/plain ports for comparison
./target/release/pqcurl https://localhost:8443/  # curl-like client, post-quantum required
./target/release/pqcurl --http3 https://localhost:8443/
./bindings/test-all.sh                           # all five bindings against the running server
```

On first run the server creates a local CA in `mvp/certs/` (never committed). See [mvp/README.md](mvp/README.md) for ports, the UI and the `unicomm` CLI.

## Docs

- [docs/post-quantum-tls.md](docs/post-quantum-tls.md): goals, architecture, algorithms, threat model, interop, status and roadmap
- [docs/articles/why-unicomm-is-post-quantum-only.md](docs/articles/why-unicomm-is-post-quantum-only.md): why there is no classical fallback
- [docs/README.md](docs/README.md): design docs and ADRs
- [mvp/bindings/README.md](mvp/bindings/README.md): the language bindings

## License

Apache License 2.0. See [LICENSE](LICENSE).
