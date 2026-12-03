# ADR-0012: unicomm CLI: one binary for CA, certificates, trust and bundles on every OS

Status: Proposed · Date: 2026-12-03

## Context
Developers need trusted TLS (with PQ key exchange) locally and on any dev/staging/internal domain, on macOS, Linux and Windows, and need to move the same certificates to servers later (folder, S3). Per-OS shell scripts break across distros and Windows editions.

## Decision
Ship one Rust binary, `unicomm` (mkcert-style), plus thin installers (`install.sh`, `install.ps1`, `install.cmd`) that only install the binary (prebuilt download with sha256, or a cargo build).
- `ca init`: a per-dev or per-team local CA, name-constrained to path length 0, 10 years, key 0600.
- `cert issue <names…>`: any DNS names, wildcards or IPs; ≤397 days; serverAuth + clientAuth (also usable for mTLS); verified with webpki before writing.
- `trust install|uninstall|status`: macOS System keychain (sudo); Windows Root (machine store, falling back to the user store); Linux Debian/Ubuntu, RHEL/Fedora and Arch anchors (sudo); NSS (Chrome on Linux, Firefox) when NSS certutil exists. `--dry-run` prints every command.
- `bundle export|import` to a folder or `s3://` (through the aws CLI, SSE-AES256). Private keys are AES-256-GCM encrypted with a PBKDF2-SHA256 (600k) key from `UNICOMM_BUNDLE_PASSPHRASE`. The CA key is only included with `--include-ca-key`. Import refuses to overwrite a different CA.
- `doctor`.
Public internet domains do **not** use this CA. They use ACME (ADR-0005). The local CA is for dev, staging and internal service-to-service traffic.

## Consequences
Outside testers never install a root. Linux and Windows trust paths need CI verification (only macOS has been verified by hand). Later: ACME issuance in the same CLI, an ML-DSA private CA chain (ADR-0005), and a KMS/sec-backed passphrase.
