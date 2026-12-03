---
name: unicerts
description: Create, import, move and trust local TLS certificates on macOS, Windows and Linux (OS store + Chrome/Edge/Safari/Firefox) with the unicerts CLI. Everything lives in ~/data/unicerts/<domain>/. Trigger on: set up local https, trust the dev CA, issue a cert for <domain>, import this cert/key, move certs to a server/CI/teammate, why does the browser say not private, remove the dev CA.
---

# unicerts: instructions for agents

`unicerts` is one Go binary, separate from the UniComm Rust library. Every command is non-interactive except the sudo/admin prompt of install/remove. Exit 0 means success; otherwise read stderr.
Run `unicerts agent` to print this file and `unicerts help` for the short usage.

## Where things are
- Home: `~/data/unicerts` (`UNICERTS_HOME` overrides it).
- `ca/ca.pem` and `ca/ca-key.pem` (0600) are the local CA. It is created on the first `add`.
- `<domain>/cert.pem` (the chain), `<domain>/key.pem` (0600) and `<domain>/ca.pem` hold one folder per issued or imported certificate.

## Most users need only three commands
- `unicerts setup [domain...]`: one step that creates the CA, generates a cert (default localhost, 127.0.0.1, ::1) and trusts it in the OS and every browser. When run inside the UniComm repo it also trusts the demo server CA.
- `unicerts remove [--purge]`: one step that untrusts everything unicerts trusted. `--purge` also deletes ~/data/unicerts.
- `unicerts status`: what is trusted, and which certs exist.
Both setup and remove change the trust store: ask the user first.

## Decide first (advanced)
| The user wants… | Do |
|---|---|
| a new certificate (built-in generator) | `unicerts generate <name|ip>...` (aliases: add, new). The CA is created on first use; `unicerts ca init` / `ca show` manage it explicitly |
| https on localhost | `unicerts generate localhost 127.0.0.1 ::1`, then ask the user before trust runs (see rule 1) |
| a cert for an internal or staging name | `unicerts add api.dev.example.com '*.dev.example.com' [--out DIR]` (it works only where the CA is trusted) |
| the browser to trust the UniComm demo server | `unicerts setup` (default CA: mvp/certs/ca.pem) or `unicerts trust path/ca.pem` |
| to use a cert they already have | `unicerts import --cert c.pem --key k.pem [--ca ca.pem [--trust]] [--name DOMAIN]` |
| to move certs to a server, CI or a teammate | `sec run UNICOMM_BUNDLE_PASSPHRASE -- unicerts bundle export <dir or s3://…> --encrypt`, then on the target `… unicerts bundle import <src> --out <dir> [--name DOMAIN]` |
| to know what exists | `unicerts list`, `unicerts status` |
| to undo trust | `unicerts untrust [ca.pem]` (one CA) or `unicerts remove` (everything) (matched by fingerprint; nothing else is touched) |
| a **public** internet domain | do NOT use unicerts. Use ACME (Let's Encrypt). Visitors must never be asked to install a root |

## Rules
1. **`setup`, `remove`, `trust` and `untrust` change the machine's trust store** (sudo, or UAC on Windows). Never run them without the user's explicit OK. `add` and `import --trust` call install when the CA isn't trusted yet, so ask before those too, or tell the user what will happen.
2. **Never print, cat, upload or paste `ca-key.pem` or `key.pem`.** Pass them by path.
3. **Bundles that leave the machine use `--encrypt`.** Get the passphrase from the secret store (`sec run UNICOMM_BUNDLE_PASSPHRASE -- …`). Never write it inline, in a file or in output. It must be at least 16 characters. Add `--include-ca-key` only for a shared team CA, and only when the user asks.
4. `--days` is at most 397, because browsers reject longer leaf lifetimes. Certificates are ECDSA P-384.
5. After install or remove the browser must be restarted.

## What setup/trust cover
- **OS store:** macOS System keychain, Windows Root, and the Linux anchors (Debian/Ubuntu `update-ca-certificates`, Fedora/RHEL `update-ca-trust`, Arch `trust`). Chrome, Edge and Safari use it.
- **NSS:** `~/.pki/nssdb` (Chrome/Chromium on Linux) and every Firefox profile, when `certutil` (libnss3-tools / nss-tools / nss) is installed.
- **Firefox on macOS and Windows:** `security.enterprise_roots.enabled` is set in each profile's user.js, so Firefox trusts the OS store. remove takes the line out again.
- **Not covered:** Java keystores, Node (use `NODE_EXTRA_CA_CERTS=~/data/unicerts/ca/ca.pem`), Python requests (`REQUESTS_CA_BUNDLE`) and Docker containers (copy ca.pem into the image's anchors). Tell the user when their stack is one of these.

## Verify your work
- After `add` or `import`: `unicerts list` shows the domain as `valid`.
- After `setup`: `unicerts status` says `trusted`, and the site opens in the browser without a warning once the browser has restarted.
- For a UniComm server: `pqcurl https://<host>:<port>/` prints `post_quantum=true` under the hybrid or pq-required policy.

## Troubleshooting
| Symptom | Cause, fix |
|---|---|
| browser "not private" | CA not trusted, or the browser hasn't restarted → `unicerts status`, `unicerts setup`, then restart |
| Firefox on Linux still warns | certutil is missing → install libnss3-tools (Debian/Ubuntu), nss-tools (Fedora) or nss (Arch), then re-run setup |
| `a different CA already exists` on bundle import | the target already has another CA → `UNICERTS_HOME=<other dir> unicerts bundle import …` |
| `wrong passphrase or corrupted bundle` | wrong UNICOMM_BUNDLE_PASSPHRASE |
| `that certificate is not a CA` | install was given a leaf; pass the ca.pem |
| Linux `unknown distro` | copy ca.pem into the distro's anchor dir and run its refresh command |
