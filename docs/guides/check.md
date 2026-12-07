# unicomm check: readiness score, badge and SSH

`unicomm check <target>` reports what a server offers for post-quantum key exchange. A scan shows what the server offers on the paths it checked, not everything about your security. This page documents the score, the level, the CI gate, the badge and the SSH check.

```
unicomm check example.com                         # TLS: hybrid / pq-only / classical handshakes, certs, HSTS, QUIC, gRPC
unicomm check ssh://host                          # SSH: banner + KEXINIT only (port 22 default)
unicomm check host:2222 --ssh                     # same, explicit port
unicomm check example.com --json --min-score 80 --min-level 3
unicomm check example.com --badge pq.svg
```

## Score (0 to 100)

Every endpoint row has a weight. Informational rows have weight 0.

```
score = round( 100 * sum(weight * credit) / sum(weight) )   over rows that are not skipped
credit: pass = 1, warn = 0.5, fail = 0
```

- Rows that are skipped or informational (status `skip` or `info`: unknown, not applicable, or not yet meaningful) are **left out of the denominator**. Unknown is never a fail.
- If every weighted row was skipped there is no score (`score: null`), never a default number. Folder targets carry no score.
- The JSON report keeps the chain-based `score` object (`total`, `traffic`, `certificates`, `grade`) and adds a `readiness` object with `score`, `level`, `level_name` and `breakdown` (formula, points earned, points possible, each counted row with its weight and points, and the list of excluded rows), so any number can be recomputed by hand.

TLS row weights: `reachable` / `timeout` / `plain-transport` 10, `tls-version` 10, `kx-hybrid` 30, `kx-pq-required` 10, `classical-downgrade` 10, `cert-signature` / `cert-expiry` / `cert-trust` / `cert-key` / `hsts` 5 each, `http3` / `wss` / `grpc-kx` / `webtransport` 3 each. SSH rows: `ssh-reachable` 10, `ssh-kex-pq` 50, `ssh-kex-weak` 20, `ssh-hostkey` 10.

A classical certificate signature or a P-256 key is reported as informational (PQ certificates are not trusted by browsers yet), so it neither lowers the score nor counts toward level 4.

## Level (0 to 4)

| level | TLS endpoint | needs |
|---|---|---|
| 0 | not ready | handshake failed, plaintext, or TLS 1.3 not negotiated |
| 1 | TLS 1.3 only | TLS 1.3, but no post-quantum group was picked |
| 2 | hybrid PQ key exchange | `kx-hybrid` pass (X25519MLKEM768 negotiated) |
| 3 | PQ negotiated, no fallback hazards | level 2, a PQ-only client is accepted, no row failed (other than accepting classical clients), and HTTP/3, gRPC and WebSocket paths are not classical-only |
| 4 | PQ enforced, hygiene | level 3, plus classical-only clients are refused, certificate key is P-384/P-521, RSA 3072+ or ML-DSA, certificate trusted and not near expiry, HSTS present |

An unknown (skipped) row can never earn a level. Level 3 is the sensible target for a public site: level 4 needs the server to refuse clients without post-quantum support, so do not force it blindly on endpoints with old clients. A forgotten admin panel or API listener that is still classical-only is exactly what holds a site at level 2.

SSH levels: 0 no PQ key exchange with SHA-1 key exchange offered (or unreachable), 1 modern classical only, 2 PQ offered but not first, 3 PQ first and no SHA-1 key exchange. SSH has no level 4 because enforcement cannot be read from the unencrypted KEXINIT.

## CI gate

`--min-score N` and `--min-level N` make the command exit **4** (the same code as any FAIL row) when the score or level is lower. A target with no score cannot meet `--min-score`. Without the flags the exit code is unchanged: 4 on any FAIL, else 0. The reason is printed on stderr (`gate: ...`). `--json` prints the full report on stdout.

## Badge

- `unicomm check <target> --badge out.svg` writes an SVG: `post-quantum | level N · score S`.
- Public server: `GET /api/badge?target=HOST` returns the SVG, `GET /api/badge.json?target=HOST` returns the shields.io endpoint format (`schemaVersion`, `label`, `message`, `color`; errors carry `isError`).
  Markdown: `[![post-quantum](https://HOST_OF_THE_SERVER/api/badge?target=example.com)](https://HOST_OF_THE_SERVER/)`
- Same SSRF guard and the same per-IP limit as `/api/check` for a check run. Results are cached **10 minutes per target** in a bounded cache (512 entries); a cache hit costs nothing and skips the limiter, so embeds behind a few proxy IPs keep working. Failures return a grey badge with an error status and are not cached.

## SSH check

`unicomm check ssh://host[:port]` (or `host:port --ssh`) connects, sends its own SSH banner, reads the server banner and the first packet, which is the server's unencrypted SSH_MSG_KEXINIT (RFC 4253 section 7.1), and closes. No key exchange, no authentication. Reported: banner, key exchange algorithms, whether `mlkem768x25519-sha256` or `sntrup761x25519-sha512` is offered and first, host key algorithms, SHA-1 key exchange and legacy host keys, ciphers and MACs.

| row | pass | warn | fail |
|---|---|---|---|
| `ssh-kex-pq` | a PQ algorithm is first (markers like `ext-info-s` ignored) | PQ offered, not first | no PQ algorithm |
| `ssh-kex-weak` | no SHA-1 key exchange | SHA-1 key exchange offered | |
| `ssh-hostkey` | modern host key, no legacy | also offers ssh-rsa / ssh-dss | no modern host key |

Notes: SSH picks the algorithm by the **client's** preference order, so "first" shows what a client that offers PQ first will negotiate (OpenSSH 10.0 and later default to `mlkem768x25519-sha256`; 9.0 to 9.9 use `sntrup761x25519-sha512`). Host keys are classical today; PQ host keys are not standardized in SSH.

Parser limits: banner line 255 bytes, 8 KiB before the banner, packet length 12 to 35000 (RFC 4253 section 6.1) checked before any allocation, name-lists 16 KiB each, 5 s timeout, strict bounds on every length. Malformed or oversize packets become a failed `ssh-reachable` row, never a panic.

**Public endpoint restriction.** Through `/api/check` and `/api/badge` the SSRF guard applies (public IPs only, one resolve, connect to that IP) and ssh probes are limited to **port 22** (`SSH_PUBLIC_PORTS` in `mvp/src/check.rs`), so the server cannot be used as a generic TCP port scanner. The CLI has no such restriction (`--allow-private` rules for folders are unrelated).
