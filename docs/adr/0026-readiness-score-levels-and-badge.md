# ADR-0026: Readiness score, levels, CI gate, badge and SSH check

Status: Proposed (2026-12-07) · Date: 2026-12-07

## Context
`unicomm check` printed a list of pass, warn and fail rows. People want one number for a dashboard, a CI gate and a README badge, and a check for the other common protocol that already ships a hybrid post-quantum key exchange: SSH. A single number can mislead, so the formula and exclusions are written down and the JSON carries the working. ADR-0002 still holds: a scan shows what the server offers on the paths it checked, not everything about its security. Code: `mvp/src/check.rs`; guide [check.md](../guides/check.md); tests `tests/check_score.rs`, `tests/check_ssh.rs`, `tests/check_grpc.rs`.

## Decision
1. **Score** = round(100 * sum(weight * credit) / sum(weight)) over rows that are not skipped. Credit: pass 1, warn 0.5, fail 0. Skipped and informational rows leave the denominator; unknown is never a fail. If nothing weighted was scored, `readiness.score` is `null`, not a default number. The JSON `readiness.breakdown` lists every counted row with its weight and points so the number can be recomputed by hand (tests `formula_is_weight_times_credit_over_weights_of_scored_rows`, `skipped_and_info_rows_leave_the_denominator`, `nothing_scoreable_means_no_score_never_a_number`).
2. **Weights**: key exchange carries the most (`kx-hybrid` 30; SSH `ssh-kex-pq` 50). The full list is in the guide.
3. **Level 0 to 4** is a separate gate, not a function of the score. Level 4 needs enforcement (classical-only clients refused) plus certificate hygiene. A classical certificate signature or a P-256 key is informational (browsers do not trust PQ certificates yet), so it does not lower the score or count against level 4 (test `level_rules`).
4. **CI gate**: `--min-score N` and `--min-level N` exit 4 (the same as any FAIL row) when not met; a target with no score cannot meet `--min-score` (test `gate_exit_codes`).
5. **Badge**: `--badge out.svg` writes an SVG; the public server serves `/api/badge` (SVG) and `/api/badge.json` (shields.io endpoint format). Same SSRF guard and per-IP limit as `/api/check`; results are cached 10 minutes per target in a 512-entry cache; failures are a grey badge, not cached (tests `badge_svg_and_shields_json`, `badge_cache_is_bounded_and_expires`).
6. **SSH**: `unicomm check ssh://host` reads the banner and the server's unencrypted SSH_MSG_KEXINIT and closes; no key exchange, no authentication. It reports whether `mlkem768x25519-sha256` or `sntrup761x25519-sha512` is offered and first, SHA-1 key exchange and legacy host keys. Parser bounds are checked before any allocation (tests in `tests/check_ssh.rs`). Over the public endpoints only port 22 is allowed.

## Consequences
- One number and one level in the JSON, one exit code in CI, one image for a README.
- The honest framing travels with the number: what was checked, what was skipped, and why.

## Gaps (honest)
- The weights are judgement, not calibrated against any incident data or standard. Do not compare scores across versions of UniComm without reading the release notes.
- SSH has levels 0 to 3 only: enforcement (whether a server would refuse a client without PQ) cannot be read from the KEXINIT, so SSH level 4 cannot be shown.
- `/api/badge` and `/api/badge.json` are covered by unit tests of the renderer and the cache; they were not tested in a running server.
- The SSH check sees what the server offers, in the server's order; the algorithm actually chosen follows the client's order.
- `tests/downgrade.rs` fails when a stale server holds ports 8444 or 8446 (kill it first); this is unrelated to the score.
- Tested on macOS loopback only.
