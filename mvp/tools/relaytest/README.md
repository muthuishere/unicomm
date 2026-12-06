# relaytest: conformance suite and bench for the unicomm relay

Pure Go (CGO off, go 1.26). Tests the Rust `unicomm-relay` against `RELAY-CONTRACT.md` (wire protocol ownshop-relay.v1),
driving it with the REAL OwnShop shop client and measuring it against the Go relay path.

| path | what |
|---|---|
| `conformance/` | the suite: starts the relay under test as a subprocess, shops are the real client (`internal/shopclient`, verbatim copy, see `VENDORED.md`) or a raw yamux shop that counts frames |
| `internal/refrelay`, `cmd/refrelay` | a small Go reference relay written to the spec (mirrors the linkservice forwarding path: ReverseProxy over a yamux dialer, minus Postgres). It proves the suite is correct before/without the Rust binary and is a bench target |
| `internal/harness` | relay process manager, `--auth-url` stub, raw shop, shop test handler |
| `cmd/relaybench` | load and latency tool; writes `docs/relay-bench.md` |

## Run

```sh
task relay-conformance                       # reference relay always, then the Rust relay if mvp/target/release/unicomm-relay exists
RELAY_BIN=/path/to/unicomm-relay task relay-conformance
RELAY_SHORT=1 task relay-conformance         # skip the 15 s / 30 s / 35 s / 90 s cases
RELAY_WAIT=10m RELAY_BIN=... task relay-conformance   # poll until the binary appears (built in another worktree)
task relay-bench -- -relay-bin "$RELAY_BIN" -linkservice-dir ~/muthu/deemwarworkspace/ownshopsession/linkservice
```

Env: `RELAY_BIN`, `RELAY_WAIT`, `RELAY_SHOP_LISTEN_FLAG` (default `--listen`), `RELAY_EXTRA_ARGS`, `RELAY_DEAD_SHOP_WAIT` (default 90 s).
The relay is started as `BIN --plain --listen A --forward-listen B (--keys-file F | --auth-url U)`.

## Cases (each against its own relay process, run in parallel)

Auth 401 / 403 / 404 (keys-file and `--auth-url` pass-through), real-client behaviour on refusal (stops, no retry loop);
subprotocol; replace-on-reconnect; forward GET/POST/HEAD (Host, X-Forwarded-*, CF-Connecting-IP, hop headers stripped,
Connection: close, concurrency); `/up` and `/metrics`; allowlist (19 allowed requests, 32 refused, never reaching the shop);
request body 1 MiB and response 10 MiB limits; 64-stream cap; 300/min per address and 3000/min per shop; 15 s hold
until a redial and `503 shop_offline` + `X-Relay-Offline: 1` after it; 30 s request timeout; keepalive pings and
dead-shop detection; GoAway drain on SIGTERM; kill -9 and restart with the shop client redialing; client Kick.

## Proof the suite catches defects

Each of 11 mutations of the reference relay (allowlist off, no replace, cap 65, body limit 2 MiB, subprotocol check
off, no hold, X-Forwarded-Proto http, no GoAway, rate 4000, 403 reported as 404, no response cap, X-Forwarded-For leak)
was run in a scratch copy and made the intended test fail.

## TLS, re-check, unix socket, dropped window (Rust relay only; skipped for the Go reference relay)

`conformance/tls_test.go`: wss shop leg with a generated test CA (`internal/pki`). The shop is the pure-Go CGO-free client
with the UniComm policy (`internal/goclient`, vendored from relay/goclient, see its VENDORED.md): hybrid negotiates
X25519MLKEM768; a classical shop still connects to a hybrid relay (non-PQ); pq-required accepts the PQ shop and refuses a
classical-only client (real client, bare X25519-only and TLS 1.2 handshakes fail, visitors get 503 shop_offline); an
untrusted CA is refused. `conformance/ops_test.go`: `--auth-url` re-check (`--recheck-secs 1`) keeps a valid session and
cuts it on 401/403/404, redial refused with that status, real client stops; auth service down keeps the live session;
forward leg over a unix socket (and restart after SIGKILL); public `--forward-listen` refused; a shop dropped beyond the
window gets no hold (fast variant `--dropped-window-secs 2`, and the real 125 s case, skipped with `-short`).

## Not covered (by design or time)

Revocation timing at the default 300 s recheck (the flag is used), a stale-socket file after SIGKILL is only logged, multi-node routing and the offline queue (they stay in the Go linkservice).
