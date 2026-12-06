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

## Not covered (by design or time)

TLS / PQ on the shop leg (suite uses `--plain`), `--auth-url` periodic re-check and revocation, unix-socket forward leg,
the >2 min dropped window (no hold), multi-node routing and the offline queue (they stay in the Go linkservice).
