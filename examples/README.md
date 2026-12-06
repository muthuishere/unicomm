# Examples: see UniComm working in under a minute

**Status: PROTOTYPE.** UniComm is not audited and not certified; these samples are demos, not deployment recipes.
Both are Go, pure Go (no CGO, no shared library), and use the same `mvp/relay/goclient` policy code as the relay shop client.
Requirements: Go 1.24+ (X25519MLKEM768 in the standard library), curl, and a Rust toolchain for the first build.

| sample | shows | needs running first |
|---|---|---|
| [`pq-hello`](pq-hello/) | the same URL asked with three TLS policies: what was negotiated, and the `PQ_REQUIRED` refusal | the demo server `pq-mvp --demo-insecure` |
| [`relay-demo`](relay-demo/) | a shop behind NAT dials out to a relay, a visitor reaches it, relay metrics, Android cross-build | nothing (one script starts and stops everything) |

## 1. pq-hello: policy differences, visibly

```sh
cd mvp && cargo build --release --bin pq-mvp
./target/release/pq-mvp --demo-insecure &      # :8443 hybrid, :8444 classical-only (demo only), :8446 pq-required
cd ../examples/pq-hello && go run .            # or: go run . https://localhost:8443/ --ca ../../mvp/certs/ca.pem
```

The server creates its local CA in `mvp/certs/ca.pem` on first run; pq-hello finds it (or use `--ca` / `UNICOMM_CA`).
With no URL it asks :8443 (a hybrid server) and :8444 (a classical-only server) with each client policy. Real output:

```
https://localhost:8443/
  hybrid       status=200 protocol=HTTP/2.0 keyExchange=X25519MLKEM768 postQuantum=true
  pq-required  status=200 protocol=HTTP/2.0 keyExchange=X25519MLKEM768 postQuantum=true
  classical    status=200 protocol=HTTP/2.0 keyExchange=X25519 postQuantum=false

https://localhost:8444/
  hybrid       status=200 protocol=HTTP/2.0 keyExchange=X25519 postQuantum=false
  pq-required  REFUSED PQ_REQUIRED: peer did not negotiate X25519MLKEM768 (remote error: tls: handshake failure)
  classical    status=200 protocol=HTTP/2.0 keyExchange=X25519 postQuantum=false
```

Read it: `hybrid` is post-quantum when the peer can do it, and says so when it is not (the :8444 line is a silent-downgrade
you can see). `pq-required` fails closed instead of downgrading. `classical` is the explicit opt-in. Stop the server with `kill %1`.
Note: the `PQ_REQUIRED` label is applied by this sample when a pq-required handshake is rejected; Go's TLS stack reports a plain handshake failure.

## 2. relay-demo: a shop behind NAT, reached through a relay

```sh
examples/relay-demo/run.sh
```

The script uses `mvp/target/release/unicomm-relay` (or builds it), starts it on loopback with free ports, a throwaway keys file and a
local dev CA, builds and starts the shop (`examples/relay-demo/shop`, which listens on nothing and only dials out over wss), sends
visitor requests to the relay's loopback forward leg (`X-Relay-Name: demo-shop`), prints relay metrics, builds the shop for Android, then
stops everything it started and deletes its temp dir. Real output (the HTML is trimmed to three lines by the script; ports differ per run):

```
== 1/5 start the relay (wss shop leg, hybrid policy, loopback forward leg, free ports)
relay ready: shop leg wss://127.0.0.1:55463/v1/relay   forward leg http://127.0.0.1:55464 (loopback only)

== 2/5 build and start the shop (pure Go, CGO off; it only dials out, it listens on nothing)
shop: connecting
shop: connected to relay, keyExchange=X25519MLKEM768 postQuantum=true
shop: online

== 3/5 a visitor asks the relay's forward leg for the shop (X-Relay-Name: demo-shop)

$ curl -X GET http://127.0.0.1:55464/   (X-Relay-Name: demo-shop)
<!doctype html><meta charset=utf-8><title>demo shop</title>
<h1>demo shop</h1><p>Served from behind NAT through a UniComm relay.</p>
<ul id=m></ul><form onsubmit="send(event)"><input id=t autofocus placeholder="say hi to the shop"><button>send
-> HTTP 200

$ curl -X POST http://127.0.0.1:55464/api/send   (X-Relay-Name: demo-shop)
-> HTTP 204

$ curl -X GET http://127.0.0.1:55464/api/messages   (X-Relay-Name: demo-shop)
[{"At":"20:01:10","Text":"welcome, the shop is open"},{"At":"20:01:10","Text":"hello from a visitor"}]
-> HTTP 200

$ curl -X GET http://127.0.0.1:55464/api/time   (X-Relay-Name: demo-shop)
{"error":"not_found"}-> HTTP 404
(404 is the relay's public-route allowlist: /api/time is not a public chat route, so the shop never sees it)

== 4/5 relay /metrics (selected lines)
unicomm_relay_sessions 1
unicomm_relay_sessions_total 1
unicomm_relay_sessions_replaced_total 0
unicomm_relay_requests_total{outcome="forwarded"} 3
unicomm_relay_requests_total{outcome="not_found"} 1
unicomm_relay_requests_total{outcome="shop_offline"} 0
unicomm_relay_requests_total{outcome="rate_limited"} 0
unicomm_relay_requests_total{outcome="shop_busy"} 0
unicomm_relay_requests_total{outcome="too_large"} 0
unicomm_relay_requests_total{outcome="bad_request"} 0
unicomm_relay_requests_total{outcome="failed"} 0
unicomm_relay_refused_total{status="401"} 0
unicomm_relay_refused_total{status="403"} 0
unicomm_relay_refused_total{status="404"} 0
unicomm_relay_refused_total{status="other"} 0
unicomm_relay_tls_handshakes_total{group="X25519MLKEM768",pq="true"} 1

== 5/5 the same shop code for Android: GOOS=android GOARCH=arm64 CGO_ENABLED=0
$ (cd examples/relay-demo/shop && GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -o shop-android-arm64 .)
build OK: 11142620 bytes
ELF 64-bit LSB pie executable, ARM aarch64, version 1 (SYSV), dynamically linked, interpreter /system/bin/linker64, Go B

== cleaning up (relay and shop stopped, temp dir removed)
no-leftover-processes
```

What to notice: the shop-leg handshake is `X25519MLKEM768` (both in the shop log and in `unicomm_relay_tls_handshakes_total`);
the shop never opened a port; `/api/time` is refused by the relay's public-route allowlist (it only forwards the public chat routes), which is
why the visitor sees a 404 while the shop itself serves it. The Android line is a real cross-compile of the same source with
`GOOS=android GOARCH=arm64 CGO_ENABLED=0`; it was built, not run, here (no device or emulator was used).

Open the chat page yourself: add `sleep 600` before the cleanup line of `run.sh` and browse to the forward address with an
`X-Relay-Name: demo-shop` header (a browser extension is needed to set it), or just use curl as the script does.

## What is prototype and not audited

- No independent security audit of UniComm, the relay or these samples. Not certified by any government.
- `--demo-insecure` opens classical and plaintext ports for comparison only. Never deploy them.
- The relay demo uses a local dev CA, an in-file keys map instead of an auth service, and plain HTTP on the loopback forward leg (loopback only by design).
- Go's TLS stack has no ML-KEM-1024, so the Go client offers hybrid, pq-required and classical, not cnsa2 (use the Rust core or a binding for that).
- The relay and shop client are a prototype data plane, not load-tested beyond the numbers in `docs/relay-bench.md`.
- Verified on macOS (arm64) with Go 1.27 only; Linux and Windows were not run for these samples.
