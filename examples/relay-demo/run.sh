#!/usr/bin/env bash
# One-command demo: a shop behind "NAT" dials OUT to a UniComm relay; a visitor reaches it through the relay.
#
#   examples/relay-demo/run.sh
#
# Needs: Go 1.24+, curl, and either a built mvp/target/release/unicomm-relay or Rust (it builds the relay if missing).
# Starts on 127.0.0.1 only (free ports), prints what happens, and stops everything it started on exit.
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
MVP="$HERE/../../mvp"
RELAY_BIN="${UNICOMM_RELAY_BIN:-$MVP/target/release/unicomm-relay}"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/unicomm-relay-demo.XXXXXX")"
PIDS=()
cleanup() {
  for p in "${PIDS[@]:-}"; do [ -n "$p" ] && kill "$p" 2>/dev/null || true; done
  wait 2>/dev/null || true
  rm -rf "$WORK"
}
trap cleanup EXIT INT TERM

say() { printf '\n== %s\n' "$*"; }
need() { command -v "$1" >/dev/null || { echo "missing: $1" >&2; exit 1; }; }
need go; need curl

if [ ! -x "$RELAY_BIN" ]; then
  say "building unicomm-relay (first run only)"
  (cd "$MVP" && cargo build --release --bin unicomm-relay)
fi

NAME=demo-shop
export SHOP_APP_KEY="demo-$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')"   # per-run throwaway key
printf '{"%s":"%s"}\n' "$NAME" "$SHOP_APP_KEY" > "$WORK/keys.json"

say "1/5 start the relay (wss shop leg, hybrid policy, loopback forward leg, free ports)"
"$RELAY_BIN" --listen 127.0.0.1:0 --forward-listen 127.0.0.1:0 --keys-file "$WORK/keys.json" \
  --cert-dir "$WORK/pki" > "$WORK/relay.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 100); do grep -q '"event":"ready"' "$WORK/relay.log" 2>/dev/null && break; sleep 0.1; done
READY="$(grep '"event":"ready"' "$WORK/relay.log" || { cat "$WORK/relay.log"; exit 1; })"
SHOP_ADDR="$(printf '%s' "$READY" | sed -E 's/.*"shop":"([^"]+)".*/\1/')"
FWD_ADDR="$(printf '%s' "$READY" | sed -E 's/.*"forward":"([^"]+)".*/\1/')"
echo "relay ready: shop leg wss://$SHOP_ADDR/v1/relay   forward leg http://$FWD_ADDR (loopback only)"

say "2/5 build and start the shop (pure Go, CGO off; it only dials out, it listens on nothing)"
(cd "$HERE/shop" && CGO_ENABLED=0 go build -o "$WORK/shop" .)
"$WORK/shop" --relay "wss://$SHOP_ADDR/v1/relay" --name "$NAME" --ca "$WORK/pki/ca.pem" > "$WORK/shop.log" 2>&1 &
PIDS+=($!)
for _ in $(seq 100); do grep -q 'shop: online' "$WORK/shop.log" 2>/dev/null && break; sleep 0.1; done
grep -q 'shop: online' "$WORK/shop.log" || { cat "$WORK/shop.log"; exit 1; }
cat "$WORK/shop.log"

say "3/5 a visitor asks the relay's forward leg for the shop (X-Relay-Name: $NAME)"
visit() { # method path [curl args...]
  local m="$1" p="$2"; shift 2
  printf '\n$ curl -X %s http://%s%s   (X-Relay-Name: %s)\n' "$m" "$FWD_ADDR" "$p" "$NAME"
  local code
  code="$(curl -sS -X "$m" -H "X-Relay-Name: $NAME" -o "$WORK/body" -w '%{http_code}' "$@" "http://$FWD_ADDR$p")"
  head -n 3 "$WORK/body" | cut -c1-110
  echo "-> HTTP $code"
}
visit GET /
visit POST /api/send -H 'Content-Type: application/json' -d '{"text":"hello from a visitor"}'
visit GET /api/messages
visit GET /api/time
echo "(404 is the relay's public-route allowlist: /api/time is not a public chat route, so the shop never sees it)"

say "4/5 relay /metrics (selected lines)"
curl -sS "http://$FWD_ADDR/metrics" | grep -E '^unicomm_relay_(sessions|requests_total|refused_total|tls_handshakes_total)' || true

say "5/5 the same shop code for Android: GOOS=android GOARCH=arm64 CGO_ENABLED=0"
echo '$ (cd examples/relay-demo/shop && GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -o shop-android-arm64 .)'
if (cd "$HERE/shop" && GOOS=android GOARCH=arm64 CGO_ENABLED=0 go build -o "$WORK/shop-android-arm64" .); then
  echo "build OK: $(ls -l "$WORK/shop-android-arm64" | awk '{print $5}') bytes"
  command -v file >/dev/null && file -b "$WORK/shop-android-arm64" | cut -c1-120
else
  echo "build FAILED"; exit 1
fi

say "cleaning up (relay and shop stopped, temp dir removed)"
