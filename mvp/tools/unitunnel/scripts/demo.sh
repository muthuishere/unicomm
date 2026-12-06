#!/bin/sh
# Demo: our own tunnel, end to end, on this machine. Relay in tunnel mode (wss, self-signed test CA, hybrid post-quantum TLS),
# a local app, unitunnel exposing it, real curl through Host routing, WebSocket echo, 100 concurrent requests, token revoke.
# Needs: cargo, go, curl. Touches nothing outside a temp directory; no DNS, no servers.
#   UNITUNNEL_DEMO_KEEP=1 keeps the temp directory (certs, tokens, logs).
set -eu
HERE="$(cd "$(dirname "$0")/.." && pwd)"
MVP="$(cd "$HERE/../.." && pwd)"
export CGO_ENABLED=0
ZONE=tunnel.localhost
T="$(mktemp -d)"
PIDS=""
cleanup() {
  for p in $PIDS; do kill "$p" 2>/dev/null || true; done
  if [ -n "$(printenv UNITUNNEL_DEMO_KEEP || true)" ]; then echo "kept $T"; else rm -rf "$T"; fi
}
trap cleanup EXIT INT TERM
say() { printf '\n== %s\n' "$*"; }
free() { echo $((20000 + $(od -An -N2 -tu2 /dev/urandom | tr -d ' ') % 20000)); }

say "build"
[ -x "$MVP/target/release/unicomm-relay" ] || (cd "$MVP" && cargo build --release --bin unicomm-relay 2>&1 | tail -1)
RELAY="$MVP/target/release/unicomm-relay"
(cd "$HERE" && go build -o "$T/unitunnel" . && go build -o "$T/demohelper" ./e2e/cmd/demohelper)
"$T/demohelper" pki "$T" "$ZONE"
CLIENT=127.0.0.1:$(free); PUBLIC=127.0.0.1:$(free); FWD=127.0.0.1:$(free); APP=$(free)
PUBPORT="$(echo "$PUBLIC" | sed 's/.*://')"

say "relay in tunnel mode: client leg wss://$CLIENT, visitor leg https://*.$ZONE:$PUBPORT, both hybrid PQ"
"$RELAY" tokens add demo --file "$T/tokens.json" --out "$T/demo.token"
"$RELAY" tokens list --file "$T/tokens.json"
"$RELAY" --listen "$CLIENT" --public-listen "$PUBLIC" --forward-listen "$FWD" --cert "$T/cert.pem" --key "$T/key.pem" \
  --policy hybrid --public-policy hybrid --zone "$ZONE" --tokens-file "$T/tokens.json" --per-minute 1000000 --ip-per-minute 1000000 >"$T/relay.log" 2>&1 &
PIDS="$PIDS $!"
for i in $(seq 1 100); do curl -fs "http://$FWD/up" >/dev/null 2>&1 && break; sleep 0.1; done

say "local app on :$APP, then: unitunnel http $APP --name demo"
"$T/demohelper" app "$APP" 2>"$T/app.log" &
PIDS="$PIDS $!"
sleep 0.3
"$T/unitunnel" http "$APP" --name demo --server "wss://$CLIENT" --token-file "$T/demo.token" --ca "$T/ca.pem" \
  --public-url "https://{name}.$ZONE:$PUBPORT" --heartbeat 1s >"$T/unitunnel.out" 2>"$T/unitunnel.err" &
UT=$!
PIDS="$PIDS $UT"
for i in $(seq 1 100); do grep -q "tunnel      online" "$T/unitunnel.out" 2>/dev/null && break; sleep 0.1; done
cat "$T/unitunnel.out"
URL="https://demo.$ZONE:$PUBPORT"
CURL="curl -s --resolve demo.$ZONE:$PUBPORT:127.0.0.1 --cacert $T/ca.pem"

say "curl $URL/  (Host routing; curl's own TLS is classical, the hybrid policy lets it fall back and counts it in the metrics)"
$CURL "$URL/"
say "response headers"
$CURL -I "$URL/" | head -5
say "SSE stream: events arrive as they are produced"
$CURL -N "$URL/sse" | while IFS= read -r l; do if [ -n "$l" ]; then echo "$(date +%H:%M:%S) $l"; fi; done
say "WebSocket echo through the tunnel (Go client, X25519MLKEM768)"
"$T/demohelper" ws "wss://demo.$ZONE:$PUBPORT/ws" "$T/ca.pem" "$PUBLIC" 5
say "unknown and offline names get friendly pages"
curl -s --cacert "$T/ca.pem" --resolve "ghost.$ZONE:$PUBPORT:127.0.0.1" -o /dev/null -w "unknown name: HTTP %{http_code}\n" "https://ghost.$ZONE:$PUBPORT/"
"$RELAY" tokens add sleepy --file "$T/tokens.json" --out "$T/sleepy.token"; sleep 1.2
curl -s --cacert "$T/ca.pem" --resolve "sleepy.$ZONE:$PUBPORT:127.0.0.1" -o /dev/null -w "registered but not connected: HTTP %{http_code}\n" "https://sleepy.$ZONE:$PUBPORT/"
say "100 concurrent requests through the tunnel (HTTP status counts)"
seq 1 100 | xargs -P 100 -I{} $CURL -o /dev/null -w "%{http_code}\n" "$URL/echo?i={}" | sort | uniq -c
say "relay metrics (loopback only): sessions, requests, upgrades, TLS groups on both legs"
curl -s "http://$FWD/metrics" | grep -E '^unicomm_relay_(sessions |requests_total\{outcome="(forwarded|shop_offline)|tunnel_upgrades_total|tls_handshakes_total|visitor_tls)' || true
say "revoke the token: unitunnel is cut and stops, visitors get 404"
"$RELAY" tokens revoke demo --file "$T/tokens.json"
for i in $(seq 1 60); do kill -0 "$UT" 2>/dev/null || break; sleep 0.1; done
$CURL -o /dev/null -w "after revoke: HTTP %{http_code}\n" "$URL/"
wait "$UT" 2>/dev/null && rc=0 || rc=$?
echo "unitunnel exit code: $rc"; cat "$T/unitunnel.err"
say "live request log that unitunnel printed"
cat "$T/unitunnel.out"
say "latency (p50/p99, direct vs through the tunnel)"
(cd "$HERE" && RELAY_BIN="$RELAY" go test ./e2e -count=1 -run '^TestLatency$' -v 2>&1 | grep -E 'LATENCY|c=')
