#!/bin/sh
# Runs the relay conformance suite: always against the Go reference relay (proves the suite itself), then against the
# Rust unicomm-relay when it exists. Exit status is the OR of the runs.
#   RELAY_BIN           the Rust relay (default: <repo>/mvp/target/release/unicomm-relay)
#   RELAY_WAIT=<dur>    poll for RELAY_BIN to appear (e.g. 10m) instead of skipping
#   RELAY_SHORT=1       skip the 15 s / 35 s / 50 s cases
#   RELAY_REQUIRE_RUST=1  a missing Rust binary is an error
set -u
cd "$(dirname "$0")"
export CGO_ENABLED=0
BIN="${RELAY_BIN:-$(cd ../../.. && pwd)/mvp/target/release/unicomm-relay}"
SHORT=""; [ -n "${RELAY_SHORT:-}" ] && SHORT="-short"
go vet ./... || exit 1
rc=0
echo "== reference relay (Go) =="
env -u RELAY_BIN go test ./conformance -count=1 -timeout 10m $SHORT -v || rc=1
if [ -n "${RELAY_WAIT:-}" ] && [ ! -x "$BIN" ]; then
  echo "waiting up to $RELAY_WAIT for $BIN"
fi
if [ -x "$BIN" ] || [ -n "${RELAY_WAIT:-}" ]; then
  echo "== unicomm-relay (Rust): $BIN =="
  RELAY_BIN="$BIN" go test ./conformance -count=1 -timeout 10m $SHORT -v || rc=1
elif [ -n "${RELAY_REQUIRE_RUST:-}" ]; then
  echo "no Rust relay at $BIN"; rc=1
else
  echo "no Rust relay at $BIN yet: reference relay only"
fi
exit $rc
