#!/usr/bin/env bash
# The Rust + Go half of `task check`, one script, the local gate (no hosted CI: kernel rule, no GitHub Actions in a public repo).
# Covers: cargo build/clippy/test, go vet/test (bindings/go, tools/unicerts), Windows cross-compile of the Go parts,
# the server matrix (client), the Go binding demo against a live server, and the cbom scan.
# Not covered (later): the Python, TypeScript, C# and Java bindings.
# Run from anywhere:  sh mvp/ci/check.sh   (needs cargo, go, bash; works in Git Bash on Windows).
# It starts pq-mvp on the fixed demo ports (8088, 8443-8446) and stops only the process it started.
# It never pkill's: if a port is already taken (another pq-mvp), it refuses rather than test the wrong server.
set -euo pipefail
cd "$(dirname "$0")/.."

EXE=""
case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) EXE=".exe" ;; esac
native_path() { if [ -n "$EXE" ]; then cygpath -m "$1"; else printf '%s' "$1"; fi; }
step() { printf '\n== %s\n' "$*"; }
listening() { (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null; }

step "cargo build --release"
cargo build --release

step "cargo clippy (errors fail the gate; warnings are reported)"
cargo clippy --all-targets --release

step "cargo test (note: the crate has no unit tests yet; the matrix below is the real coverage)"
cargo test --release

step "go vet + go test: bindings/go (-unsafeptr=false: purego returns C pointers as uintptr, by design)"
(cd bindings/go && go vet -unsafeptr=false ./... && CGO_ENABLED=0 go test ./...)

step "go vet + go test: tools/unicerts"
(cd tools/unicerts && go vet ./... && go test ./...)

if [ -z "$EXE" ]; then
  step "go build for windows/amd64 (cross-compile only; nothing is run)"
  (cd bindings/go && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build ./... )
  (cd tools/unicerts && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o /dev/null .)
fi

step "start pq-mvp (--demo-insecure --profile cnsa2)"
for p in 8088 8443 8444 8445 8446; do
  if listening "$p"; then echo "FAIL: port $p is already in use (another pq-mvp running?). Stop it and rerun."; exit 2; fi
done
LOG="$(mktemp -d)/pq-mvp.log"
./target/release/pq-mvp$EXE --demo-insecure --profile cnsa2 >"$LOG" 2>&1 &
SRV=$!
cleanup() { kill "$SRV" 2>/dev/null || true; wait "$SRV" 2>/dev/null || true; }
trap cleanup EXIT
for i in $(seq 1 60); do
  kill -0 "$SRV" 2>/dev/null || { echo "FAIL: pq-mvp exited early"; cat "$LOG"; exit 1; }
  if listening 8446 && listening 8088 && [ -f certs/ca.pem ]; then break; fi
  sleep 0.5
done
listening 8446 || { echo "FAIL: pq-mvp not ready after 30 s"; cat "$LOG"; exit 1; }
kill -0 "$SRV" || { echo "FAIL: pq-mvp is not our process"; exit 1; }

step "server matrix: client"
OUT="$(mktemp)"
./target/release/client$EXE | tee "$OUT"
PASSED=$(grep -c '^PASS' "$OUT" || true)
if grep -q '^FAIL' "$OUT" || [ "$PASSED" -eq 0 ]; then echo "FAIL: matrix ($PASSED passed)"; exit 1; fi
echo "matrix: $PASSED cases passed"

step "Go binding demo against the live server"
export UNICOMM_CA="$(native_path "$PWD/certs/ca.pem")"
export UNICOMM_LIB="$(native_path "$PWD/target/release/$([ -n "$EXE" ] && echo unicomm_core.dll || { [ "$(uname -s)" = Darwin ] && echo libunicomm_core.dylib || echo libunicomm_core.so; })")"
(cd bindings/go && CGO_ENABLED=0 go run ./cmd/demo) | tee "$OUT"
if grep -q '^FAIL' "$OUT" || ! grep -q '^PASS' "$OUT"; then echo "FAIL: go binding demo"; exit 1; fi

step "cbom scan of the live endpoint (exit 0-4 = scanned; 5+ = error)"
rc=0; ./target/release/unicomm$EXE cbom --scan localhost:8443 >/dev/null || rc=$?
echo "cbom exit $rc"
[ "$rc" -le 4 ] || exit 1

step "ALL OK"
