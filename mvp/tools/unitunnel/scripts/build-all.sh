#!/bin/sh
# Cross-compile unitunnel with CGO off. Prints one line per target; exits 1 if any target fails. Usage: build-all.sh [outdir]
set -u
cd "$(dirname "$0")/.."
export CGO_ENABLED=0
OUT=dist
if [ $# -gt 0 ]; then OUT="$1"; fi
mkdir -p "$OUT"
rc=0
for t in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64 windows/arm64 android/arm64; do
  os="$(echo "$t" | cut -d/ -f1)"; arch="$(echo "$t" | cut -d/ -f2)"
  ext=""; if [ "$os" = windows ]; then ext=".exe"; fi
  if GOOS="$os" GOARCH="$arch" go build -trimpath -ldflags="-s -w" -o "$OUT/unitunnel-$os-$arch$ext" . 2>"$OUT/.err"; then
    echo "OK    $t"
  else
    echo "FAIL  $t: $(head -3 "$OUT/.err")"; rc=1
  fi
done
rm -f "$OUT/.err"
exit $rc
