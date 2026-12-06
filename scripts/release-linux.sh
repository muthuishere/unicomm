#!/bin/sh
# Build the Linux release archives (x64 + arm64) in Docker (buildx; arm64 and amd64 both work on Apple silicon via emulation).
#   scripts/release-linux.sh [--no-static] [--no-smoke] [--arch amd64|arm64]
# Output: dist/v<version>/unicomm-v<version>-linux-{x64,arm64}.tar.gz and, unless --no-static,
#         unicomm-v<version>-linux-{x64,arm64}-static (musl, fully static single unicomm CLI). No tag, no release, no upload.
# Each archive is smoke-tested in clean containers (scripts/smoke-linux.sh) unless --no-smoke.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/mvp/Cargo.toml" | head -1)"
DIST="$ROOT/dist/v$VERSION"
STATIC=1; SMOKE=1; ARCHES="amd64 arm64"
while [ $# -gt 0 ]; do case "$1" in
  --no-static) STATIC=0;; --no-smoke) SMOKE=0;; --arch) shift; ARCHES="$1";;
  -h|--help) sed -n '2,7p' "$0"; exit 0;; *) echo "unknown option $1" >&2; exit 2;; esac; shift; done
command -v docker >/dev/null || { echo "docker not found" >&2; exit 1; }
mkdir -p "$DIST"
for a in $ARCHES; do
  case "$a" in amd64) n=x64;; arm64) n=arm64;; *) echo "bad arch $a" >&2; exit 2;; esac
  echo "== linux/$a: build (glibc, Debian bookworm) =="
  docker buildx build --platform "linux/$a" -f "$ROOT/scripts/release-linux.Dockerfile" --target dist \
    --build-arg "VERSION=$VERSION" --build-arg "ARCHNAME=$n" --output "type=local,dest=$DIST" "$ROOT"
  if [ "$STATIC" = 1 ]; then
    echo "== linux/$a: static unicomm (musl) =="
    tmp="$(mktemp -d)"
    if docker buildx build --platform "linux/$a" -f "$ROOT/scripts/release-linux.Dockerfile" --target static --output "type=local,dest=$tmp" "$ROOT"; then
      mv "$tmp/unicomm-static" "$DIST/unicomm-v$VERSION-linux-$n-static"
    else echo "static unicomm build failed for $a (skipped)" >&2; fi
    rm -rf "$tmp"
  fi
  [ "$SMOKE" = 1 ] && "$ROOT/scripts/smoke-linux.sh" "$a" "$DIST"
done
echo "== artifacts in $DIST =="
(cd "$DIST" && ls -l && shasum -a 256 *.tar.gz *-static 2>/dev/null)
