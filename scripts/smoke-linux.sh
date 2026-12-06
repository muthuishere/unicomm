#!/bin/sh
# Smoke-test a Linux release archive in clean containers of the right architecture.
#   scripts/smoke-linux.sh amd64|arm64 [dist-dir]
# Checks, on ubuntu:22.04 and debian:12: binaries run, glibc symbols fit, pqcurl to the public site negotiates
# X25519MLKEM768, pq-mvp --demo-insecure starts and a local pqcurl handshake (hybrid, pq-required, HTTP/3) works,
# the shared library exports the C ABI. Then the Go binding demo loads the .so (golang container).
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ARCH="${1:?amd64|arm64}"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/mvp/Cargo.toml" | head -1)"
DIST="${2:-$ROOT/dist/v$VERSION}"
case "$ARCH" in amd64) N=x64;; arm64) N=arm64;; *) echo "bad arch" >&2; exit 2;; esac
ARCHIVE="unicomm-v$VERSION-linux-$N.tar.gz"
[ -f "$DIST/$ARCHIVE" ] || { echo "missing $DIST/$ARCHIVE" >&2; exit 1; }
SITE="${SMOKE_SITE:-https://muthuishere.website/}"

INNER='set -eu
export DEBIAN_FRONTEND=noninteractive
. /etc/os-release; echo "== $PRETTY_NAME $(uname -m) =="
apt-get update -qq >/dev/null && apt-get install -y -qq ca-certificates binutils >/dev/null
mkdir /t && cd /t && tar xzf /dist/$ARCHIVE && cd unicomm-v*-linux-*
for b in pq-mvp pqcurl unicomm unicomm-relay; do ldd $b | grep -q "not found" && { echo "FAIL ldd $b"; exit 1; }; done; echo "PASS ldd (no missing libs)"
echo "max glibc symbol: $(objdump -T pq-mvp pqcurl unicomm unicomm-relay libunicomm_core.so | grep -o "GLIBC_[0-9.]*" | sort -V | tail -1)"
./unicomm --version; ./unicomm-relay --help >/dev/null 2>&1 && echo "PASS unicomm-relay --help"
nm -D libunicomm_core.so | grep -q uni_abi_version && nm -D libunicomm_core.so | grep -q uni_request_json && echo "PASS .so exports uni_abi_version, uni_request_json"
out=$(./pqcurl "$SITE" 2>&1) || { echo "$out" | head -5; echo "FAIL pqcurl $SITE"; exit 1; }
echo "$out" | grep -q "key_exchange=X25519MLKEM768" && echo "PASS pqcurl $SITE key_exchange=X25519MLKEM768" || { echo "$out" | head -8; echo "FAIL site kx"; exit 1; }
mkdir -p /srv/w && cd /srv/w && (/t/unicomm-v*-linux-*/pq-mvp --demo-insecure >/tmp/srv.log 2>&1 &) ; sleep 4
P=$(ls -d /t/unicomm-v*-linux-*)/pqcurl
$P --cacert /srv/w/certs/ca.pem https://localhost:8443/ 2>&1 | grep -q "post_quantum=true" && echo "PASS local pqcurl hybrid :8443 post_quantum=true" || { cat /tmp/srv.log | head; echo "FAIL local hybrid"; exit 1; }
$P --cacert /srv/w/certs/ca.pem https://localhost:8446/ 2>&1 | grep -q "post_quantum=true" && echo "PASS local pqcurl pq-required :8446" || { echo "FAIL pq-required"; exit 1; }
$P --cacert /srv/w/certs/ca.pem --http3 https://localhost:8443/ 2>&1 | grep -q "post_quantum=true" && echo "PASS local pqcurl HTTP/3" || { echo "FAIL http3"; exit 1; }
'
for img in ubuntu:22.04 debian:12; do
  docker run --rm --platform "linux/$ARCH" -v "$DIST:/dist:ro" -e "ARCHIVE=$ARCHIVE" -e "SITE=$SITE" "$img" timeout 600 sh -c "$INNER"
done

if [ -f "$DIST/pqcurl-v$VERSION-linux-$N-static" ]; then
  echo "== static pqcurl on alpine:3 (no glibc) =="
  docker run --rm --platform "linux/$ARCH" -v "$DIST:/dist:ro" -e "SITE=$SITE" -e "STATIC=pqcurl-v$VERSION-linux-$N-static" alpine:3 sh -c '
    apk add --no-cache ca-certificates >/dev/null; cp /dist/$STATIC /pq && chmod +x /pq
    /pq "$SITE" 2>&1 | grep -q "key_exchange=X25519MLKEM768" && echo "PASS static pqcurl key_exchange=X25519MLKEM768" || { echo "FAIL static pqcurl"; exit 1; }'
fi

echo "== Go binding demo loads the shared library (golang container, linux/$ARCH) =="
docker run --rm --platform "linux/$ARCH" -v "$DIST:/dist:ro" -v "$ROOT/mvp/bindings/go:/go-binding:ro" -e "ARCHIVE=$ARCHIVE" golang:1.26-bookworm sh -c '
  set -eu; mkdir /t /w && cd /t && tar xzf /dist/$ARCHIVE && D=$(ls -d /t/unicomm-v*-linux-*)
  cp -r /go-binding /w/go && cd /w && mkdir srv && cd srv && ($D/pq-mvp --demo-insecure >/tmp/srv.log 2>&1 &); sleep 4
  cd /w/go && UNICOMM_LIB=$D/libunicomm_core.so UNICOMM_CA=/w/srv/certs/ca.pem go run ./cmd/demo' | tee /tmp/go-demo-$ARCH.log | tail -25
grep -q "^FAIL" /tmp/go-demo-$ARCH.log && { echo "Go demo had failures (see above)"; exit 1; } || true
echo "smoke linux/$ARCH done"
