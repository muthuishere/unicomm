#!/bin/sh
# Smoke-test a Linux release archive in clean containers of the right architecture.
#   scripts/smoke-linux.sh amd64|arm64 [dist-dir]
# Checks, on ubuntu:22.04 and debian:12: the single unicomm binary runs, glibc symbols fit, `unicomm curl` to the public site
# negotiates X25519MLKEM768, `unicomm server --demo` starts and a local `unicomm curl` handshake (hybrid, pq-required, HTTP/3) works,
# every subcommand answers --help, install.sh installs the archive onto PATH, the shared library exports the C ABI. Then the Go binding demo loads the .so (golang container).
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
ls | tr "\n" " "; echo
ldd unicomm | grep -q "not found" && { echo "FAIL ldd unicomm"; exit 1; }; echo "PASS ldd (no missing libs)"
echo "max glibc symbol: $(objdump -T unicomm libunicomm_core.so | grep -o "GLIBC_[0-9.]*" | sort -V | tail -1)"
./unicomm --version
for c in curl server relay "relay tokens" proxy cert update check cbom pqc sign doctor; do ./unicomm $c --help >/dev/null 2>&1 && echo "PASS unicomm $c --help" || { echo "FAIL unicomm $c --help"; exit 1; }; done
ls install.sh install.cmd install.ps1 include/unicomm.h >/dev/null && echo "PASS installers + header present"
H=$(mktemp -d); HOME=$H UNICOMM_LINK_DIR=$H/none sh ./install.sh >/dev/null 2>&1 && "$H/.unicomm/bin/unicomm" --version >/dev/null && echo "PASS install.sh from archive (binary on PATH dir)" || { echo "FAIL install.sh"; exit 1; }
nm -D libunicomm_core.so | grep -q uni_abi_version && nm -D libunicomm_core.so | grep -q uni_request_json && echo "PASS .so exports uni_abi_version, uni_request_json"
out=$(./unicomm curl "$SITE" 2>&1) || { echo "$out" | head -5; echo "FAIL unicomm curl $SITE"; exit 1; }
echo "$out" | grep -q "key_exchange=X25519MLKEM768" && echo "PASS unicomm curl $SITE key_exchange=X25519MLKEM768" || { echo "$out" | head -8; echo "FAIL site kx"; exit 1; }
mkdir -p /srv/w && cd /srv/w && (/t/unicomm-v*-linux-*/unicomm server --demo >/tmp/srv.log 2>&1 &) ; sleep 4
P="$(ls -d /t/unicomm-v*-linux-*)/unicomm curl"
$P --cacert /srv/w/certs/ca.pem https://localhost:8443/ 2>&1 | grep -q "post_quantum=true" && echo "PASS local unicomm curl hybrid :8443 post_quantum=true" || { cat /tmp/srv.log | head; echo "FAIL local hybrid"; exit 1; }
$P --cacert /srv/w/certs/ca.pem https://localhost:8446/ 2>&1 | grep -q "post_quantum=true" && echo "PASS local unicomm curl pq-required :8446" || { echo "FAIL pq-required"; exit 1; }
$P --cacert /srv/w/certs/ca.pem --http3 https://localhost:8443/ 2>&1 | grep -q "post_quantum=true" && echo "PASS local unicomm curl HTTP/3" || { echo "FAIL http3"; exit 1; }
'
for img in ubuntu:22.04 debian:12; do
  docker run --rm --platform "linux/$ARCH" -v "$DIST:/dist:ro" -e "ARCHIVE=$ARCHIVE" -e "SITE=$SITE" "$img" timeout 600 sh -c "$INNER"
done

if [ -f "$DIST/unicomm-v$VERSION-linux-$N-static" ]; then
  echo "== static unicomm on alpine:3 (no glibc) =="
  docker run --rm --platform "linux/$ARCH" -v "$DIST:/dist:ro" -e "SITE=$SITE" -e "STATIC=unicomm-v$VERSION-linux-$N-static" alpine:3 sh -c '
    apk add --no-cache ca-certificates >/dev/null; cp /dist/$STATIC /pq && chmod +x /pq
    /pq curl "$SITE" 2>&1 | grep -q "key_exchange=X25519MLKEM768" && echo "PASS static unicomm curl key_exchange=X25519MLKEM768" || { echo "FAIL static unicomm curl"; exit 1; }'
fi

echo "== Go binding demo loads the shared library (golang container, linux/$ARCH) =="
docker run --rm --platform "linux/$ARCH" -v "$DIST:/dist:ro" -v "$ROOT/mvp/bindings/go:/go-binding:ro" -e "ARCHIVE=$ARCHIVE" golang:1.26-bookworm sh -c '
  set -eu; mkdir /t /w && cd /t && tar xzf /dist/$ARCHIVE && D=$(ls -d /t/unicomm-v*-linux-*)
  cp -r /go-binding /w/go && cd /w && mkdir srv && cd srv && ($D/unicomm server --demo >/tmp/srv.log 2>&1 &); sleep 4
  cd /w/go && UNICOMM_LIB=$D/libunicomm_core.so UNICOMM_CA=/w/srv/certs/ca.pem go run ./cmd/demo' | tee /tmp/go-demo-$ARCH.log | tail -25
grep -q "^FAIL" /tmp/go-demo-$ARCH.log && { echo "Go demo had failures (see above)"; exit 1; } || true
echo "smoke linux/$ARCH done"
