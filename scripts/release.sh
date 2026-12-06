#!/bin/sh
# Assemble every release artifact into dist/v<version>/: macOS arm64, Linux x64 + arm64, Windows x64, SHA256SUMS,
# and ML-DSA-87 signatures if a signing key is configured. Local only: no tag, no GitHub release, no upload.
#   scripts/release.sh [--skip macos|linux|windows]... [--no-sign] [--no-smoke]
# macOS: native cargo build (needs an Apple-silicon Mac). Linux: scripts/release-linux.sh (Docker).
# Windows: cargo-xwin cross build (x86_64-pc-windows-msvc); skipped with a notice if cargo-xwin is missing.
# Signing: `unicomm sign` uses the key in $UNICOMM_HOME/signing (default ~/.unicomm/signing). The release key is an owner
# decision (issue #5): with no key present, signing is skipped and the notice says so. Never run keygen from here.
set -eu
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/mvp/Cargo.toml" | head -1)"
DIST="$ROOT/dist/v$VERSION"
SKIP=" "; SIGN=1; SMOKE=1
while [ $# -gt 0 ]; do case "$1" in
  --skip) shift; SKIP="$SKIP$1 ";; --no-sign) SIGN=0;; --no-smoke) SMOKE=0;;
  -h|--help) sed -n '2,9p' "$0"; exit 0;; *) echo "unknown option $1" >&2; exit 2;; esac; shift; done
skipped() { case "$SKIP" in *" $1 "*) return 0;; esac; return 1; }
mkdir -p "$DIST"
# Reproducible-ish archives: sorted names, root:root, fixed mtime (GNU tar only on Linux; bsdtar flags on macOS).
stage() { # stage <dir> <bin-dir> <ext>
  d="$1"; rm -rf "$d"; mkdir -p "$d/include"
  cp "$2/unicomm$3" "$d/unicomm$3"   # ONE CLI: unicomm curl|server|cert|proxy|relay|update|check|cbom|pqc|sign|doctor|agent
  cp "$ROOT/mvp/install/install.sh" "$ROOT/mvp/install/install.cmd" "$ROOT/mvp/install/install.ps1" "$d/"; chmod +x "$d/install.sh"
  cp "$ROOT/LICENSE" "$ROOT/README.md" "$ROOT/scripts/BINDINGS.txt" "$d/"; cp "$ROOT/mvp/include/unicomm.h" "$d/include/"
}

if ! skipped macos; then
  if [ "$(uname -s)-$(uname -m)" = "Darwin-arm64" ]; then
    echo "== macOS arm64 =="
    (cd "$ROOT/mvp" && cargo build --release --locked)
    n="unicomm-v$VERSION-macos-arm64"; w="$(mktemp -d)"; stage "$w/$n" "$ROOT/mvp/target/release" ""
    cp "$ROOT/mvp/target/release/libunicomm_core.dylib" "$w/$n/"
    strip -x "$w/$n/unicomm" "$w/$n/libunicomm_core.dylib" 2>/dev/null || true
    (cd "$w" && tar --uid 0 --gid 0 -czf "$DIST/$n.tar.gz" "$n"); rm -rf "$w"
  else echo "macOS arm64: skipped (not an Apple-silicon Mac)"; fi
fi

if ! skipped linux; then
  if [ "$SMOKE" = 1 ]; then "$ROOT/scripts/release-linux.sh"; else "$ROOT/scripts/release-linux.sh" --no-smoke; fi
fi

if ! skipped windows; then
  if command -v cargo-xwin >/dev/null 2>&1; then
    echo "== Windows x64 (cargo-xwin) =="
    (cd "$ROOT/mvp" && cargo xwin build --release --locked --target x86_64-pc-windows-msvc \
        --bin unicomm)
    n="unicomm-v$VERSION-windows-x64"; w="$(mktemp -d)"; stage "$w/$n" "$ROOT/mvp/target/x86_64-pc-windows-msvc/release" ".exe"
    cp "$ROOT/mvp/target/x86_64-pc-windows-msvc/release/unicomm_core.dll" "$w/$n/"
    rm -f "$DIST/$n.zip"; (cd "$w" && zip -qr "$DIST/$n.zip" "$n"); rm -rf "$w"
  else echo "Windows x64: skipped (cargo-xwin not installed)"; fi
fi

echo "== installers (also published as standalone release assets) =="
cp "$ROOT/mvp/install/install.sh" "$ROOT/mvp/install/install.cmd" "$ROOT/mvp/install/install.ps1" "$DIST/"
echo "== SHA256SUMS =="
(cd "$DIST" && rm -f SHA256SUMS SHA256SUMS.sig && for f in unicomm-v$VERSION-*.tar.gz unicomm-v$VERSION-*.zip unicomm-v$VERSION-*-static install.sh install.cmd install.ps1; do [ -f "$f" ] && shasum -a 256 "$f" >> SHA256SUMS; done; cat SHA256SUMS)

if [ "$SIGN" = 1 ]; then
  U="$ROOT/mvp/target/release/unicomm"; [ -x "$U" ] || U="$(command -v unicomm || true)"
  if [ -n "$U" ] && "$U" sign pubkey >/dev/null 2>&1; then
    echo "== signing (ML-DSA-87, key in ${UNICOMM_HOME:-~/.unicomm}/signing) =="
    for f in "$DIST"/SHA256SUMS "$DIST"/unicomm-v$VERSION-*.tar.gz "$DIST"/unicomm-v$VERSION-*.zip; do
      [ -f "$f" ] && "$U" sign sign "$f"
    done
    echo "publish the public key out of band; verify: unicomm sign verify <file> --sig <file>.sig --pubkey <key>"
  else echo "signing: skipped (no ML-DSA-87 signing key configured; the release key is an owner decision, issue #5)"; fi
else echo "signing: skipped (--no-sign)"; fi
echo "== done: $DIST =="; ls -l "$DIST"
