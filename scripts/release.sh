#!/bin/sh
# Assemble every release artifact into dist/v<version>/: macOS arm64, Linux x64 + arm64, Windows x64, SHA256SUMS,
# and ML-DSA-87 signatures if a signing key is configured. Local only: no tag, no GitHub release, no upload.
#   scripts/release.sh [--skip macos|linux|windows]... [--no-sign] [--no-smoke]
# macOS: native cargo build (needs an Apple-silicon Mac). Linux: scripts/release-linux.sh (Docker).
# Windows: cargo-xwin cross build (x86_64 and aarch64 pc-windows-msvc); each skipped with a notice if cargo-xwin is missing.
# Windows arm64 also needs LLVM (brew install llvm) for clang-cl; scripts/xwin-shim/clang bridges cargo-xwin and cc-rs.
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
  for b in pq-mvp pqcurl unicomm unicomm-relay; do cp "$2/$b$3" "$d/$b$3"; done
  cp "$ROOT/LICENSE" "$ROOT/README.md" "$ROOT/scripts/BINDINGS.txt" "$d/"; cp "$ROOT/mvp/include/unicomm.h" "$d/include/"
}

if ! skipped macos; then
  if [ "$(uname -s)-$(uname -m)" = "Darwin-arm64" ]; then
    echo "== macOS arm64 =="
    (cd "$ROOT/mvp" && cargo build --release --locked)
    n="unicomm-v$VERSION-macos-arm64"; w="$(mktemp -d)"; stage "$w/$n" "$ROOT/mvp/target/release" ""
    cp "$ROOT/mvp/target/release/libunicomm_core.dylib" "$w/$n/"
    strip -x "$w/$n/pq-mvp" "$w/$n/pqcurl" "$w/$n/unicomm" "$w/$n/unicomm-relay" "$w/$n/libunicomm_core.dylib" 2>/dev/null || true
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
        --bin pq-mvp --bin pqcurl --bin unicomm --bin unicomm-relay)
    n="unicomm-v$VERSION-windows-x64"; w="$(mktemp -d)"; stage "$w/$n" "$ROOT/mvp/target/x86_64-pc-windows-msvc/release" ".exe"
    cp "$ROOT/mvp/target/x86_64-pc-windows-msvc/release/unicomm_core.dll" "$w/$n/"
    rm -f "$DIST/$n.zip"; (cd "$w" && zip -qr "$DIST/$n.zip" "$n"); rm -rf "$w"
  else echo "Windows x64: skipped (cargo-xwin not installed)"; fi
fi

if ! skipped windows-arm64; then
  LLVM_BIN="${LLVM_BIN:-/opt/homebrew/opt/llvm/bin}"
  if command -v cargo-xwin >/dev/null 2>&1 && [ -x "$LLVM_BIN/clang-cl" ]; then
    echo "== Windows arm64 (cargo-xwin) =="
    rustup target add aarch64-pc-windows-msvc >/dev/null 2>&1 || true
    (cd "$ROOT/mvp" && PATH="$ROOT/scripts/xwin-shim:$LLVM_BIN:$PATH" LLVM_BIN="$LLVM_BIN" cargo xwin build --release --locked --target aarch64-pc-windows-msvc \
        --bin pq-mvp --bin pqcurl --bin unicomm --bin unicomm-relay --lib)
    n="unicomm-v$VERSION-windows-arm64"; w="$(mktemp -d)"; stage "$w/$n" "$ROOT/mvp/target/aarch64-pc-windows-msvc/release" ".exe"
    cp "$ROOT/mvp/target/aarch64-pc-windows-msvc/release/unicomm_core.dll" "$w/$n/"
    rm -f "$DIST/$n.zip"; (cd "$w" && zip -qr "$DIST/$n.zip" "$n"); rm -rf "$w"
  else echo "Windows arm64: skipped (needs cargo-xwin and LLVM clang-cl at $LLVM_BIN)"; fi
fi

echo "== SHA256SUMS =="
(cd "$DIST" && rm -f SHA256SUMS SHA256SUMS.sig && for f in unicomm-v$VERSION-*.tar.gz unicomm-v$VERSION-*.zip pqcurl-v$VERSION-*; do [ -f "$f" ] && shasum -a 256 "$f" >> SHA256SUMS; done; cat SHA256SUMS)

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
