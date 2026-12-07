#!/bin/sh
# unicomm installer for macOS and Linux: one binary, "unicomm", on your PATH.
#   ./install.sh                 install the latest release (SHA256-verified) and put unicomm on PATH
#   ./install.sh --setup         ... then run `unicomm cert setup` (local CA, localhost cert, OS/browser trust; sudo)
#   ./install.sh --version 0.1.3 install a specific version
#   ./install.sh --uninstall     remove trust, the binary and the PATH entries (keeps ~/.unicomm unless --purge)
# curl -fsSL https://github.com/muthuishere/unicomm/releases/latest/download/install.sh | sh -s -- --setup
# Source: GitHub Releases of muthuishere/unicomm (override: UNICOMM_DOWNLOAD_BASE=<url or dir with the archive + SHA256SUMS>).
# From a release archive (unicomm next to this script) or a repo checkout (cargo) it installs without downloading.
# Env: UNICOMM_BIN_DIR (default ~/.unicomm/bin), UNICOMM_LINK_DIR (default /usr/local/bin, used only if writable).
set -eu
REPO="muthuishere/unicomm"
BIN_DIR="${UNICOMM_BIN_DIR:-$HOME/.unicomm/bin}"
LINK_DIR="${UNICOMM_LINK_DIR:-/usr/local/bin}"
HERE="$(cd "$(dirname "$0")" && pwd)"
MODE="install"; PURGE=0; VERSION="${UNICOMM_VERSION:-}"
while [ $# -gt 0 ]; do case "$1" in
  --setup) MODE=setup;; --uninstall) MODE=uninstall;; --purge) PURGE=1;;
  --version) shift; VERSION="${1:?--version needs a value}";;
  -h|--help) sed -n '2,10p' "$0"; exit 0;; *) echo "unknown option $1" >&2; exit 2;; esac; shift; done
MARK="# added by unicomm installer"

if [ "$MODE" = uninstall ]; then
  U="$BIN_DIR/unicomm"; [ -x "$U" ] || U="$(command -v unicomm 2>/dev/null || true)"
  [ -n "$U" ] && "$U" cert remove || true
  rm -f "$BIN_DIR/unicomm" "$BIN_DIR/libunicomm_core".* "$LINK_DIR/unicomm" 2>/dev/null || true
  SHELL="${SHELL:-}"   # unset in minimal containers; set -u would abort here
for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.profile"; do
    [ -f "$rc" ] && grep -q "$MARK" "$rc" && { grep -v "$MARK" "$rc" > "$rc.tmp" && cat "$rc.tmp" > "$rc"; rm -f "$rc.tmp"; }
  done
  [ "$PURGE" = 1 ] && rm -rf "$HOME/.unicomm" && echo "removed ~/.unicomm (CA and certs)"
  echo "uninstalled"; exit 0
fi

os="$(uname -s)"; arch="$(uname -m)"
case "$os-$arch" in
  Darwin-arm64) plat=macos-arm64;; Linux-x86_64|Linux-amd64) plat=linux-x64;; Linux-aarch64|Linux-arm64) plat=linux-arm64;;
  *) plat="";; esac
sha256() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi; }

mkdir -p "$BIN_DIR"
SRC=""   # directory holding unicomm (+ libunicomm_core.*)
if [ -x "$HERE/unicomm" ]; then
  SRC="$HERE"; echo "installing from this release archive"
elif [ -n "${UNICOMM_DOWNLOAD_BASE:-}" ] || [ -n "$VERSION" ] || [ ! -f "$HERE/../Cargo.toml" ]; then
  [ -n "$plat" ] || { echo "no release build for $os/$arch; build from source with cargo" >&2; exit 1; }
  if [ -z "$VERSION" ]; then
    VERSION="$(curl -fsSL "https://api.github.com/repos/$REPO/releases/latest" | sed -n 's/.*"tag_name": *"v\{0,1\}\([^"]*\)".*/\1/p' | head -1)"
    [ -n "$VERSION" ] || { echo "could not find the latest release of $REPO" >&2; exit 1; }
  fi
  VERSION="${VERSION#v}"
  BASE="${UNICOMM_DOWNLOAD_BASE:-https://github.com/$REPO/releases/download/v$VERSION}"
  N="unicomm-v$VERSION-$plat"; T="$(mktemp -d)"; trap 'rm -rf "$T"' EXIT
  fetch() { case "$BASE" in http*) curl -fsSL "$BASE/$1" -o "$T/$1";; *) cp "$BASE/$1" "$T/$1";; esac; }
  echo "downloading $BASE/$N.tar.gz"
  fetch "$N.tar.gz"; fetch SHA256SUMS
  want="$(awk -v f="$N.tar.gz" '$2==f || $2=="*"f {print $1}' "$T/SHA256SUMS" | head -1)"
  [ -n "$want" ] || { echo "$N.tar.gz is not listed in SHA256SUMS" >&2; exit 1; }
  [ "$(sha256 "$T/$N.tar.gz")" = "$want" ] || { echo "SHA256 mismatch for $N.tar.gz: refusing to install" >&2; exit 1; }
  echo "sha256 ok"
  # Optional ML-DSA-87 check of SHA256SUMS with an ALREADY-installed unicomm and UNICOMM_SIGN_PUBKEY (first install: sha256 only).
  if [ -n "${UNICOMM_SIGN_PUBKEY:-}" ] && fetch SHA256SUMS.sig 2>/dev/null; then
    old="$(command -v unicomm 2>/dev/null || true)"; [ -n "$old" ] || { [ -x "$BIN_DIR/unicomm" ] && old="$BIN_DIR/unicomm"; }
    if [ -n "$old" ]; then "$old" sign verify "$T/SHA256SUMS" --sig "$T/SHA256SUMS.sig" --pubkey "$UNICOMM_SIGN_PUBKEY" || { echo "signature check FAILED: refusing to install" >&2; exit 1; }
    else echo "WARNING: SHA256SUMS.sig present but no installed unicomm to verify it: sha256 only"; fi
  fi
  tar -xzf "$T/$N.tar.gz" -C "$T"; SRC="$T/$N"
else
  command -v cargo >/dev/null 2>&1 || { echo "cargo not found: install Rust (https://rustup.rs) or use a release" >&2; exit 1; }
  (cd "$HERE/.." && cargo build --release --bin unicomm); SRC="$HERE/../target/release"
fi

install -m 0755 "$SRC/unicomm" "$BIN_DIR/unicomm"
for l in "$SRC"/libunicomm_core.*; do [ -f "$l" ] && cp "$l" "$BIN_DIR/"; done
[ "$(uname -s)" = Darwin ] && xattr -d com.apple.quarantine "$BIN_DIR/unicomm" 2>/dev/null || true
echo "installed: $BIN_DIR/unicomm ($("$BIN_DIR/unicomm" --version))"

# PATH: symlink into LINK_DIR when writable without sudo, and always add BIN_DIR to the shell profiles (idempotent).
if [ -d "$LINK_DIR" ] && [ -w "$LINK_DIR" ]; then ln -sf "$BIN_DIR/unicomm" "$LINK_DIR/unicomm" && echo "linked $LINK_DIR/unicomm"; fi
SHELL="${SHELL:-}"   # unset in minimal containers; set -u would abort here
for rc in "$HOME/.zshrc" "$HOME/.bashrc" "$HOME/.profile"; do
  case "$rc" in */.zshrc) [ "${SHELL##*/}" = zsh ] || [ -f "$rc" ] || continue;; */.bashrc) [ "${SHELL##*/}" = bash ] || [ -f "$rc" ] || continue;; esac
  grep -q "$MARK" "$rc" 2>/dev/null || { printf '\nexport PATH="%s:$PATH" %s\n' "$BIN_DIR" "$MARK" >> "$rc"; echo "added $BIN_DIR to PATH in $rc"; }
done
case ":$PATH:" in *":$BIN_DIR:"*) ;; *) echo "open a new terminal (or: export PATH=\"$BIN_DIR:\$PATH\") to use: unicomm";; esac

if [ "$MODE" = setup ]; then "$BIN_DIR/unicomm" cert setup && "$BIN_DIR/unicomm" doctor; fi
