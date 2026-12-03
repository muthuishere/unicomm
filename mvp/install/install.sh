#!/bin/sh
# unicomm installer for macOS and Linux.
#   ./install.sh                 install the unicomm CLI
#   ./install.sh --setup         install, create the local CA, trust it (sudo), issue a localhost cert
#   ./install.sh --uninstall     remove trust, remove the CLI (keeps ~/.unicomm unless --purge)
# Prebuilt binaries: set UNICOMM_DOWNLOAD_BASE=https://host/path (expects unicomm-<os>-<arch>).
# Otherwise it builds from this repo with cargo.
set -eu
BIN_DIR="${UNICOMM_BIN_DIR:-$HOME/.unicomm/bin}"
HERE="$(cd "$(dirname "$0")" && pwd)"
MODE="install"; PURGE=0
for a in "$@"; do case "$a" in --setup) MODE=setup;; --uninstall) MODE=uninstall;; --purge) PURGE=1;; -h|--help) sed -n '2,8p' "$0"; exit 0;; esac; done

os="$(uname -s | tr '[:upper:]' '[:lower:]')"; arch="$(uname -m)"
case "$arch" in x86_64|amd64) arch=amd64;; arm64|aarch64) arch=arm64;; esac

if [ "$MODE" = uninstall ]; then
  if command -v unicomm >/dev/null 2>&1 || [ -x "$BIN_DIR/unicomm" ]; then
    "${BIN_DIR}/unicomm" trust uninstall || unicomm trust uninstall || true
  fi
  rm -f "$BIN_DIR/unicomm" "$BIN_DIR/pqcurl"
  [ "$PURGE" = 1 ] && rm -rf "$HOME/.unicomm" && echo "removed ~/.unicomm (CA and certs)"
  echo "uninstalled"; exit 0
fi

mkdir -p "$BIN_DIR"
# Release signatures (ML-DSA-87): verified with an ALREADY-INSTALLED unicomm against UNICOMM_SIGN_PUBKEY
# (base64 or a file). Bootstrap: on a first install there is no trusted verifier yet, so only sha256 is checked.
VERIFIER=""
if [ -n "${UNICOMM_DOWNLOAD_BASE:-}" ]; then
  old="$(command -v unicomm 2>/dev/null || true)"; [ -z "$old" ] && [ -x "$BIN_DIR/unicomm" ] && old="$BIN_DIR/unicomm"
  if [ -n "$old" ] && "$old" sign --help >/dev/null 2>&1; then VERIFIER="$(mktemp)"; cp "$old" "$VERIFIER"; chmod +x "$VERIFIER"; fi
fi
if [ -n "${UNICOMM_DOWNLOAD_BASE:-}" ]; then
  for b in unicomm pqcurl; do
    url="$UNICOMM_DOWNLOAD_BASE/$b-$os-$arch"
    echo "downloading $url"
    curl -fsSL "$url" -o "$BIN_DIR/$b"
    if curl -fsSL "$url.sha256" -o "$BIN_DIR/$b.sha256" 2>/dev/null; then
      (cd "$BIN_DIR" && expected="$(cut -d' ' -f1 "$b.sha256")" && actual="$(shasum -a 256 "$b" | cut -d' ' -f1)" && [ "$expected" = "$actual" ]) || { echo "checksum mismatch for $b"; exit 1; }
      rm -f "$BIN_DIR/$b.sha256"
    fi
    if curl -fsSL "$url.sig" -o "$BIN_DIR/$b.sig" 2>/dev/null; then
      if [ -n "$VERIFIER" ] && [ -n "${UNICOMM_SIGN_PUBKEY:-}" ]; then
        "$VERIFIER" sign verify "$BIN_DIR/$b" --sig "$BIN_DIR/$b.sig" --pubkey "$UNICOMM_SIGN_PUBKEY" || { rm -f "$BIN_DIR/$b" "$BIN_DIR/$b.sig"; echo "ML-DSA-87 signature check FAILED for $b: refusing to install"; exit 1; }
      else
        echo "WARNING: $b.sig found but not verified (first install has no trusted unicomm, or UNICOMM_SIGN_PUBKEY unset): sha256 only. Re-run this installer after install with UNICOMM_SIGN_PUBKEY set to verify."
      fi
      rm -f "$BIN_DIR/$b.sig"
    fi
    chmod +x "$BIN_DIR/$b"
  done
  [ -n "$VERIFIER" ] && rm -f "$VERIFIER"
else
  command -v cargo >/dev/null 2>&1 || { echo "cargo not found: install Rust (https://rustup.rs) or set UNICOMM_DOWNLOAD_BASE"; exit 1; }
  (cd "$HERE/.." && cargo build --release --bin unicomm --bin pqcurl)
  cp "$HERE/../target/release/unicomm" "$HERE/../target/release/pqcurl" "$BIN_DIR/"
fi
echo "installed: $BIN_DIR/unicomm, $BIN_DIR/pqcurl"
case ":$PATH:" in *":$BIN_DIR:"*) ;; *) echo "add to PATH:  export PATH=\"$BIN_DIR:\$PATH\"";; esac

if [ "$MODE" = setup ]; then
  "$BIN_DIR/unicomm" ca init
  "$BIN_DIR/unicomm" trust install
  "$BIN_DIR/unicomm" cert issue localhost 127.0.0.1 ::1
  "$BIN_DIR/unicomm" doctor
fi
