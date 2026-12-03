#!/bin/sh
# certs.sh: make UniComm's local certificates work in your browser and on your machine.
#   ./certs.sh install [CA.pem]          trust a CA (default: the demo server's certs/ca.pem) in the OS store (+ NSS/Firefox if certutil exists)
#   ./certs.sh remove  [CA.pem]          untrust it again (matched by SHA-256 fingerprint, nothing else is touched)
#   ./certs.sh status  [CA.pem]          is it trusted?
#   ./certs.sh add <name...> [--out DIR] issue a cert for any names/IPs from the unicomm CA (~/.unicomm), trusting that CA if needed
#   ./certs.sh list                      certificates issued by the unicomm CA
# install/remove need sudo (macOS System keychain, Linux anchors). Restart the browser afterwards.
# Never prints private keys.
set -e
cd "$(dirname "$0")"
DIR=$(pwd)
cmd=${1:-help}; [ $# -gt 0 ] && shift

unicomm_bin() {
  if command -v unicomm >/dev/null 2>&1; then echo unicomm; return; fi
  [ -x "$DIR/target/release/unicomm" ] || cargo build --release --bin unicomm >&2
  echo "$DIR/target/release/unicomm"
}
ca_file() {
  f=${1:-$DIR/certs/ca.pem}
  [ -f "$f" ] || { echo "no CA at $f (start pq-mvp once, or pass a CA file)" >&2; exit 1; }
  echo "$f"
}
fp() { openssl x509 -in "$1" -noout -fingerprint -sha256 | sed 's/.*=//; s/://g'; }
sha1() { openssl x509 -in "$1" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g'; }
cn() { openssl x509 -in "$1" -noout -subject | sed 's/.*CN *= *//; s/,.*//'; }
nssdb="$HOME/.pki/nssdb"

nss() { # $1=add|del  $2=ca  $3=nick
  command -v certutil >/dev/null 2>&1 || return 0
  dbs="$( [ -d "$nssdb" ] && echo "sql:$nssdb")"
  for p in "$HOME"/Library/Application\ Support/Firefox/Profiles/* "$HOME"/.mozilla/firefox/*.*; do [ -f "$p/cert9.db" ] && dbs="$dbs
sql:$p"; done
  echo "$dbs" | while IFS= read -r d; do [ -n "$d" ] || continue
    if [ "$1" = add ]; then certutil -d "$d" -A -t "C,," -n "$3" -i "$2" && echo "  NSS: trusted in $d"
    else certutil -d "$d" -D -n "$3" 2>/dev/null && echo "  NSS: removed from $d"; fi; done
}

trusted() {
  case "$(uname)" in
    Darwin) security find-certificate -a -Z /Library/Keychains/System.keychain 2>/dev/null | grep -qi "$(sha1 "$1")" ;;
    Linux)  ls /usr/local/share/ca-certificates/unicomm-"$(fp "$1" | cut -c1-16)".crt /etc/pki/ca-trust/source/anchors/unicomm-"$(fp "$1" | cut -c1-16)".crt 2>/dev/null | grep -q . ;;
    *) return 1 ;;
  esac
}

install_ca() {
  ca=$(ca_file "$1"); name="unicomm-$(fp "$ca" | cut -c1-16)"
  echo "trusting \"$(cn "$ca")\" ($ca)"
  case "$(uname)" in
    Darwin) sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain "$ca" ;;
    Linux)
      if [ -d /usr/local/share/ca-certificates ]; then sudo cp "$ca" "/usr/local/share/ca-certificates/$name.crt"; sudo update-ca-certificates
      elif [ -d /etc/pki/ca-trust/source/anchors ]; then sudo cp "$ca" "/etc/pki/ca-trust/source/anchors/$name.crt"; sudo update-ca-trust
      else echo "unknown distro: copy $ca into your anchor dir"; exit 1; fi ;;
    MINGW*|MSYS*|CYGWIN*) certutil.exe -addstore -f Root "$ca" ;;
    *) echo "unsupported OS"; exit 1 ;;
  esac
  nss add "$ca" "$name"
  echo "done. Restart the browser (Chrome/Edge/Safari use the OS store; Firefox via NSS or security.enterprise_roots.enabled)."
}

remove_ca() {
  ca=$(ca_file "$1"); name="unicomm-$(fp "$ca" | cut -c1-16)"
  echo "removing trust for \"$(cn "$ca")\""
  case "$(uname)" in
    Darwin) sudo security delete-certificate -Z "$(sha1 "$ca")" /Library/Keychains/System.keychain || echo "  not in the System keychain" ;;
    Linux)
      for f in "/usr/local/share/ca-certificates/$name.crt" "/etc/pki/ca-trust/source/anchors/$name.crt"; do [ -f "$f" ] && sudo rm "$f"; done
      command -v update-ca-certificates >/dev/null && sudo update-ca-certificates --fresh >/dev/null
      command -v update-ca-trust >/dev/null && sudo update-ca-trust ;;
    MINGW*|MSYS*|CYGWIN*) certutil.exe -delstore Root "$(sha1 "$ca")" ;;
  esac
  nss del "$ca" "$name"
  echo "done. Restart the browser."
}

case "$cmd" in
  install) install_ca "$1" ;;
  remove|uninstall) remove_ca "$1" ;;
  status) ca=$(ca_file "$1"); if trusted "$ca"; then echo "trusted: $(cn "$ca") ($ca)"; else echo "NOT trusted: $(cn "$ca") ($ca)  -> ./certs.sh install"; exit 1; fi ;;
  add)
    [ $# -gt 0 ] || { echo "usage: ./certs.sh add <name...> [--out DIR]"; exit 2; }
    u=$(unicomm_bin); "$u" ca init >/dev/null
    "$u" cert issue "$@"
    home=${UNICOMM_HOME:-$HOME/.unicomm}
    trusted "$home/ca/ca.pem" || { echo "the unicomm CA is not trusted yet:"; install_ca "$home/ca/ca.pem"; } ;;
  list) "$(unicomm_bin)" cert list ;;
  *) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
