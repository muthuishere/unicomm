#!/bin/sh
# Trust the MVP's local CA once (macOS), so https://localhost:8443 and :8444 open without warnings.
# Undo: sudo security delete-certificate -c "UniComm PQ MVP Local CA" /Library/Keychains/System.keychain
set -e
cd "$(dirname "$0")"
[ -f certs/ca.pem ] || { echo "start the server once first (it creates certs/ca.pem)"; exit 1; }
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain certs/ca.pem
echo "trusted. Restart the browser (Firefox: set security.enterprise_roots.enabled=true)."
