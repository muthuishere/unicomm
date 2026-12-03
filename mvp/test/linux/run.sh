#!/bin/sh
# Runs inside the container as root (no sudo needed). Prints PASS/FAIL lines.
set -u
fail=0
ok()  { echo "PASS $1"; }
bad() { echo "FAIL $1"; fail=1; }
. /etc/os-release; echo "== $PRETTY_NAME =="
unicomm ca init >/dev/null && ok "ca init" || bad "ca init"
unicomm cert issue localhost 127.0.0.1 ::1 --out /srv/certs >/dev/null && ok "cert issue" || bad "cert issue"
unicomm cert list | grep -q "valid" && ok "cert list valid" || bad "cert list"
mkdir -p /root/.pki/nssdb && certutil -N -d sql:/root/.pki/nssdb --empty-password 2>/dev/null
unicomm trust install && ok "trust install" || bad "trust install"
unicomm trust status | tee /tmp/status
grep -q "installed" /tmp/status && ok "trust status: system anchors" || bad "trust status: system anchors"
grep -q "NSS.*trusted" /tmp/status && ok "trust status: NSS" || bad "trust status: NSS"
cd /srv && (pq-mvp --demo-insecure >/tmp/server.log 2>&1 &) ; sleep 2
# system tools trust our CA with no extra flags after trust install
curl -fsS https://localhost:8443/ >/tmp/c1 && ok "system curl trusts CA: $(cat /tmp/c1)" || bad "system curl trust"
kx=$(echo | openssl s_client -connect 127.0.0.1:8443 -servername localhost 2>&1 | grep -i "Negotiated TLS1.3 group" ); echo "openssl $(openssl version): $kx"
echo "$kx" | grep -q MLKEM && ok "openssl negotiates ML-KEM" || echo "INFO openssl here does not offer ML-KEM"
pqcurl --cacert /srv/certs/ca.pem https://localhost:8443/ 2>&1 | grep -q "post_quantum=true" && ok "pqcurl https PQ" || bad "pqcurl https"
pqcurl --cacert /srv/certs/ca.pem --http3 https://localhost:8443/ 2>&1 | grep -q "post_quantum=true" && ok "pqcurl http3 PQ" || bad "pqcurl http3"
pqcurl --cacert /srv/certs/ca.pem wss://localhost:8443/ws -d hi 2>&1 | grep -q "echo: hi" && ok "pqcurl wss" || bad "pqcurl wss"
pqcurl http://localhost:8088/ >/dev/null 2>&1; [ $? -eq 3 ] && ok "plain http (exit 3, not PQ)" || bad "plain http"
pqcurl --cacert /srv/certs/ca.pem https://localhost:8444/ >/dev/null 2>&1 && bad "classical port should refuse PQ-only client" || ok "classical port refuses require-PQ client"
# bundle round trip
export UNICOMM_BUNDLE_PASSPHRASE=container-test-passphrase-1234
unicomm bundle export /tmp/bundle --encrypt >/dev/null && UNICOMM_HOME=/tmp/h2 unicomm bundle import /tmp/bundle --out /tmp/out --name localhost >/dev/null && ok "bundle export/import" || bad "bundle"
unicomm trust uninstall >/dev/null && ok "trust uninstall" || bad "trust uninstall"
unicomm trust status | grep -q "not installed" && ok "trust removed" || bad "trust removed"
curl -fsS https://localhost:8443/ >/dev/null 2>&1 && bad "curl still trusts after uninstall" || ok "system curl rejects after uninstall"
unicomm agent | grep -q "instructions for agents" && ok "unicomm agent" || bad "unicomm agent"
exit $fail
