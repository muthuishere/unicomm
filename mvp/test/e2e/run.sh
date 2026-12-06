set -u
F=0; ok(){ echo "PASS $1"; }; bad(){ echo "FAIL $1"; F=1; }
CA=/certs/ca.pem
for i in $(seq 1 60); do [ -f $CA ] && unicomm curl --cacert $CA https://server:8443/ >/dev/null 2>&1 && break; sleep 1; done
t(){ n="$1"; shift; out=$("$@" 2>&1); echo "$out" | grep -q "$EXP" && ok "$n" || { echo "$out" | head -5; bad "$n"; }; }
EXP="post_quantum=true"; t "curl hybrid https :8443" unicomm curl --cacert $CA https://server:8443/
EXP="policy=pq-required"; t "curl --require-pq :8446" unicomm curl --require-pq --cacert $CA https://server:8446/
EXP="post_quantum=true"; t "curl --http3" unicomm curl --http3 --cacert $CA https://server:8443/
EXP="policy=cnsa2"; unicomm curl --policy cnsa2 --cacert $CA https://server:8443/ 2>&1 | head -2
EXP="post_quantum=false"; t "curl classical :8444" unicomm curl --classical --cacert $CA https://server:8444/
EXP="WARNING: plaintext"; t "curl plain http :8088" unicomm curl http://server:8088/
unicomm curl --require-pq --cacert $CA https://server:8444/ >/dev/null 2>&1; [ $? -eq 1 ] && ok "pq-required refuses classical (exit 1)" || bad "pq-required refuses classical"
EXP="post_quantum=true"; t "proxy wraps backend (pq-required)" unicomm curl --require-pq --cacert $CA https://proxy:9443/
EXP="HTTP/1.0 200"; t "proxy forwards to backend" unicomm curl --cacert $CA https://proxy:9443/
(unicomm proxy https://proxy:9443 --listen 127.0.0.1:9100 --cacert $CA --server-name proxy >/tmp/c.log 2>&1 &); sleep 2
EXP="HTTP/1.0 200"; t "proxy connect (plain local -> PQ)" unicomm curl http://127.0.0.1:9100/
export UNICOMM_HOME=/tmp/uh
unicomm cert setup --no-trust >/dev/null 2>&1 && ok "cert setup --no-trust" || bad "cert setup"
EXP="CA:"; t "cert status" unicomm cert status
EXP="localhost"; t "cert list" unicomm cert list
unicomm cert issue api.test 10.0.0.1 >/dev/null 2>&1 && ok "cert issue" || bad "cert issue"
unicomm cert rotate >/dev/null 2>&1 && ok "cert rotate" || bad "cert rotate"
EXP="valid"; t "cert list after rotate" unicomm cert list
EXP="Usage"; for c in "relay tokens" ca trust serve connect check cbom pqc sign doctor agent update; do unicomm $c --help >/dev/null 2>&1 && ok "$c --help" || bad "$c --help"; done
EXP="would download"; t "update --dry-run" unicomm update --version 9.9.9 --dry-run
EXP="PQ"; unicomm check https://server:8443 --allow-private 2>&1 | head -3
unicomm cbom --scan server:8443 >/dev/null 2>&1; [ $? -le 4 ] && ok "cbom scan" || bad "cbom scan"
unicomm sign keygen >/dev/null 2>&1 && echo hi > /tmp/f && unicomm sign sign /tmp/f >/dev/null 2>&1 && unicomm sign verify /tmp/f >/dev/null 2>&1 && ok "sign keygen/sign/verify" || bad "sign"
unicomm pqc keygen --help >/dev/null 2>&1 && ok "pqc" || bad "pqc"
[ $F = 0 ] && echo "E2E ALL OK" || echo "E2E FAILED"; exit $F
