#!/bin/sh
# (Re)create the public demo container on the box, hardened. Run ON the box from /opt/unicomm/src after:
#   docker build -f deploy/site/Dockerfile -t unicomm-site:latest .
# Host network is kept on purpose: the per-IP rate limits, the in-app jail and fail2ban need the real client address.
# Container: no capabilities except binding 80/443, no privilege escalation, read-only root, memory/pid/cpu caps, rotated logs,
# and only this domain's certificate (not the ACME account key) mounted.
set -eu
D=${DOMAIN:-muthuishere.website}; L=/etc/letsencrypt
docker rm -f unicomm-site >/dev/null 2>&1 || true
docker run -d --name unicomm-site --network host --restart unless-stopped \
  --cap-drop ALL --cap-add NET_BIND_SERVICE --security-opt no-new-privileges --read-only --tmpfs /tmp \
  --memory 1g --pids-limit 256 --cpus 2 --log-opt max-size=50m --log-opt max-file=3 \
  -v $L/live/$D:$L/live/$D:ro -v $L/archive/$D:$L/archive/$D:ro \
  -v /var/lib/unicomm/certs:/var/lib/unicomm/certs -v /var/lib/unicomm/media:/var/lib/unicomm/media:ro \
  unicomm-site:latest --public --https-port 443 --http-port 80 --demo-insecure --profile cnsa2 \
  --cert $L/live/$D/fullchain.pem --key $L/live/$D/privkey.pem \
  --domain $D,www.$D,pq.$D --cert-dir /var/lib/unicomm/certs --media-dir /var/lib/unicomm/media
