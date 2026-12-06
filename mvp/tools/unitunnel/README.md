# unitunnel

Our own ngrok / cloudflared alternative. `unitunnel http 3000 --name myapp --server wss://tunnel.example.com` exposes a local port at
`https://myapp.tunnel.example.com` through a `unicomm-relay` in tunnel mode, with post-quantum key exchange (X25519MLKEM768) on the
client leg. Design, threat model and deployment sketch: [docs/adr/0022-unitunnel.md](../../../docs/adr/0022-unitunnel.md).

Pure Go, CGO off, go 1.26. One static binary; builds for darwin, linux, windows and android/arm64.

```
unitunnel http <port> --name <name> --server wss://HOST[:PORT] (--token-file FILE | $UNITUNNEL_TOKEN)
          [--policy hybrid|pq-required] [--host 127.0.0.1] [--host-header H] [--public-url https://{name}.zone] [--public-port N]
          [--ca ca.pem] [--dns 1.1.1.1:53] [--heartbeat 5s] [--max-backoff 30s] [--quiet]
```

It prints the public URL, the negotiated key exchange (`X25519MLKEM768 (post-quantum)`), state changes (connecting / online / offline: reason),
then one line per request (time, method, path, status, duration, bytes, client) and a line when a WebSocket opens and closes. It reconnects with
backoff; a 401/403/404 from the relay (revoked or rotated token, unknown name) is final: it prints why and exits 1.

## Server side (names and tokens)
```
unicomm-relay tokens add myapp --file tokens.json --out myapp.token     # token shown once; the file holds only sha256
unicomm-relay tokens list|rotate|revoke ...
unicomm-relay --listen 0.0.0.0:8443 --public-listen 0.0.0.0:443 --zone tunnel.example.com --tokens-file tokens.json \
              --cert fullchain.pem --key key.pem --policy hybrid --public-policy hybrid
```

## Test and demo
```
cd mvp && cargo build --release --bin unicomm-relay     # e2e uses mvp/target/release/unicomm-relay (or $RELAY_BIN)
cd tools/unitunnel && CGO_ENABLED=0 go test ./e2e -count=1 -v
sh scripts/demo.sh                                      # relay + app + unitunnel + curl, WebSocket echo, 100 concurrent, revoke, latency
sh scripts/build-all.sh                                 # cross-compile matrix into ./dist
```
`e2e/` starts the real relay (self-signed test CA, wss, a wildcard certificate for `*.tunnel.localhost`, hybrid or pq-required) and the real
`unitunnel` binary against a local app, and drives it with a client that resolves every name to the relay (like `curl --resolve`).

`internal/goclient` is a verbatim copy of `mvp/relay/goclient`; see its VENDORED.md.
