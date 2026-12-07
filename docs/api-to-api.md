# API-to-API post-quantum exposure (prototype)

Put post-quantum TLS in front of an API you already have, without touching its code. One command of the Rust `unicomm` binary, `unicomm proxy`, covers both directions:

- `unicomm proxy 8080` (a port or an `http://host:port` URL): TLS-terminating reverse proxy. Listens on TLS, talks plain HTTP (or raw TCP) to your service.
- `unicomm proxy https://api.example:8446`: local plain-HTTP (or raw TCP) proxy. Your legacy client calls `http://127.0.0.1:9000` and the request leaves over TLS with the policy you pick.

Status: prototype, not audited. TLS is rustls + aws-lc-rs through the same policy code as the rest of UniComm (hybrid, pq-required, cnsa2). No custom crypto.

## The picture

```
  caller process                    caller host                       network                  callee host                        callee process
 +--------------+  plain HTTP   +------------------+  TLS 1.3, X25519MLKEM768  +------------------+  plain HTTP   +--------------+
 | legacy app   | ------------> | unicomm proxy    | ========================> | unicomm proxy    | ------------> | your API    |
 | (any lang)   | 127.0.0.1:9000| --policy         |   (post-quantum hybrid)   | --policy         | 127.0.0.1:8080| (unchanged) |
 +--------------+               | pq-required      |                           | hybrid|pq-req.   |               +--------------+
        ^   plain only on        +------------------+                           +------------------+  plain only on loopback
        |   loopback / private net                                                      |
        +-- response gets X-UniComm-Key-Exchange / X-UniComm-PQ           adds to the upstream request:
                                                                           X-Forwarded-For, X-Forwarded-Proto,
 Without the local proxy: a PQ-capable client (browser, Go 1.24+, unicomm curl,   X-UniComm-Key-Exchange, X-UniComm-PQ,
 OpenSSL 3.5+) can talk to the wrapped port directly over https / h2 / h3.          X-UniComm-Policy, X-UniComm-Protocol,
                                                                           X-UniComm-Client-Subject (mTLS only)
```

The two plain legs are not encrypted. Keep them on loopback or a private network (same pod, same host, a docker network).

## Wrap a local service: proxy <port>

```
unicomm proxy http://127.0.0.1:8080 --listen 0.0.0.0:8443 \
  --policy hybrid|pq-required|cnsa2 \
  --cert fullchain.pem --key key.pem \
  [--client-ca clients-ca.pem]      # mTLS: require a client certificate signed by this CA
  [--http3]                          # also UDP/8443 (QUIC); not with cnsa2 or --tcp
  [--metrics-path /_unicomm/metrics] # Prometheus counters; shadows an upstream route of that path
  [--tcp]                            # TLS-terminate any TCP service instead of HTTP (target is host:port)
  [--cert-dir certs]                 # dev PKI used when --cert is omitted (same layout as unicomm cert)
```

- HTTP/1.1 and h2 (ALPN), optional HTTP/3. The upstream leg is plain HTTP/1.1 (one TCP connection per request), except for gRPC and `h2c://` upstreams: see "gRPC" below.
- WebSocket upgrade passes through (HTTP/1.1 only; HTTP/2 extended CONNECT and WebSocket over HTTP/3 are not supported).
- Response bodies stream without buffering (SSE, chunked). HTTP/1.1 and h2 request bodies stream too. HTTP/3 request bodies are buffered up to 64 MiB.
- Request headers: hop-by-hop headers dropped; any client-sent `X-UniComm-*`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP` removed and replaced by what the proxy saw. If another load balancer sits in front, its client address is NOT preserved (the proxy is meant to be the edge). `Host` is kept.
- Your service reads `X-UniComm-PQ: true` / `X-UniComm-Key-Exchange: X25519MLKEM768` to log or enforce per request. Only trust them when the service is reachable through the proxy alone.
- Logs: one JSON line per handshake on stdout (the same format as unicomm server: `handshake`, `handshake_refused`), plus a `ready` line with the bound port. A client with no certificate on an mTLS listener shows up as `handshake_refused` with reason `client_cert_required`.
- Without `--cert` it uses the local dev PKI (created in --cert-dir, P-384 CA, leaf for localhost/127.0.0.1/::1). Public domains need a real certificate.

## Reach a PQ API: proxy <url>

```
unicomm proxy https://api.example:8446 --listen 127.0.0.1:9000 \
  --policy hybrid|pq-required|cnsa2 \
  [--cacert ca.pem]                  # trust only this CA (default: OS trust store)
  [--cert client.pem --key client-key.pem]   # mTLS client identity
  [--server-name localhost]          # verify the certificate against this name instead of the host in the target URL
  [--tcp --connect]                  # raw TCP mode, target is host:port
```

- The legacy app calls `http://127.0.0.1:9000/path`; the request goes to the target URL (a path prefix in it is prepended). `Host` is rewritten to the remote host. Request and response bodies stream; WebSocket upgrade passes through.
- Each non-gRPC request opens a new TCP + TLS connection to the remote (no pooling yet; gRPC calls share one pooled h2 connection). A hybrid or PQ handshake costs about +30-40 us CPU and +2.3 KB versus classical (docs/benchmarks.md), but the round trips still add latency on a real network. Do not put it on a hot path of thousands of requests per second without measuring.
- Every response carries `X-UniComm-Key-Exchange`, `X-UniComm-PQ`, `X-UniComm-Policy` so the caller can see what was negotiated.
- **pq-required (and cnsa2) fail closed.** If the server only offers classical key exchange, the legacy app gets `502` with `X-UniComm-Error: PQ_REQUIRED` and a JSON body, and the proxy logs `{"event":"connect_refused","code":"PQ_REQUIRED",...}`. Other codes: `CERT_UNTRUSTED`, `TLS_HANDSHAKE`, `CONNECT`, `TIMEOUT`, `UPSTREAM`.
- **hybrid does not prevent downgrade.** It uses X25519MLKEM768 when the server supports it and falls back to classical otherwise; the response header `X-UniComm-PQ: false` is the only sign. Use pq-required where a downgrade must not happen.
- `--tcp --connect`: the proxy listens on a local TCP port and TLS-wraps every connection to the target `host:port`; the other end must be `unicomm proxy --tcp` (or any TLS terminator). It wraps the whole stream from the first byte, so it works for protocols that do not negotiate TLS themselves: set the client to plain mode (for Postgres, `sslmode=disable` towards the local port; the PQ TLS is the tunnel).
- The listener defaults to loopback. Binding it elsewhere lets anyone who can reach the port call the remote API with this client's identity (the proxy warns on stderr).

## Example 1: Go service calls a Python service

Python service (plain HTTP, unchanged) on host B:

```
python3 -m http.server 8080 --bind 127.0.0.1        # or your Flask/FastAPI app
unicomm proxy http://127.0.0.1:8080 --listen 0.0.0.0:8446 --policy pq-required \
  --cert /etc/unicomm/fullchain.pem --key /etc/unicomm/key.pem
```

Go service on host A. Either call the sidecar (no Go changes beyond the URL):

```
unicomm proxy https://py.internal.example:8446 --listen 127.0.0.1:9000 --policy pq-required
```
```go
resp, err := http.Get("http://127.0.0.1:9000/items")   // plain to the sidecar, PQ TLS to host B
fmt.Println(resp.Header.Get("X-UniComm-Key-Exchange")) // X25519MLKEM768
```

or, with Go 1.24+, use the standard library directly against the wrapped port (Go negotiates X25519MLKEM768 by default; set `tls.Config.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}` to refuse anything else) and skip the local proxy. The Go binding in `bindings/go` does the same with the UniComm error codes.

## Example 2: sidecar in docker-compose

Not run in this repository's tests; the commands it wraps are. Untested compose file, check it before relying on it:

```yaml
services:
  api:                       # your existing service, listens on 8080 inside the network only
    image: myorg/api
    expose: ["8080"]
  pq-edge:                   # the PQ front door
    image: unicomm            # build from this repo's mvp/ (cargo build --release --bin unicomm)
    command: >
      unicomm proxy http://api:8080 --listen 0.0.0.0:8446 --policy pq-required
      --cert /certs/fullchain.pem --key /certs/key.pem
    volumes: ["./certs:/certs:ro"]
    ports: ["8446:8446", "8446:8446/udp"]
  client-app:                # a legacy caller that only speaks http
    image: myorg/client
    environment: { REMOTE_API: "http://pq-out:9000" }
  pq-out:
    image: unicomm
    command: unicomm proxy https://api.partner.example:8446 --listen 0.0.0.0:9000 --policy pq-required
    # 0.0.0.0 is needed so other containers can reach it: keep this on a private compose network, never publish the port
```

## Verify

```
unicomm curl https://host:8446/ --policy pq-required           # prints key_exchange=X25519MLKEM768 post_quantum=true
curl -s -D- http://127.0.0.1:9000/ | grep -i x-unicomm   # via the local proxy
cd mvp && cargo test --release --test proxy_it -- --nocapture
```

`proxy_it` starts a tiny axum upstream plus real `unicomm proxy` processes (both directions) and checks: request and 300 kB body round trip, X25519MLKEM768 and X-UniComm-PQ seen by the upstream, spoofed X-UniComm-* dropped, SSE not buffered, WebSocket echo, h2 and HTTP/3 clients, metrics, pq-required the local proxy refusing a classical-only listener (and the real `unicomm server` :8444 when the demo ports are free), mTLS with and without a client certificate, and `--tcp` mode.

## gRPC

gRPC works through both commands (tests: `mvp/tests/proxy_grpc.rs`).

- `serve`: a request with `content-type: application/grpc*` is sent to the upstream over **h2c** (prior-knowledge HTTP/2 over plain TCP) on one pooled connection, whatever the upstream URL scheme. Use `--upstream h2c://host:port` to speak h2c for every request (non-gRPC HTTP/2 APIs). Request and response bodies stream (nothing is buffered), response **trailers** (`grpc-status`, `grpc-message`) are forwarded, `te: trailers` and `grpc-timeout` are preserved, and cancelling the client call (RST_STREAM) resets the upstream stream. Unary, server-streaming, client-streaming and bidirectional calls were all tested, plus 4 MiB messages and upstream RESOURCE_EXHAUSTED / DEADLINE_EXCEEDED statuses.
- Upstream unreachable or the h2 handshake fails: the proxy answers a gRPC trailers-only response (HTTP 200, `grpc-status: 14` UNAVAILABLE, `grpc-message` explaining), not an HTTP 502.
- `X-Forwarded-*` and `X-UniComm-*` handling is unchanged: client-supplied values are stripped, the proxy sets `x-unicomm-key-exchange` (the front-leg group) for the upstream to read.
- `connect`: the local listener accepts HTTP/1.1 and h2c, so a plain-gRPC client can point at it; gRPC calls leave over TLS with ALPN `h2` under the chosen policy (`--policy pq-required` fails closed), and the response carries `x-unicomm-key-exchange`.
- To terminate PQ TLS in front of a gRPC server without a separate proxy, or to mock or forward gRPC, see `docs/guides/grpc-server.md` (`unicomm grpc serve`).

## Honest limits

- Prototype. Not audited, not certified, not a drop-in for a hardened gateway (Envoy, HAProxy, nginx). It is a small, readable proxy to adopt PQ TLS now, and to learn what your traffic does.
- The plain legs are unencrypted. Loopback or private network only.
- Protecting a connection does not make the service safe: auth, rate limits, request size limits, header limits and slowloris protection are not done here (only 10 s dial and handshake timeouts).
- No connection pooling or keep-alive to the upstream or the remote for HTTP/1.1 traffic; one TCP (and TLS) connection per request. gRPC / h2c traffic uses one pooled h2 connection (redialled when it closes).
- gRPC limits: no message-size or deadline enforcement in the proxy itself (the upstream enforces them; `grpc-timeout` is forwarded), no gRPC-aware load balancing or retries, one upstream h2 connection (so the upstream's max-concurrent-streams caps parallel calls), the upstream's initial response metadata is passed on but a dead connection mid-call surfaces as a reset (the client sees UNAVAILABLE/INTERNAL from its own library). HTTP/3 front: gRPC is not supported there. `connect` needs the remote to negotiate h2 for gRPC. WebSocket only over HTTP/1.1.
- HTTP/3: request bodies buffered (64 MiB cap), no WebSocket, not available with cnsa2 or --tcp. No HTTP/3 in connect.
- No config reload, no graceful drain, no health endpoint, no access log (only handshake and refusal events).
- `X-Forwarded-For` is overwritten with the TLS peer address, so serve behind another proxy shows that proxy's address.
- cnsa2 works over TCP only and needs an ML-DSA-87 or P-384 certificate; browsers cannot talk to it. The dev PKI issues the right certificate for it.
- Post-quantum protects the key exchange (harvest-now-decrypt-later). Certificates and signatures are still classical (P-384) unless you use cnsa2 with ML-DSA-87.
- The dev PKI only names localhost/127.0.0.1/::1. For other hosts use real certificates, or `--server-name localhost` with the dev CA in a lab.
- Tested on macOS arm64 loopback only. No Windows or Linux run of these commands yet, no load test.
