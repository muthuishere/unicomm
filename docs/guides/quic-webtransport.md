# Raw QUIC and WebTransport (`unicomm quic`)

`unicomm quic` talks QUIC directly (no HTTP) and WebTransport sessions, with the same TLS 1.3 + post-quantum policy as the HTTP/3 code
(`quic_client` / `server_config_with`, quinn + rustls on aws-lc-rs). TLS 1.3 is mandatory; there is no plaintext mode.

## Raw QUIC (`quic://host:port`, ALPN `unicomm/1`)

```
unicomm quic listen quic://0.0.0.0:4433 --echo [--cert f --key f | --cert-dir certs] [--policy hybrid|pq-required|classical]
unicomm quic send   quic://host:4433 [-d text | -f file | -] [--streams N] [--datagram] [--alpn x] [--policy ..] [--cacert f]
unicomm quic ping   quic://host:4433 [-c N]
```

- Each `--streams` stream is an independent bidirectional stream, opened concurrently on one connection (max 256).
  The client writes the payload, finishes the stream and reads the reply. The listener echoes (`--echo`) or replies `received N bytes`.
- `--datagram` sends one unreliable datagram and waits 3 s for an echoed one (listener needs `--echo`). Size is bounded by the path MTU.
- `--alpn` changes the application protocol on both sides; a mismatch fails with "ALPN mismatch".
- Output line on stderr: `* quic key_exchange=X25519MLKEM768 post_quantum=true policy=hybrid alpn=unicomm/1`.
  Under `pq-required` a non-PQ handshake is refused (the listener refuses at the TLS layer; the client also checks the negotiated group).
- Bounds: 256 concurrent bidirectional streams, no unidirectional streams, `--max-stream` (default 16 MiB) per stream, `--idle` (default 30 s) idle timeout.
- Close codes: 0 client done, 1 protocol/policy error, 2 stream too large (the stream is reset, the connection stays up), 3 server shutdown (Ctrl-C).
- The listener's default identity is the local dev CA in `--cert-dir` (default `./certs`, same as `unicomm serve`); the client trusts OS roots plus `--cacert` (default `certs/ca.pem` if present).

## WebTransport (`webtransport://host:port/path` or `https://...`)

```
unicomm quic wt listen webtransport://0.0.0.0:4433 --echo
unicomm quic wt send   webtransport://host:4433/path -d hi [--streams N] [--datagram]
```

Implemented with the `wtransport` crate (0.7.2, `default-features = false, features = ["quinn", "dangerous-configuration"]`) driven by the
**same** quinn `ServerConfig`/`ClientConfig` as raw QUIC (built through `build_with_quic_config`), so the dependency tree has one rustls and one quinn
(`cargo tree -d` shows no duplicate) and X25519MLKEM768 is negotiated (tested). ALPN is `h3`; sessions use extended CONNECT with bidirectional
streams and datagrams. Uses the default feature set minus `ring`/`self-signed`, so nothing else is pulled in.

## Not supported / not verified

- **cnsa2 over QUIC: unsupported.** rustls QUIC requires AES-128-GCM to be negotiable; CNSA 2.0 is AES-256 only (same limit as `unicomm curl --http3`). Use TCP.
- **WebTransport interop is untested** against browsers (Chrome) and Go (webtransport-go): only UniComm client <-> UniComm listener on loopback is tested.
  The listener has no origin check, no auth and accepts any path.
- WebTransport unidirectional streams are not exposed in the CLI; the cipher suite is not printed for QUIC (quinn does not expose it).
- Reliable-stream replies are buffered in memory up to `--max-stream`; there is no streaming mode for very large transfers.
- Tests: `cd mvp && cargo test --test quicraw`.
