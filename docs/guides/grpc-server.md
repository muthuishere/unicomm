# gRPC server: `unicomm grpc serve`

A gRPC server over post-quantum TLS (ALPN `h2`), built on hyper's HTTP/2 (no tonic). It logs every call with the key exchange and `grpc-status`. Source: `mvp/src/grpc_server.rs`; tests: `mvp/tests/grpc_server.rs`, `mvp/tests/proxy_grpc.rs`.

`unicomm grpc serve ARGS` calls `grpc_server::run(ARGS)`. Three things it can serve, combined freely (with none given it serves `--echo`):

| flag | what |
|---|---|
| `--echo` | built-in `unicomm.demo.Echo` (`Say` unary, `Repeat` server stream, `Collect` client stream, `Chat` bidi; proto in `mvp/schema/echo.proto`), `grpc.health.v1.Health` (Check, Watch) and `grpc.reflection.v1` + `v1alpha` |
| `--desc set.desc` (+ `--mock` / `--mock-file`) | any service from a FileDescriptorSet (`protoc --include_imports --descriptor_set_out=set.desc x.proto`) answered with canned JSON; also served by reflection, so `grpcurl` works without the .proto |
| `--backend TARGET` | forward every call that has no local handler to a real gRPC server: `host:port` or `h2c://host:port` (plain h2), `https://host:port` (TLS, h2, `--backend-ca FILE`). This is a PQ-terminating gRPC front with streaming and trailers; `grpc-status`/`grpc-message` of the backend come back |

Other flags: `--listen host:port` (default 127.0.0.1:50051), `--policy hybrid|pq-required|cnsa2|classical`, `--cert F --key F` (default: the local dev CA in `--cert-dir`, default `certs`; `certs/ca.pem` is the CA to trust), `--client-ca F` (mTLS), `--h2c` (no TLS, for an upstream behind `unicomm serve`), `--max-message-size N` (default 16 MiB, both directions), `--max-streams N` (per connection, default 128), `--max-conn-bytes N` (total request bytes per connection, default unlimited), `--grace SECONDS` (drain on SIGINT/SIGTERM, default 10), `--no-log`.

## Mocks

```sh
unicomm grpc serve --listen 127.0.0.1:50051 --desc hello.desc \
  --mock '{"hello.Greeter/SayHello": {"message": "hi from the mock"},
           "hello.Greeter/Countdown": [{"n": 3}, {"n": 2}, {"n": 1}],
           "hello.Greeter/Secret": {"_grpc_error": {"code": 7, "message": "no"}}}'
```

Keys are `pkg.Service/Method` (or `pkg.Service.Method`); values are proto3 JSON. For server-streaming methods an array is the sequence of responses; for bidi methods one response per request, cycling. `{"_grpc_error": {...}}` makes the method fail. A mock that matches no method, or does not fit the response type, is rejected at startup. Requests are validated against the input type (INVALID_ARGUMENT). Unmocked methods answer UNIMPLEMENTED. `--mock-file FILE` takes the same JSON from a file (repeatable).

## What it does

- Framing, trailers: 5-byte message framing, `grpc-status` and percent-encoded `grpc-message` in trailers (trailers-only when it fails before any message). Identity encoding only (a compressed message or `grpc-encoding` other than identity is UNIMPLEMENTED).
- Deadlines: `grpc-timeout` is enforced for the whole call (DEADLINE_EXCEEDED), also mid-stream.
- Cancellation: RST_STREAM or a dropped connection cancels the handler (`Ctx::cancelled()`; streams are dropped).
- Limits: per-message limit checked from the length prefix before buffering (RESOURCE_EXHAUSTED); a response message over the send limit also fails with RESOURCE_EXHAUSTED; per-connection concurrent streams and total request bytes.
- Log: a `handshake` JSON line per connection (group, cipher, policy, post_quantum) and a `call` line per RPC: method, key_exchange, post_quantum, peer, grpc_status, grpc_message, ms (a call the client abandoned logs CANCELLED).
- Graceful shutdown: stop accepting, GOAWAY, wait for in-flight calls up to `--grace`.

## As a library

```rust
let server = GrpcServer::builder()
    .unary("pkg.Svc/Method", |ctx, bytes| async move { Ok(bytes) })   // server_stream / client_stream / bidi likewise
    .with_builtin()                       // echo + health + reflection
    .max_message_size(8 << 20).log_calls(true).build()?;
let running = grpc_server::start(server, ListenOpts::default()).await?;      // TLS, or tls: false for h2c
```

`GrpcServer::handle(request, ConnInfo, budget)` serves one call from any hyper/axum h2 connection and `serve_connection` serves a whole h2 connection, so `unicomm server` can mount it later (not wired in this change).

## Honest limits

- Prototype; no auth, no per-call interceptors, no compression, no HTTP/3 or HTTP/1.1 (grpc-web) support, no client-side load balancing.
- Backend forwarding is one pooled h2 connection; the backend's initial response metadata is not forwarded (trailers and messages are); a request cancelled by the client resets the backend stream.
- The Echo reply field `forwarded_key_exchange` repeats the `x-unicomm-key-exchange` request header; only trust it behind `unicomm serve`, which strips client-supplied `X-UniComm-*` headers.
- Tested on macOS loopback only. `unicomm grpc serve` dispatch lives in bin/unicomm.rs (agent B); these tests drive `grpc_server::run` and the library directly, not the binary subcommand.
