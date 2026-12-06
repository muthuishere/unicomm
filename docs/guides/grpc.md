# unicomm grpc: the post-quantum gRPC client

`unicomm grpc` is a grpcurl-style client built directly on hyper HTTP/2 (no tonic) and the same TLS policies as
`unicomm curl`. Every call prints the negotiated key exchange to stderr:

```
* h2 key_exchange=X25519MLKEM768 cipher=TLS13_AES_256_GCM_SHA384 post_quantum=true policy=hybrid
```

```sh
unicomm grpc list   host:8443                          # services (server reflection, v1 then v1alpha)
unicomm grpc list   host:8443 pkg.Echo -l              # methods with signatures
unicomm grpc describe host:8443 pkg.EchoRequest        # message / enum / service / method as .proto text
unicomm grpc call   host:8443 pkg.Echo/Say -d '{"text":"hi"}' --policy pq-required --cacert ca.pem
unicomm grpc call   host:8443 pkg.Echo/Chat -d - < msgs.ndjson     # bidi: stdin streamed line by line
unicomm grpc health host:8443 --service pkg.Echo [--watch --count 3]
unicomm grpc serve ...                                 # the server side (see its own --help)
```

Run `unicomm grpc help` for every option. Notes:

- Schema: `--desc set.desc` (protoc `--descriptor_set_out --include_imports`), `--proto f.proto [-I dir]` (needs protoc),
  else reflection. `--raw-hex` / `--raw-base64` send bytes with no schema; responses print as hex / base64.
- Input: several `-d` (or several JSON values in one) are several messages. `-d @file`, `-d -` for stdin.
- Output: JSON lines (`--pretty`, `--emit-defaults`), `--format text`, or `--format proto-bin`
  (raw message for unary, varint-length-delimited for server streaming).
- Metadata: `-m key:value`; `-bin` keys take base64. Deadline: `--timeout 5s` (sent as grpc-timeout and enforced
  locally). Ctrl-C cancels the call (RST_STREAM CANCEL). `--max-msg-size` is checked before any allocation.
- Policies: `hybrid` (default), `pq-required`, `cnsa2`, `classical`. `--insecure-plaintext` (h2c) is refused
  under pq-required and cnsa2 before connecting.
- Exit codes: 0 ok, 1 error (also a refused handshake), 2 usage, 3 plaintext refused by policy, 130 interrupted,
  64 + gRPC status code otherwise (NOT_FOUND 69, DEADLINE_EXCEEDED 68, UNAVAILABLE 78). health exits 1 if not SERVING.
- Compressed messages are not supported (only identity is advertised).

## Rust API

`unicomm_core::grpc::{Client, CallOptions, Call, CallSender, CallReceiver, Status, Code}`. `Client::connect(addr, &opts)`
then `client.unary(method, bytes, &opts)` or `client.call(method, &opts)` for streaming (`call.send`, `call.close_send`,
`call.recv`, or `call.split()` for concurrent send/receive; dropping the receiver cancels). `client.conn_info()` reports the
key exchange. `unicomm_core::grpc::schema` has descriptor loading, reflection and the .proto printer.
