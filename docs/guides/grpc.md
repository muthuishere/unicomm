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

## Create a service definition from what you already have

```sh
unicomm grpc pull host:50051 --out api/                 # server reflection: every service, imports included
unicomm grpc pull https://api.example/openapi.yaml --out api/   # OpenAPI 3 / Swagger 2 (JSON or YAML)
unicomm grpc pull service.proto --out api/ [-I includes]        # needs protoc (PROTOC, PATH or /opt/homebrew/bin)
unicomm grpc pull set.desc | https://github.com/o/repo.git | ./protos | collection.postman.json | capture.har
unicomm grpc pull --from-json a.json --from-json b.json --name pkg.Msg --service pkg.Svc --method Get --out api/
unicomm grpc init myapi [--from SOURCE] [--crud]       # scaffold ./myapi with example responses and a README
```

`pull` writes `<name>.proto` (readable, with comments and `google.api.http` options), `<name>.desc` (FileDescriptorSet, imports
included) and `unicomm-grpc.json`, the config for `unicomm grpc serve --config`:

```json
{ "desc": "x.desc", "listen": "127.0.0.1:50051", "policy": "hybrid", "defaults": {"latencyMs":0,"jitterMs":0,"errorRate":0.0,"generate":true},
  "methods": { "pkg.Svc/Method": { "response": {}, "http": {"method":"GET","url":"https://api/users/{id}","headers":{},"body":"none","errorMap":{"404":"NOT_FOUND"},"query":["limit"],"responseWrap":"items"} } },
  "backend": {"http":"https://api"}, "tables": {}, "bindings": {} }
```

`desc` is relative to the config file. Without protoc the OpenAPI, JSON-sample, Postman/HAR and reflection paths still work: descriptors are built in code.
OpenAPI notes: one service per spec; request messages are flat (path params, query params and body properties side by side, so a
body is flattened and `http.body: "json"` means "send the non-path, non-query fields"); `http.query` names the query fields;
a bare array/primitive response is wrapped in a message and `http.responseWrap` names the wrapper field; `$ref`, `allOf`, `oneOf`
(a message with a `oneof`), `nullable` (proto3 `optional`), maps, enums, `int64`, `date-time` (Timestamp), `byte` (bytes) are mapped. Enum
values that are not legal identifiers are renamed (noted in `_notes`). Postman and HAR output is best effort and marked as such.
URLs are fetched with the system `curl`; git sources need `git`. `--crud` adds `tables` and `bindings` from GetX/ListX/CreateX/UpdateX/DeleteX names.

## Inspect, example, call, save, verify

```sh
unicomm grpc info [SOURCE] [--json]          # SOURCE: host:port (adds key exchange, reflection version, health), dir, config, .desc, .proto
unicomm grpc example host:50051 pkg.Svc/Method [--fill]   # ready-to-run request JSON (also --schema DIR | --config FILE)
unicomm grpc call --config api/unicomm-grpc.json pkg.Svc/Method -d @req.json   # target defaults to the config's listen address
unicomm grpc call HOST:PORT --config api/unicomm-grpc.json --all               # smoke-call every unary method, PASS/FAIL table, exit 1 on any failure
unicomm grpc call pkg.Svc/Method --config api/unicomm-grpc.json --template --fill   # print the request and exit
unicomm grpc collection add hello HOST:PORT pkg.Svc/Method -d '{"name":"x"}' --config api/unicomm-grpc.json
unicomm grpc collection list | run hello | run --all      # ./unicomm-grpc-calls.json (or --collection FILE)
unicomm grpc verify HOST:PORT pkg.Svc/Method --admin http://127.0.0.1:9090 --times 2 [--match '{"name":"x"}']
```

`verify` POSTs `{"method","match","times":{"atLeast","atMost"}}` to `<admin>/verify` and prints `{"pass","count","matching"}`; exit 0 on pass.
Unknown services, methods and commands get a did-you-mean suggestion. `--fill` makes the example complete (nested messages, one list
element, one map entry, one member per oneof); without it you get a skeleton of typed placeholders.
