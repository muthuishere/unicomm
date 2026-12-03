# UniComm language bindings

One Rust core (`libunicomm_core`, C ABI v2 in `../include/unicomm.h`) and five thin, idiomatic bindings with
**the same shape in every language**. All TLS and post-quantum logic lives in Rust (rustls + aws-lc-rs); a binding
only builds a JSON request, calls `uni_request_json`, and turns the JSON reply into a Response or a typed error.

**Post-quantum is mandatory.** No binding has a "prefer" or "classical" option. A peer that cannot negotiate a
post-quantum key exchange is refused with `PQ_REQUIRED` (or `TLS_HANDSHAKE`). Only `https://` URLs are accepted.

## The shared API

| concept | Go | Python | TypeScript | C# | Java |
|---|---|---|---|---|---|
| one-liner | `unicomm.Get(url)` | `unicomm.get(url)` | `await get(url)` | `UniCommClient.Default.Get(url)` | `UniComm.defaultClient().get(url)` |
| client with defaults | `&unicomm.Client{CAPath, Profile, HTTP3, Timeout, Headers}` | `Client(ca_path=, profile=, http3=, timeout=, headers=)` | `new Client({caPath, profile, http3, timeoutMs, headers})` | `new UniCommClient { CaPath, Profile, Http3, Timeout, Headers }` | `UniComm.builder().caPath().profile().http3().timeout().header().build()` |
| GET | `c.Get(url)` | `c.get(url)` | `await c.get(url)` | `c.Get(url)` / `GetAsync` | `c.get(url)` |
| POST | `c.Post(url, ctype, body)` | `c.post(url, body)` / `json=` | `await c.post(url, body)` (object = JSON) | `c.Post(url, body, ctype)` / `PostAsync` | `c.post(url, body, ctype)` |
| any method | `c.Do(unicomm.Request{...})` | `c.request(method, url, body=, headers=)` | `c.request(url, {method, body, headers})`, `requestSync` | `c.Send(method, url, body, headers)` | `c.send(method, url, body, headers)` |
| response | `*Response` | `Response` (frozen dataclass) | `Response` | `record Response` | `record Response` |
| error | `*unicomm.Error` (errors.As) | `UniCommError` + one subclass per code | `UniCommError` | `UniCommException` | `UniComm.UniCommException` |
| version | `unicomm.Version()` | `unicomm.version()` | `version()` | `UniCommClient.Version()` | `UniComm.version()` |

Response fields (names follow each language's casing): `status`, `headers`, `body`, `text()`, `json()`, `protocol`
(`HTTP/1.1`, `HTTP/2`, `HTTP/3`), `keyExchange` (e.g. `X25519MLKEM768`), `cipher`, `profile`, `postQuantum` (always true:
a non-PQ connection never produces a Response).

Client defaults: profile `default`, the OS trust store (plus `caPath` if given), HTTP/1.1 or HTTP/2 over TCP
(HTTP/3 over QUIC with `http3`), the core's timeout.

## Profiles

| profile | key exchange | when |
|---|---|---|
| `default` | `X25519MLKEM768` (hybrid, RFC 10024) | everything; interoperates with current browsers/CDNs |
| `cnsa2` | `MLKEM1024` | US National Security Systems (NSA CNSA 2.0); the peer must support ML-KEM-1024 |

Both profiles are post-quantum. There is no third value.

## Error codes

| code | meaning | typical fix |
|---|---|---|
| `PQ_REQUIRED` | the peer cannot do a post-quantum key exchange | upgrade the server (OpenSSL 3.5+, rustls 0.23+, Go 1.24+, a PQ-enabled CDN) |
| `TLS_HANDSHAKE` | TLS failed for another reason | check TLS 1.3 support, SNI, ALPN |
| `CERT_UNTRUSTED` | certificate does not chain to a trusted root | pass `caPath` for a private CA, or fix the server chain |
| `TIMEOUT` | no answer within `timeout` | raise the timeout, check reachability |
| `BAD_INPUT` | invalid request (non-https URL, unknown profile, bad header) | fix the call; the message names the field |
| `CONNECT` | DNS failure, connection refused, unreachable | check host, port, firewall (UDP 443 for HTTP/3) |
| `HTTP` | protocol error after the handshake | see the message |
| `LIBRARY` | binding-side: native core not found or ABI older than 2 | `cargo build --release` in `mvp/`, or set `UNICOMM_LIB` |

Every error carries `code`, a human `message`, and a `hint` that says how to fix it. HTTP 4xx/5xx are **not** errors: they are
Responses with that status.

## Loading the native library

Every binding looks in the same order: `$UNICOMM_LIB` (full path), then next to the package/executable, then the nearest
`target/release` or `mvp/target/release` walking up from the working directory. File name: `libunicomm_core.dylib` (macOS),
`libunicomm_core.so` (Linux), `unicomm_core.dll` (Windows). If `uni_abi_version()` is below 2 the binding raises `LIBRARY`.

## Quick starts

### Go (purego, no cgo) - `go/unicomm`
```go
c := &unicomm.Client{CAPath: "ca.pem"}            // zero value = OS trust, default profile
r, err := c.Get("https://localhost:8443/")
var ue *unicomm.Error
if errors.As(err, &ue) { log.Fatal(ue.Code, ": ", ue.Hint) }
fmt.Println(r.Status, r.KeyExchange, r.Text())
```

### Python (ctypes, 3.9+) - `python/unicomm`, `pip install ./python`
```python
import unicomm
c = unicomm.Client(ca_path="ca.pem", profile="default")
try: r = c.get("https://localhost:8443/"); print(r.status, r.key_exchange, r.json())
except unicomm.PQRequiredError as e: print("server is not post-quantum:", e.hint)
except unicomm.UniCommError as e: print(e.code, e.hint)
```

### TypeScript (Node 24+, koffi) - `ts/unicomm.ts`
```ts
import { Client, UniCommError } from "@deemwar/unicomm";
const c = new Client({ caPath: "ca.pem" });
try { const r = await c.get("https://localhost:8443/"); console.log(r.status, r.keyExchange, r.json()); }
catch (e) { if (e instanceof UniCommError) console.error(e.code, e.hint); }
```

### C# (.NET 10, LibraryImport) - `csharp/UniComm`, `dotnet pack csharp/UniComm`
```csharp
using Deemwar.UniComm;
var c = new UniCommClient { CaPath = "ca.pem", Profile = Profile.Default };
try { var r = await c.GetAsync("https://localhost:8443/"); Console.WriteLine($"{r.Status} {r.KeyExchange}"); }
catch (UniCommException e) when (e.Code == ErrorCodes.PqRequired) { Console.WriteLine(e.Hint); }
```

### Java (JDK 22+, FFM) - `java/UniComm.java`
```java
UniComm c = UniComm.builder().caPath("ca.pem").profile(UniComm.Profile.DEFAULT).build();
try { UniComm.Response r = c.get("https://localhost:8443/"); System.out.println(r.status() + " " + r.keyExchange()); }
catch (UniComm.UniCommException e) { System.err.println(e.code() + ": " + e.hint()); }
// run with --enable-native-access=ALL-UNNAMED
```

## Tests

Build `cargo build --release` in `mvp/`, start `./target/release/pq-mvp --demo-insecure`, then `./test-all.sh`. Each language's demo
checks the same cases and prints `PASS`/`FAIL`/`SKIP` lines: version info, https GET (X25519MLKEM768), HTTP/3 GET, POST echo
(skipped if the server has no echo route), untrusted CA without `caPath` (CERT_UNTRUSTED), the classical-only port 8444
(PQ_REQUIRED), and a plain `http://` URL (BAD_INPUT).
