# UniComm language bindings

One Rust core (`libunicomm_core`, C ABI v2 in `../include/unicomm.h`) and five thin, idiomatic bindings with
**the same shape in every language**. All TLS and post-quantum logic lives in Rust (rustls + aws-lc-rs); a binding
only builds a JSON request, calls `uni_request_json`, and turns the JSON reply into a Response or a typed error.

**TLS policy is configurable** on the client and per request: `hybrid` (default), `pq-required`, `cnsa2`, `classical`
(constants HYBRID, PQ_REQUIRED, CNSA2, CLASSICAL in every binding). Every Response reports `keyExchange` and a real
`postQuantum` bool, so a classical fallback is never silent. `PQ_REQUIRED` is raised only when the policy demands PQ.
Only `https://` URLs are accepted (plaintext HTTP is out of scope for the TLS client).

## The shared API

| concept | Go | Python | TypeScript | C# | Java |
|---|---|---|---|---|---|
| one-liner | `unicomm.Get(url)` | `unicomm.get(url)` | `await get(url)` | `UniCommClient.Default.Get(url)` | `UniComm.defaultClient().get(url)` |
| client with defaults | `&unicomm.Client{CAPath, Policy, HTTP3, Timeout, Headers}` | `Client(ca_path=, policy=, http3=, timeout=, headers=)` | `new Client({caPath, policy, http3, timeoutMs, headers})` | `new UniCommClient { CaPath, Policy, Http3, Timeout, Headers }` | `UniComm.builder().caPath().policy().http3().timeout().header().build()` |
| GET | `c.Get(url)` | `c.get(url)` | `await c.get(url)` | `c.Get(url)` / `GetAsync` | `c.get(url)` |
| POST | `c.Post(url, ctype, body)` | `c.post(url, body)` / `json=` | `await c.post(url, body)` (object = JSON) | `c.Post(url, body, ctype)` / `PostAsync` | `c.post(url, body, ctype)` |
| any method | `c.Do(unicomm.Request{...})` | `c.request(method, url, body=, headers=)` | `c.request(url, {method, body, headers})`, `requestSync` | `c.Send(method, url, body, headers)` | `c.send(method, url, body, headers)` |
| policy constants | `unicomm.PolicyHybrid`, `PolicyPQRequired`, `PolicyCNSA2`, `PolicyClassical`; per request `Request.Policy` | `unicomm.HYBRID`, `PQ_REQUIRED`, `CNSA2`, `CLASSICAL`; per request `policy=` | `HYBRID`, `PQ_REQUIRED`, `CNSA2`, `CLASSICAL`; per request `{policy}` | `Policy.Hybrid` … `Policy.Classical`; per request `policy:` arg | `UniComm.Policy.HYBRID` …; per request `get(url, Policy)` |
| response | `*Response` | `Response` (frozen dataclass) | `Response` | `record Response` | `record Response` |
| error | `*unicomm.Error` (errors.As) | `UniCommError` + one subclass per code | `UniCommError` | `UniCommException` | `UniComm.UniCommException` |
| version | `unicomm.Version()` | `unicomm.version()` | `version()` | `UniCommClient.Version()` | `UniComm.version()` |

Response fields (names follow each language's casing): `status`, `headers`, `body`, `text()`, `json()`, `protocol`
(`HTTP/1.1`, `HTTP/2`, `HTTP/3`), `keyExchange` (e.g. `X25519MLKEM768`), `cipher`, `policy` (`profile` kept as an alias), `postQuantum`
(true when an ML-KEM group was negotiated; false for a classical fallback under `hybrid` or under `classical`).

Client defaults: policy `hybrid`, the OS trust store (plus `caPath` if given), HTTP/1.1 or HTTP/2 over TCP
(HTTP/3 over QUIC with `http3`), the core's timeout.

## Policies

| policy | key exchange offered | classical peer | when |
|---|---|---|---|
| `hybrid` (default) | `X25519MLKEM768` first, then `X25519`, `secp256r1`, `secp384r1` (TLS 1.3, 1.2 allowed over TCP) | connects, `postQuantum=false` | general purpose; PQ wherever the peer supports it |
| `pq-required` | `X25519MLKEM768` only (TLS 1.3) | refused: `PQ_REQUIRED` | no downgrade allowed (NSA PP-26-4956 "exclusively the approved profile") |
| `cnsa2` | `MLKEM1024` only, AES-256-GCM-SHA384, ML-DSA-87/P-384 certs (TCP only) | refused: `PQ_REQUIRED` | US National Security Systems (CNSA 2.0) |
| `classical` | `X25519`, `secp256r1`, `secp384r1` | connects | explicit opt-in: legacy interop, benchmarking |

`profile: "default"` (older option name) is an alias of `hybrid`; `require_pq: true` is sugar for `pq-required`.

## Error codes

| code | meaning | typical fix |
|---|---|---|
| `PQ_REQUIRED` | policy pq-required/cnsa2 and the peer cannot do that post-quantum key exchange | upgrade the server (OpenSSL 3.5+, rustls 0.23+, Go 1.24+, a PQ-enabled CDN) |
| `TLS_HANDSHAKE` | TLS failed for another reason | check TLS 1.3 support, SNI, ALPN |
| `CERT_UNTRUSTED` | certificate does not chain to a trusted root | pass `caPath` for a private CA, or fix the server chain |
| `TIMEOUT` | no answer within `timeout` | raise the timeout, check reachability |
| `BAD_INPUT` | invalid request (non-https URL, unknown policy, cnsa2 with http3, bad header) | fix the call; the message names the field |
| `CONNECT` | DNS failure, connection refused, unreachable | check host, port, firewall (UDP 443 for HTTP/3) |
| `HTTP` | protocol error after the handshake | see the message |
| `LIBRARY` | binding-side: native core not found or ABI older than 2 | `cargo build --release` in `mvp/`, or set `UNICOMM_LIB` |

Every error carries `code`, a human `message`, and a `hint` that says how to fix it. HTTP 4xx/5xx are **not** errors: they are
Responses with that status.

## Post-quantum primitives (ML-KEM, ML-DSA, AES-256-GCM, sealed box)

Beyond TLS, every binding wraps the additive C function `uni_pqc_json` (ABI stays 2; an older core without it gives a `LIBRARY` error).
Same operations everywhere; binary values are native byte arrays. Full description, formats and standards mapping: `../../docs/pqc.md`.
Prototype, not audited.

| operation | Go (`unicomm`) | Python (`unicomm.pqc`) | TypeScript (`pqc.ts`) | C# (`Pqc`) | Java (`Pqc`) |
|---|---|---|---|---|---|
| key pair | `KeyGen(alg)` | `keygen(alg)` | `keygen(alg)` | `KeyGen(alg)` | `keyGen(alg)` |
| KEM | `KEMEncapsulate` / `KEMDecapsulate` | `kem_encapsulate` / `kem_decapsulate` | `kemEncapsulate` / `kemDecapsulate` | `KemEncapsulate` / `KemDecapsulate` | `kemEncapsulate` / `kemDecapsulate` |
| signatures | `Sign` / `Verify` | `sign` / `verify` | `sign` / `verify` | `Sign` / `Verify` | `sign` / `verify` |
| AES-256-GCM | `NewAESKey`, `AESSeal` / `AESOpen` | `new_aes_key`, `aes_seal` / `aes_open` | `newAesKey`, `aesSeal` / `aesOpen` | `NewAesKey`, `AesSeal` / `AesOpen` | `newAesKey`, `aesSeal` / `aesOpen` |
| sealed box | `BoxEncrypt` / `BoxDecrypt` | `box_encrypt` / `box_decrypt` | `boxEncrypt` / `boxDecrypt` | `BoxEncrypt` / `BoxDecrypt` | `boxEncrypt` / `boxDecrypt` |
| error | `*unicomm.Error` (`BadKey`, `AuthFailed`, ...) | `PqcError` | `PqcError` | `PqcException` | `Pqc.PqcException` |
| smoke test | `go test ./unicomm` | `python3 test_pqc.py` | `node pqc_test.ts` | `dotnet run --project PqcTest` | `java --enable-native-access=ALL-UNNAMED PqcTest.java` |

Algorithm names: `ml-kem-768`, `ml-kem-1024`, `ml-kem-1024+x25519` (sealed box), `ml-dsa-65`, `ml-dsa-87`. Error codes: `BAD_INPUT`, `BAD_KEY`, `AUTH_FAILED`, `CRYPTO`.
`verify` returns false for a bad signature and raises `BAD_KEY` only for a malformed key.

## Loading the native library

Every binding looks in the same order: `$UNICOMM_LIB` (full path), then next to the package/executable, then the nearest
`target/release` or `mvp/target/release` walking up from the working directory. File name: `libunicomm_core.dylib` (macOS),
`libunicomm_core.so` (Linux), `unicomm_core.dll` (Windows). If `uni_abi_version()` is below 2 the binding raises `LIBRARY`.

## Quick starts

### Go (purego, no cgo) - `go/unicomm`
```go
c := &unicomm.Client{CAPath: "ca.pem"}            // zero value = OS trust, policy hybrid
r, err := c.Get("https://localhost:8443/")
var ue *unicomm.Error
if errors.As(err, &ue) { log.Fatal(ue.Code, ": ", ue.Hint) }
fmt.Println(r.Status, r.KeyExchange, r.PostQuantum, r.Text())
```

### Python (ctypes, 3.9+) - `python/unicomm`, `pip install ./python`
```python
import unicomm
c = unicomm.Client(ca_path="ca.pem")                 # policy hybrid; or policy=unicomm.PQ_REQUIRED
try: r = c.get("https://localhost:8443/"); print(r.status, r.key_exchange, r.post_quantum, r.json())
except unicomm.PQRequiredError as e: print("server is not post-quantum (pq-required):", e.hint)
except unicomm.UniCommError as e: print(e.code, e.hint)
```

### TypeScript (Node 24+, koffi) - `ts/unicomm.ts`
```ts
import { Client, UniCommError } from "@muthuishere/unicomm";
const c = new Client({ caPath: "ca.pem" });
try { const r = await c.get("https://localhost:8443/"); console.log(r.status, r.keyExchange, r.json()); }
catch (e) { if (e instanceof UniCommError) console.error(e.code, e.hint); }
```

### C# (.NET 10, LibraryImport) - `csharp/UniComm`, `dotnet pack csharp/UniComm`
```csharp
using Deemwar.UniComm;
var c = new UniCommClient { CaPath = "ca.pem", Policy = Policy.Hybrid };
try { var r = await c.GetAsync("https://localhost:8443/"); Console.WriteLine($"{r.Status} {r.KeyExchange}"); }
catch (UniCommException e) when (e.Code == ErrorCodes.PqRequired) { Console.WriteLine(e.Hint); }
```

### Java (JDK 22+, FFM) - `java/UniComm.java`
```java
UniComm c = UniComm.builder().caPath("ca.pem").policy(UniComm.Policy.HYBRID).build();
try { UniComm.Response r = c.get("https://localhost:8443/"); System.out.println(r.status() + " " + r.keyExchange()); }
catch (UniComm.UniCommException e) { System.err.println(e.code() + ": " + e.hint()); }
// run with --enable-native-access=ALL-UNNAMED
```

## Tests

Build `cargo build --release` in `mvp/`, start `./target/release/pq-mvp --demo-insecure`, then `./test-all.sh`. Each language's demo
checks the same cases and prints `PASS`/`FAIL`/`SKIP` lines: version info (default policy hybrid), hybrid GET :8443
(X25519MLKEM768, postQuantum true), HTTP/3 hybrid GET, classical policy to :8443 (postQuantum false), pq-required to the
classical-only port 8444 (PQ_REQUIRED), hybrid to :8444 (interop, postQuantum false), pq-required to :8446 (postQuantum true),
POST echo (skipped if the server has no echo route), untrusted CA without `caPath` (CERT_UNTRUSTED), and a plain `http://` URL (BAD_INPUT).
