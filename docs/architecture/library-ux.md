# Library UX: design principles

Status: accepted for ABI v2 (0.2.0). Applies to the Rust core's C ABI and every binding in `mvp/bindings`.
Reference for the concrete API: [mvp/bindings/README.md](../../mvp/bindings/README.md).

The developer experience of the library is the product. A developer who writes the shortest possible call must get
the strongest posture we offer, and a failure must tell them what to change. Driver: NSA CSA PP-26-4956
("exclusively the approved profile, no non-PQC defaults") and CNSA 2.0.

## 1. Secure by default, never silent

- The zero-argument client (`unicomm.Get(url)`, `unicomm.get(url)`, `new Client()`...) is TLS 1.3 with
  the `hybrid` policy (X25519MLKEM768 offered first, classical fallback for old servers), OS trust store,
  certificate verification on. The Response always says whether the session was post-quantum.
- The TLS policy is configurable per client and per request (`policy`: `hybrid`, `pq-required`, `cnsa2`,
  `classical`; ADR-0020). There is no "insecure" or "skip verify" option in any binding.
- Only `https://` URLs are accepted. Bindings reject other schemes before touching native code (`BAD_INPUT`).
- Private CAs are added with `caPath`, which extends trust; it never disables verification.

## 2. Policies choose the tradeoff; hybrid is the default

| policy | key exchange | audience |
|---|---|---|
| `hybrid` (default; alias `default`) | X25519MLKEM768 first, then X25519, secp256r1, secp384r1 | everyone; interop with old peers |
| `pq-required` (or `require_pq: true`) | X25519MLKEM768 / MLKEM1024 only; classical peers fail with `PQ_REQUIRED` | endpoints that must not downgrade |
| `cnsa2` | MLKEM1024, TLS13_AES_256_GCM_SHA384 (TCP only) | National Security Systems, CNSA 2.0 |
| `classical` | X25519, secp256r1, secp384r1 | explicit opt-in: legacy interop, benchmarking |

`Response.postQuantum` and `keyExchange` are always set, so a classical session under `hybrid` is visible to the caller.

## 3. One shape across languages

One JSON contract (`uni_request_json` / `uni_version_json`) and one conceptual API: a Client holding defaults
(caPath, policy, http3, timeout, headers), `get` / `post` / `request`, a Response (status, headers, body,
text(), json(), protocol, keyExchange, cipher, policy, postQuantum) and one typed error with `code` and `hint`.
Each binding uses its language's idioms (Go `errors.As`, Python exception subclasses and keyword arguments,
TS promises, C# `init` properties and `Async` methods, Java builder and records) but the names and semantics
line up so the docs are one table. All logic that matters (TLS, PQ policy, error classification, hints) lives in
Rust; bindings are thin so they cannot drift.

Why JSON across the ABI: one function signature that can grow fields without breaking any binding, no struct
layout per language, and the same request is loggable and reproducible from any language.

## 4. Errors that tell you the fix

Every failure maps to a stable code: `PQ_REQUIRED`, `TLS_HANDSHAKE`, `CERT_UNTRUSTED`, `TIMEOUT`,
`BAD_INPUT`, `CONNECT`, `HTTP`, plus the binding-side `LIBRARY` (native core missing or ABI too old). Each
carries a human message and a hint naming the fix ("the server does not offer ML-KEM; upgrade to OpenSSL 3.5+",
"pass caPath for a private CA", "cargo build --release or set UNICOMM_LIB"). HTTP 4xx/5xx are responses, not errors.
Codes are compared, never message strings.

## 5. Predictable loading and versioning

`UNICOMM_LIB`, then next to the package, then the nearest `mvp/target/release`. Bindings check
`uni_abi_version() >= 2` once and fail with `LIBRARY` and a rebuild hint instead of crashing on a missing symbol.
`uni_version_json` reports the ABI, version, the policies, the default (`hybrid`) and the key exchange per policy so tools can inventory
crypto posture (CSA action: inventory).

## 6. Same tests everywhere

`mvp/bindings/test-all.sh` runs one conformance script per language with identical cases: version, PQ GET,
HTTP/3 GET, POST echo (skip if unsupported), untrusted CA, classical-only server refused under `pq-required`, plain http refused.
