# ADR-0017: C ABI v2 (JSON options, structured errors) and one API shape in every language

Status: Proposed · Date: 2026-12-03 · Extends: the C ABI v1 in `mvp/include/unicomm.h` · Amended by ADR-0020 (configurable TLS policy, `hybrid` default; request key `policy`, `profile:"default"` kept as an alias)

## Context
ABI v1 has `uni_abi_version`, `uni_string_free`, `uni_server_start` and `uni_request(url, mode, ...)`. The `mode` integer must be 0, because PQ is mandatory (ADR-0014). Every new option (profile, CA file, timeout, HTTP/3) would otherwise need a new positional argument in five bindings. The owner's position is that the library's developer experience is the core product. So it needs PQ-mandatory defaults, clear errors, and the same shape in Go, Python, TypeScript, C# and Java.

## Decision
- Add `int32_t uni_request_json(const char *opts_json, char **out)` and `char *uni_version_json(void)`. Every returned string is owned by the library and released with `uni_string_free`. `uni_abi_version()` returns 2, and the bindings refuse a core older than 2. The v1 symbols stay, unchanged.
- Options: `{"url": "https://...", "method": "GET", "headers": {...}, "body": "...", "profile": "default"|"cnsa2", "http3": false, "ca_path": "...", "timeout_ms": 10000}`. Every field except `url` is optional, and `url` must be `https://`. No field weakens PQ.
- Response: `{"ok": true, "status": 200, "protocol": "...", "key_exchange": "X25519MLKEM768", "post_quantum": true, "body": "..."}`. On error it is `{"ok": false, "error_code": "PQ_REQUIRED", "error": "peer offered no ML-KEM group; post-quantum is mandatory", "hint": "..."}`.
- Stable error codes, the same in every binding: `PQ_REQUIRED`, `TLS_HANDSHAKE`, `CERT_UNTRUSTED`, `TIMEOUT`, `BAD_INPUT`, `CONNECT`, `HTTP` and `LIBRARY`. Each error carries a `hint` that tells the developer what to do next.
- **One API shape:** each binding exposes a `Client` whose defaults are the `default` profile, the OS trust store and mandatory PQ. It offers `request(url, options?) -> Response`, `get`, `post` and `version()`. A failure raises (or returns, in Go) the same code. Names follow each language's conventions, but the fields are the same.

## Consequences
New options need no ABI break. Bindings become thin JSON wrappers that are easy to keep identical. Callers pay the cost of JSON encoding, which is small next to a TLS handshake. `bindings/test-all.sh` must assert the same response fields and error codes in every language.
