# ADR-0010: TLS everywhere: no plaintext hop, including behind the gateway

Status: Proposed · Date: 2026-12-03

## Context
The v1.0 proposals agreed a "plaintext internal container profile behind a secure gateway" (ws://, h2c, plain HTTP on 8080). The owner rule (2026-12-03): SSL is mandatory everywhere, local included.

## Decision
(1) Every listener is TLS 1.3 with hybrid PQ (ADR-0001): browser-facing, gateway→app, app→app, metrics/OTLP. (2) Local dev keeps the automatic local CA, so https:// and **wss://localhost** work out of the box. (3) The container profile changes from `tls.mode = "external"` to `tls.mode = "internal"`: the gateway or load balancer re-encrypts to the app over **mTLS** with private-CA certificates (short-lived, auto-rotated; ML-DSA optional per ADR-0005). (4) `ws://`, `http://` and h2c listeners are not built by default. They sit behind a compile-time `insecure-plaintext` feature plus a runtime flag, are refused on non-loopback binds, and are for tests only. (5) Same-host IPC (named pipes, UDS) stays OS-ACL protected; any network hop needs TLS.

## Consequences
This replaces the decision-register row "Plaintext internal container profile". It needs internal certificate issuance (local CA in a container, or SPIFFE-style workload certs) and costs some extra CPU per hop (small with TLS 1.3 resumption). `doctor` fails if any listener is plaintext.
