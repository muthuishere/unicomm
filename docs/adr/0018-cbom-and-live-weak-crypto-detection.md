# ADR-0018: CBOM inventory and live detection of weak cryptography

Status: Proposed · Date: 2026-12-03 · Refines: ADR-0013

## Context
NSA CSA PP-26-4956 action 1 calls for an inventory of every system that uses cryptography: the algorithms for key establishment, signatures and certificates, with anything not in CNSA 2.0/1.0 flagged, as a list of products, owners and locations. Action 6 calls for "live traffic detection tuned to identify weak, legacy cryptography still in use". OMB M-23-02 and M-26-15 require an annual inventory and a CBOM.

## Decision
- **`unicomm cbom [--json] [--scan host:port ...] [--dir DIR ...]`** prints a table, or with `--json` a CycloneDX 1.6 CBOM, of local certificates and live TLS endpoints checked against CNSA 2.0. It exits 4 if there is any HIGH finding, so CI can gate on it. It covers certificates (key and signature algorithm, curve or size, expiry, path) and the negotiated group and suite of each scanned endpoint. Each finding is rated INFO/LOW/MEDIUM/HIGH against CNSA 2.0; for example, an Ed25519 key or signature is HIGH. Provider and FIPS state, and owner tags, are planned additions.
- **Live detection:** the server logs one line per handshake (port, peer, protocol, negotiated group, cipher suite, cert algorithm, `post_quantum`), and exposes Prometheus `GET /metrics`: `unicomm_handshakes_total{group,cipher,proto}` and `unicomm_handshake_refused_total{reason}` (both in MVP 0.2). A `unicomm_cert_weak{path}` gauge is planned. A refused classical client is counted, not hidden.
- `unicomm doctor` stays the quick human check of CA, trust and certs.

## Consequences
Auditors get a machine-readable inventory and live evidence that no classical handshakes are getting through. QUIC does not expose the negotiated group in quinn today, so HTTP/3 rows report the configured group set, labelled as configured rather than observed.
