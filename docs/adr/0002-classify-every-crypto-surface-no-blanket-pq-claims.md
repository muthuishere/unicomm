# ADR-0002: Classify every crypto surface; no blanket PQ claims

Status: Proposed · Date: 2026-12-03

## Context
"PQ for everything" can't literally hold. Browsers, CAs, external TURN servers and gateways are outside our control, and the proposals forbid unproven claims.

## Decision
Every surface is one of: A, PQ now through vetted libraries · B, bound by a peer or the ecosystem · C, symmetric or hash and already adequate · D, PQ signatures in our control. The matrix lives in architecture/pqc-architecture.md. Docs and marketing say "post-quantum hybrid key exchange", never "quantum-proof".

## Consequences
Gaps are visible (plaintext container hops, raw TCP/UDP/IPC). Every release updates the matrix.
