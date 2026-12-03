# ADR-0011: Load balancer is mandatory: L4/L7 design for HTTP, WSS, HTTP/3, gRPC and RTC

Status: Proposed · Date: 2026-12-03

## Context
The proposals only mention an optional gateway (Caddy) and CDN. Production needs several replicas behind a load balancer, with long-lived WebSockets, QUIC and SFU rooms.

## Decision
**Topology:** LB (≥2 instances, active-active, health-checked) → N app replicas, TLS on both legs (ADR-0010).
| Traffic | LB mode | Rule |
|---|---|---|
| HTTPS h1/h2, gRPC | L7, terminate + re-encrypt (mTLS) | least-request; `/healthz` (liveness) and `/readyz` (readiness, false while draining) |
| WSS | L7 with Upgrade support | connection affinity for the life of the socket; idle timeout above the ping interval; on deploy, drain: stop accepting, send close 1001, clients reconnect with jittered backoff; resumable sessions through an app token, not sticky cookies |
| HTTP/3 / raw QUIC / WebTransport | L4 UDP, **QUIC-LB connection-ID routing** (draft-ietf-quic-load-balancers) or terminate at the LB | stable server-ID encoded in the CID so connection migration survives NAT rebinding |
| HLS/DASH | L7 + optional CDN | any replica, shared storage, no affinity |
**Client IP:** PROXY protocol v2 (L4) or X-Forwarded-For only from configured LB addresses. **Certificates:** the LB holds the public ACME cert (one issuer, coordinated renewal); replicas hold private-CA certs. **Library role:** UniComm exposes health/readiness, graceful drain, PROXY-v2 parsing and a CID generator hook. Implementations: HAProxy, Envoy, Caddy, nginx, cloud LBs. An optional UniComm-based LB is later scope, not required.

## Consequences
We add drain and readiness semantics to the lifecycle API. The benchmark matrix gains rolling-deploy tests (zero dropped HTTP requests, WSS reconnect time, QUIC migration through the LB, SFU failover).
