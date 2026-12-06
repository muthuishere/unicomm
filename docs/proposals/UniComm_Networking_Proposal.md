# UniComm — Networking Library
## Standalone engineering proposal

> **Status of this proposal (6 December 2026, updated 7 December 2026).** The text below is the original proposal and is kept unchanged except for this table. "Done" means built in `mvp/` and covered by a test named in [ADR-0023](../adr/0023-protocol-and-codec-coverage.md) (macOS loopback only). "Partial" and "not done" say what is missing. Items I could not verify from the code are marked unverified.
>
> | Gate | Status | Evidence and gaps |
> |---|---|---|
> | N0 Feasibility | partial | C ABI v2 and five bindings exist (`mvp/bindings`, ADR-0017). The Go no-cgo smoke test and the supported-platform matrix were not checked here (unverified). |
> | N1 Local core | partial | tcp, udp, unix, stdio and u32 framing done (`tests/transport.rs`: `tcp_echo_framed`, `udp_echo`, `unix_socket_echo`, `stdio_echo_via_cat`, `slow_loris_read_timeout`, `connection_limit_applies_backpressure`; bounded frame/datagram/connection limits). Windows named pipes built but untested; no stdio listener; no cross-language echo test. |
> | N2 Secure web | partial | HTTPS/WSS, h1/h2, local CA and trust, HTTP/3 and PQ hybrid done. ACME staging and renewal not done (unverified). |
> | N3 Higher-level protocols | partial | gRPC client, server (with simulator, CRUD tables, record/replay, REST backend, gRPC-Web; ADR-0025), raw QUIC and codecs done. Streaming, cancellation and ALPN tests exist (`tests/grpc_client.rs`, `tests/quicraw.rs`). No grpc-go or tonic interop run. WebTransport works UniComm to UniComm only (no browser or Go interop). gRPC has no compression. Arbitrary `.fbs` schemas need `flatc`. |
> | N4 SDKs and browser | partial | Go, Python, TypeScript, C# and Java bindings exist. Browser WASM networking not done (unverified). No Node-native or Rust stable-API release. |
> | N5 Production hardening | partial | Handshake metrics (`/metrics`) and size/stream/connection bounds exist. OTLP, Grafana dashboards, middleware and the optional gateway as described here are not done; relay and unitunnel are separate products (ADR-0021, ADR-0022). |
>
> | Protocol row | Status | Notes |
> |---|---|---|
> | `ipc://` | not done | No `ipc://` scheme; use `unix://` or `npipe://` |
> | `unix://` | done | `unicomm net`, `unix_socket_echo` |
> | `npipe://` | partial | send/ping only, Windows only, untested |
> | `stdio://` | partial | send/ping done; listen unsupported (use `--exec`) |
> | `tcp://`, `udp://` | done | plaintext, labelled as such; `tls://` adds PQ TLS |
> | `http://`, `https://` | done | `unicomm curl`, `server`, `proxy` |
> | `ws://`, `wss://` | done | `unicomm curl`, `server` |
> | `grpc://`, `grpcs://` | done | `unicomm grpc` takes `host:port` (TLS by default), not a `grpc://` URL; gRPC-Web on the server only; no compression |
> | `quic://` | done | `unicomm quic`; cnsa2 unsupported over QUIC |
> | `webtransport://` | partial | `unicomm quic wt`; no browser or Go interop test |
>
> Serialization: JSON, MessagePack, CBOR, Protobuf (descriptors), FlatBuffers (envelope and schemaless wrap) and Raw are done (`unicomm codec`, ADR-0023; golden tests in `tests/codec.rs`; arbitrary `.fbs` not supported).
>
> **Owner scope change (7 December 2026).** The "Scope exclusions" line below says no MCP, ToolNexus or tool registry. The owner has reversed that for MCP and ToolNexus only: `unicomm mcp` exposes gRPC, HTTP and OpenAPI backends as MCP tools and is built on ToolNexus ([ADR-0024](../adr/0024-mcp-gateway-on-toolnexus.md)). The exclusion text is left as history. Workflows, media server, WebRTC SFU and a general agent runtime stay excluded. Built since the proposal and not in it: gRPC developer tooling ([ADR-0025](../adr/0025-grpc-developer-tooling-serve-simulation-crud-grpc-web.md)) and the readiness check ([ADR-0026](../adr/0026-readiness-score-levels-and-badge.md)).


**Version 1.1 (3 December 2026):** adds post-quantum cryptography (decision register row, `[tls.pq]` config, Appendix A).

**Prepared for:** Deemwar  
**Version:** 1.1 — architecture proposal  
**Date:** 3 December 2026  
**Status:** Proposed design and implementation plan; illustrative APIs, not a released SDK  
**Independent scope:** Networking and communication only; no UniMedia or tool framework dependency.

> **Principle:** Import a library, expose or connect in a few lines, configure the deployment externally, and obtain measurable high performance with bounded resource use.

---

## Contents

1. Executive summary and product contract
2. Architecture and separation of responsibilities
3. Communication API, transports, protocols and serialization
4. External configuration, automatic TLS and deployment
5. Observability, profiling and exporters
6. Resource governance, admission control and overload protection
7. Security, middleware and extension points
8. Language SDKs, native ABI and browser WebAssembly
9. Competitor analysis and differentiation
10. Performance plan and test matrix
11. Repository, artifacts and release plan
12. Independent milestones and release gates
13. Risks, unresolved design choices and references


## 1. Executive summary and product contract

UniComm is a Rust-first, embeddable communication SDK supporting local interprocess communication and standard network protocols. Developers should not need to manage their own TLS certificates, server process, transport switching or metric scaffolding for a typical service. UniComm is a library, not a proprietary network protocol or hosted control plane. Its simple API must preserve standard client compatibility and expose lower-level transport semantics whenever needed.

**First-class capabilities:** TCP/UDP; Windows named pipes and Unix sockets; stdio; HTTP/1.1, HTTP/2, HTTPS and HTTP/3; WebSockets/WSS; gRPC; QUIC; WebTransport; raw and framed messages; FlatBuffers, Protobuf, JSON and raw payloads; standard middleware hooks; optional telemetry/resource budgets; configuration-driven local and ACME TLS.

**Language targets:** Rust native; Go via `purego` with no cgo on supported desktop/server environments, backed by a Rust shared binary; Python, Node.js, Java and .NET via idiomatic native bindings; TypeScript and browser-compatible WebAssembly. All FFI and client APIs require compatibility tests. An ordinary curl, HTTP or gRPC client must work without installing the UniComm SDK.

**Scope exclusions:** No MCP, ToolNexus, tool/agent registry, workflows, media server, WebRTC SFU, transcoding, playback or remote-control runtime. No mandatory external database, proxy, daemon or service mesh. No new proprietary envelope on standard HTTP/gRPC. No broad claim of preventing all process OOM.

### What developers should experience

```rust
// Proposed—not implemented
let server = unicom::Server::from_config("unicom.toml")?;
server.handle("echo", |bytes| async move { Ok(bytes) })?;
server.run().await?;
```

A single function works over whichever *compatible* listeners the configuration enables. Transport-specific methods remain available for datagrams, byte streams and lower-level socket control.

### Decision register

| Decision | Requirement |
|---|---|
| Product | Independently importable Rust-first communication library |
| Native Go | `CGO_ENABLED=0` through `purego`; platform-specific Rust native binaries still required |
| Browser | Web APIs with optional WASM, never unrestricted raw sockets |
| Local default | Loopback-only, TLS-capable, localhost identity; explicit one-time trust installation |
| Public deployment | Configure domain/IP, ACME issuer and DNS/network reachability outside code |
| Container deployment | **v1.1:** mTLS from the gateway/load balancer to every replica; no plaintext hop (Appendix B) |
| Load balancer | Required; L7 for HTTPS/WSS/gRPC, QUIC-LB for HTTP/3 (Appendix B) |
| HTTP/3 | QUIC/TLS 1.3 over UDP with HTTP/1.1 and HTTP/2 fallback |
| Post-quantum | Hybrid X25519MLKEM768 mandatory (`require`): classical-only peers are refused; see Appendix A |
| Observability | Built-in instrumentation; collection/export optional, bounded and off critical path |
| Resource controls | Proactive reservations, bounded queues, concurrency and backpressure |
| Extensibility | Typed middleware, transport and codec contracts |

## 2. Architecture and separation of responsibilities

```mermaid
flowchart TB
  APP[Native apps: Rust / Go / Python / Java / .NET] --> API[UniComm public API]
  WEB[Browser JS / TS] --> B[Browser adapter + optional WASM]
  B --> API
  API --> PAT[Connection / datagram / request / stream interfaces]
  PAT --> HTTP[HTTP, gRPC, WebSocket, WebTransport]
  PAT --> NET[TCP, UDP, QUIC]
  PAT --> IPC[Windows named pipe, Unix socket, stdio]
  API --> CFG[Configuration + TLS identity]
  API --> OBS[Optional observation + budgets + middleware]
  OBS --> PROM[Prometheus / OTLP]
  PROM --> G[Grafana]
```

**Architectural rules.** A transport moves bytes or datagrams; an application protocol adds request/response, frames or typed RPC. Do not collapse all APIs into HTTP. An optional `ipc://service` logical URI may resolve to the platform-native local endpoint; it must not imply kernel-boundary transport or cross-machine discovery. Keep protocol adapters replaceable, version the ABI and wire format separately, and support deterministic shutdown and runtime embedding.

**Performance posture.** Optimize for the hot path: reuse connections, avoid per-message allocation and string formatting, use bounded buffer pools, preserve memory ownership across FFI, and implement cancellation/backpressure before optimizing microbenchmarks. Prefer mature existing protocol engines to rewriting standards.

## 3. Communication API, transports, protocols and serialization

### Public programming model

Provide both a low-level socket-like API and a high-level service API. Avoid forcing a web-shaped abstraction on all protocols.

| API family | Operations |
|---|---|
| Listener | `listen`, `accept`, `local_addr`, `close` |
| Connection | `connect`, `send`, `receive`, `close`, `shutdown` |
| Message | `send_message`, `receive_message`, `request`, `reply` |
| Streams | `open_stream`, `read`, `write`, `finish`, `cancel` |
| Service | `handle`, `route`, `expose`, `serve`, `run` |
| Introspection | `capabilities`, `stats`, `peer_info`, `endpoints` |

One-way operations mean no application reply is expected; they do not imply remote processing or guaranteed delivery. Request/reply uses correlation IDs where the underlying protocol does not supply them. Reliable transport does not mean application-level exactly-once semantics.

#### Proposed Rust API (illustrative, not implemented)

```rust
use unicom::{Server, Client, Config, Message};

async fn main_example() -> Result<(), unicom::Error> {
    let server = Server::builder()
        .config(Config::load_or_default()?)
        .build()?;

    server.handle("echo", |message: Message| async move {
        Ok(message.payload)
    })?;

    // Listeners come from configuration; no deployment hostnames in code.
    server.run().await?;
    Ok(())
}

async fn call_example() -> Result<(), unicom::Error> {
    let client = Client::connect("ipc://echo").await?;
    let response = client.request("echo", b"hello").await?;
    println!("{:?}", response);
    Ok(())
}
```

A second API exposes native semantics when required:

```rust
let socket = unicom::listen("udp://127.0.0.1:9000").await?;
let packet = socket.receive_datagram().await?;
socket.send_to(packet.peer, packet.bytes).await?;
```

`Connection`, `DatagramSocket`, `ByteStream` and `RequestClient` may be separate typed interfaces underneath the convenience API. Return a structured `UnsupportedOperation` or reject invalid configuration rather than silently emulating unavailable capabilities.

### Protocol and capability matrix

| Endpoint | Native support | Browser support | Semantics |
|---|---|---|---|
| `ipc://service` | Windows named pipe or Unix socket | No | Local duplex stream, framed messages optional |
| `unix:///path.sock` | Unix platforms; platform-specific availability | No | Local byte stream |
| `npipe://./pipe/service` | Windows | No | Named pipe, explicit security ACL |
| `stdio://...` | Spawned native process | No | Input/output pipes; process lifecycle |
| `tcp://host:port` | Yes | No | Reliable ordered bytes |
| `udp://host:port` | Yes | No | Unreliable datagrams; peer address |
| `http://` / `https://` | Yes | Fetch, subject to browser policy | HTTP requests and response bodies |
| `ws://` / `wss://` | Yes | Yes, subject to browser policy | Duplex messages |
| `grpc://` / `grpcs://` | Yes | gRPC-Web or supported HTTP adapter | Typed RPC and supported streaming |
| `quic://host:port` | Yes | Not arbitrary raw QUIC | Reliable independent streams, optional datagrams, TLS required |
| `webtransport://host:port` | Compatible native adapter | Supported browsers | Secure streams and datagrams |

Endpoint strings above are proposed SDK URIs, not a claim that every scheme is standardized. `ipc://` resolves according to the local OS. For remote or VM connections, resolve an explicit network endpoint. Native pipes must not be assumed to cross WSL2, Parallels or other kernel boundaries.

#### Transport and protocol are separate

TCP and IPC deliver streams of bytes; UDP delivers datagrams; QUIC provides encrypted multiplexed streams. HTTP, gRPC and custom framed messaging define higher-level rules. HTTP/1.1 can run over Unix sockets, for example, when both endpoints support it. The implementation should expose valid combinations rather than assume every protocol works over every transport.

For local communication, prefer named pipes on Windows and Unix domain sockets on Linux/macOS. For Windows↔WSL2 and host↔VM, use configured TCP endpoints (WSL mirrored networking where available). Optional Hyper-V/vsock support can be evaluated later, without making it a required transport.

### Serialization and wire compatibility

The API accepts raw byte buffers and typed payloads through pluggable codecs:

- **FlatBuffers:** preferred option for compact structured custom messages and selective access to binary fields.
- **Protobuf:** native interoperability with standard gRPC and generated service definitions.
- **JSON:** standard HTTP APIs, interoperability and debugging.
- **MessagePack:** optional flexible compact representation.
- **Raw:** files, media, byte streams and custom application formats.

Custom framed messaging uses an explicit versioned wire specification, e.g. fixed-length length prefix (network byte order), a bounded envelope and payload. A proposed envelope schema:

```fbs
namespace UniComm.Wire;
enum Kind : byte { Request, Response, Event, Data, End, Error, Cancel }
enum Codec : byte { Raw, FlatBuffers, Protobuf, Json, MessagePack }
table Message {
  version: ushort = 1;
  id: ulong;
  correlation_id: ulong;
  kind: Kind;
  operation: string;
  codec: Codec;
  payload: [ubyte];
}
root_type Message;
file_identifier "UNCM";
```

Validate buffers before access, enforce maximum frame sizes before allocation, define compatible schema evolution and supply golden vectors. FlatBuffers can reduce deserialization work, but cross-language boundaries, network buffers and JS/WASM memory may still require copies. Do not describe the system as universally zero-copy.

Standard REST clients must receive ordinary HTTP; gRPC clients must receive standard gRPC messages and trailers. The custom envelope is opt-in only. Use OpenAPI and `.proto` descriptors where needed; no mandatory code generation for raw or simple message operations.

### Transport and protocol implementation candidates

| Component | Candidate dependency |
|---|---|
| Native asynchronous I/O | Tokio |
| Portable IPC | interprocess and platform APIs |
| HTTP/1.1, HTTP/2 | hyper, hyper-util; optional Axum/Tower integration |
| gRPC | tonic, prost |
| QUIC | quinn |
| HTTP/3 | h3 and h3-quinn or compatible alternatives |
| WebSocket | tokio-tungstenite |
| WebTransport | wtransport or compatible stack |
| Buffers/framing | bytes, tokio-util |
| Serialization | flatbuffers, serde, prost |

These are candidates, not finalized dependency versions. Validate TLS backend alignment, feature flags, runtime compatibility, security advisories, licensing and supported target triples before committing.

### Reliability and errors

Provide explicit deadlines, connection timeouts, cancellation, graceful shutdown, connection reuse, bounded retries with jitter and typed errors. Suggested common errors: `UnsupportedOperation`, `InvalidEndpoint`, `Timeout`, `Cancelled`, `Overloaded`, `PermissionDenied`, `InvalidFrame`, `TlsFailure`, `PeerClosed`.

Retries must be opt-in or limited to operations known to be idempotent. Avoid retrying state-changing requests automatically. Support stream half-close where the protocol allows it. For UDP, do not promise reliable ordering; expose packet size limits and application-level reliability only as an explicit protocol. Apply flow control and fair scheduling across streams.

## 4. External configuration, automatic TLS and deployment

### Configuration model

No domain or environment name is hardcoded in business logic. Configuration resolution is built-in defaults → explicit file → environment overrides → CLI overrides, with documented merge rules and validation. Example names: `unicom.toml`, `unicom.dev.toml`, `unicom.prod.toml`, `unicom.container.toml`. UniMedia uses a separate configuration namespace/file.

#### Local development (default proposal)

```toml
[server]
bind = "127.0.0.1"
port = 8443
identities = ["localhost", "127.0.0.1"]

[tls]
mode = "auto"
provider = "local"

[http]
versions = ["1.1", "2", "3"]

[websocket]
enabled = true
path = "/ws"

[quic]
enabled = false # raw custom QUIC service is opt-in

[webtransport]
enabled = false # available, enabled when a service uses it

[observe]
mode = "off" # lightweight built-in instrumentation; enable collection explicitly
```

Default web serving uses local TLS; localhost is an identity, not an instruction to make an application public. Add IPv6 loopback only if configured and supported. Local CA creation and leaf renewal are automatic. Trust installation is a separate explicit user operation, such as `unicom trust install`. Other machines, containers, browsers and language runtimes may have distinct trust stores. Export only the public CA certificate, never its signing key. An untrusted certificate remains untrusted; do not silently disable verification.

#### Standalone production

```toml
[server]
bind = "0.0.0.0"
port = 443
identities = ["api.example.com"]

[tls]
mode = "auto"
provider = "letsencrypt"
email = "admin@example.com"
challenge = "http-01"
state_dir = "/var/lib/unicom/tls"

[tls.pq]
key_exchange = "require" # X25519MLKEM768 only, mandatory; see Appendix A

[http]
versions = ["1.1", "2", "3"]
redirect_http = true

[websocket]
enabled = true
path = "/ws"

[grpc]
enabled = true

[observe]
mode = "basic"
```

`api.example.com` is illustrative. Public DNS and ownership validation must work. HTTP-01 requires public reachability on TCP 80; TLS-ALPN-01 requires TCP 443; DNS-01 requires authorized DNS changes and permits private service placement. Wildcard certificates require DNS validation. Support private CA, configured ACME directory, existing cert/key files, external TLS and explicit disabled mode. Caddy is the usability reference, not a mandatory dependency.

Persist ACME account keys and certificates securely. Use restrictive permissions, coordinated issuance across replicas, staging endpoints for tests, renewal retry/backoff, atomic certificate replacement and expiry alerts. Do not serve an expired or mismatched certificate as a successful TLS configuration. Public IP certificates should be optional only when the selected CA and validation workflow support the address type and renewal cadence; localhost and private IP addresses require local/private trust.

#### Containers behind an edge TLS gateway

```toml
[server]
bind = "0.0.0.0"
port = 8080

[tls]
mode = "external"

[http]
versions = ["1.1"]

[websocket]
enabled = true

[webtransport]
enabled = false
```

Use `127.0.0.1` if the application and the proxy share the same network namespace. Separate Docker containers usually communicate over the internal bridge with service DNS names; each has its own localhost. Do not publish internal application ports publicly. Where internal gRPC is required, explicitly configure HTTP/2 cleartext (h2c) and ensure proxy support. No unencrypted QUIC: QUIC mandates TLS 1.3.

```yaml
services:
  gateway:
    image: caddy:2 # or an optional UniComm-based gateway
    ports:
      - "80:80/tcp"
      - "443:443/tcp"
      - "443:443/udp"
    volumes:
      - ./Caddyfile:/etc/caddy/Caddyfile:ro
      - gateway-data:/data
    networks: [appnet]
  app:
    image: example-app:latest
    volumes:
      - ./unicom.container.toml:/app/unicom.toml:ro
    networks: [appnet]
networks:
  appnet: {}
volumes:
  gateway-data: {}
```

Example Caddyfile: `api.example.com { reverse_proxy app:8080 }` (use multiline block syntax in the actual file). This demonstrates existing gateway compatibility, not a requirement to ship Caddy. An external gateway can serve HTTP/3 and forward standard HTTP requests over HTTP/1.1 or HTTP/2 internally. WebSocket and gRPC require protocol-aware forwarding. WebTransport and raw QUIC cannot be blindly translated to ordinary HTTP.

### HTTP/3, QUIC and certificate sharing

A web server can serve TLS over TCP and QUIC over UDP on the same numerical port. TCP carries HTTP/1.1 and HTTP/2; UDP carries HTTP/3. Use ALPN and advertise HTTP/3 using `Alt-Svc` as appropriate. Fall back to supported TCP HTTP versions when UDP is blocked, without falling back to plaintext. Separate raw QUIC application protocols from HTTP/3 using explicit ALPN selection and a compatible dispatcher, or separate ports.

The TLS manager should provide shared certificate identity and renewal to HTTPS, WSS, gRPC TLS and QUIC endpoints. It may use rustls, tokio-rustls, rcgen, instant-acme or rustls-acme. Do not assume all candidate libraries share a compatible rustls version or support all renewal and hot-reload requirements; validate.

### Service discovery and diagnostics

An optional resolver can map `service://echo` to configured endpoints, with local IPC and network fallbacks only when compatible with the same service contract and security policy. DNS, environment variables and static configuration are sufficient for initial discovery. Do not require a new discovery daemon. Optional SSH tunneling can be an explicit client connector, with host-key verification and proper TLS name validation.

Provide commands or equivalent APIs for `config validate`, `endpoints`, `tls status`, `trust install`, and `doctor`. An optional CLI is useful; a mandatory standalone server is not.

## 5. Observability, profiling and exporters

### Design and activation

Observability is built in and available in the standard distribution, but its activation and exports are optional. Default recommendation: no collector or network metrics listener until explicitly enabled; retain only essential internal safety accounting. `basic` enables low-cost metrics; `full` enables configured traces, event sampling and profiling. This respects the requirement that developers can simply enable observation without making it mandatory.

```rust
let observer = unicom::observe::Observer::builder()
    .basic_metrics()
    .prometheus("127.0.0.1:9091")
    .build()?;
server.set_observer(observer.clone());
```

The observer can be attached to arbitrary application operations and database calls via optional adapters; this is independent from the network protocols. Reuse OpenTelemetry metrics/exporter APIs where appropriate rather than inventing an incompatible telemetry system.

### Thread model and failure isolation

```mermaid
flowchart LR
    A[Request / socket workers] -->|Counters, timestamp, nonblocking event| B[Bounded preallocated telemetry buffer]
    B --> C[Dedicated collector thread]
    C --> D[Aggregated metrics snapshot]
    D --> E[Prometheus scrape endpoint]
    C --> F[Bounded exporter workers]
    F --> G[OTLP / custom sink]
```

The production request or packet path records only a minimal counter, timestamp or bounded event. Aggregation, system polling, histogram snapshot preparation and network export take place off that path on dedicated workers. An exporter with slow network I/O must not stall collection indefinitely; give each export bounded retries, deadlines and independent queues. Use sharded/per-thread counters where contention would be high. Avoid allocating strings or labels on every packet.

The background thread cannot observe all request durations without some instrumentation on the request path; the goal is minimal hot-path overhead, not zero work. OpenTelemetry's Rust periodic reader is an existing example of background collection and export. Browser clients can use a Web Worker where available, but their event-loop and worker capabilities differ from native processes.

When optional telemetry buffers fill, drop or sample events and increment a loss counter. Metrics use bounded in-memory storage; exporter outages cannot cause unbounded disk or RAM growth. Essential resource counters must not depend on optional telemetry being enabled. Mandatory audit events follow a separate durability policy and must not silently disappear.

### Default metric catalog

Use documented names, units, histograms, stable labels and a metric schema version. Distinguish gauges, cumulative counters and histograms. Keep label sets bounded; never label metrics with arbitrary request IDs, SQL text, tokens, full URLs or room/user identifiers.

| Metric (examples) | Purpose |
|---|---|
| `unicom_requests_total` | Calls by protocol, normalized operation and outcome |
| `unicom_request_duration_seconds` | Histogram for request latency |
| `unicom_connections_active` | Active connections by transport |
| `unicom_bytes_sent_total`, `unicom_bytes_received_total` | Traffic counters |
| `unicom_streams_active` | Active streams |
| `unicom_tls_handshake_duration_seconds` | Handshake performance |
| `unicom_tls_certificate_expiry_timestamp_seconds` | Certificate renewal alerts |
| `uniresource_memory_reserved_bytes` | Tracked library reservations |
| `uniresource_memory_budget_bytes` | Effective library budget |
| `uniresource_admission_rejected_total` | Rejected workloads by reason |
| `uniobserve_events_dropped_total` | Telemetry queue overflow |
| `uniobserve_export_failures_total` | Export errors |
| `process_resident_memory_bytes`, `process_cpu_seconds_total` | Process measurements; not library-exclusive consumption |


### Configuration, Prometheus and Grafana

```toml
[observe]
mode = "basic" # off | basic | full

[observe.collector]
dedicated_thread = true
interval_ms = 1000
queue_capacity = 16384
max_buffer_bytes = 16777216
overflow = "drop_optional_events"

[observe.prometheus]
enabled = true
bind = "127.0.0.1"
port = 9091
path = "/metrics"

[observe.otlp]
enabled = false
endpoint = "http://otel-collector:4317"

[observe.tracing]
sample_ratio = 0.01
```

Use a private/authenticated metrics endpoint; no public `/metrics` by default. For Prometheus in another container, configure a reachable private interface and protect the endpoint at the network level. Provide a scrape example and Grafana dashboard JSON with stable UIDs, data-source variables and units. Dashboard queries and metric names must be tested in CI.

Deliver dashboards for: runtime overview, HTTP/RPC/IPC performance, TLS/certificate expiry, resource pressure and database instrumentation. Example PromQL (metric labels to be finalized):

```promql
sum(rate(unicom_requests_total[5m]))
histogram_quantile(0.99, sum by (le) (rate(unicom_request_duration_seconds_bucket[5m])))
uniresource_memory_reserved_bytes / uniresource_memory_budget_bytes
```

Optional alert rules: sustained high p99, error ratio, queue pressure, increasing rejected work, near-expiry certificates, repeated media failures, exporter failure. Alerts must not imply a universal workload SLO.

### Independent observation and benchmark APIs

Offer an independently importable observation API (internal working name `uniobserve`) for application/database/storage operations:

```rust
let value = observe.measure("postgres.lookup", async {
    sqlx::query("SELECT ...").fetch_one(&pool).await
}).await?;
```

Provide optional PostgreSQL adapter hooks for connection acquisition latency, pool usage, transaction durations, query latency and errors. Distinguish client latency from database execution. PostgreSQL server-side statistics such as `pg_stat_statements` require server-side configuration and permission; use an optional collector rather than claim a client wrapper can see every server query. Do not record SQL parameter values or query text in default telemetry. Similar adapters may cover Redis, filesystem and object storage.

Keep active benchmarking separate from production observation:

```rust
let result = Benchmark::new("postgres.lookup")
    .warmup_seconds(5)
    .duration_seconds(60)
    .concurrency(20)
    .run(|| lookup()).await?;
```

Report count, throughput, p50/p95/p99, failures, CPU, peak RSS and environment metadata. Never silently run load tests against production. A benchmark must state workload, concurrency, payload, database state, cache condition and hardware.

## 6. Resource governance, admission control and overload protection

### A library must prevent overload, not merely observe it

Polling RAM every second is insufficient to prevent OOM. The resource governor must account for managed resources and reserve capacity *before* large allocations or expensive work. It must function even when observability is off.

```toml
[resources]
enabled = true
scope = "library"
enforcement = "cooperative"

[resources.memory]
max_bytes = "512MiB"
max_percent = 25
reference = "effective_limit"
warning_percent = 70
throttle_percent = 85
reject_percent = 95

[resources.cpu]
max_percent = 40
reference = "effective_cpu_capacity"
sample_interval_ms = 1000

[resources.connections]
max_active = 10000
max_pending = 1000

[resources.requests]
max_concurrent = 500
max_body_bytes = "16MiB"
max_queue = 2000

[resources.buffers]
max_total = "128MiB"
max_per_connection = "1MiB"


[resources.policy]
queue_full = "reject"
memory_pressure = "shed_optional_work"
cpu_pressure = "reduce_concurrency"
```

All numbers above are **illustrative profile values**, not universal defaults. Validate consistency (e.g. child buffer/cache budgets must fit the parent; connection count does not imply preallocation of the per-connection maximum). Provide conservative default bounded frame/queue limits even with advanced resource policies disabled.

### Budget semantics

Define percentages explicitly. Memory percent is relative to the effective memory ceiling (host or stricter process/container/VM limit). CPU percent is a fraction of effective sustained CPU capacity, considering CPU quota and cpuset. If both absolute and percentage limits exist, choose the tighter one. Example: 2 GiB container × 25% = 512 MiB managed memory; 4 effective CPUs × 40% = 1.6 core-equivalents of CPU time. These are budgets, not observed utilization.

Account for reservations, live buffers, queues, caches, socket buffers, connection state and telemetry. Use scoped RAII reservations so cancellation, errors and shutdown release budgets. Share a parent budget explicitly when multiple library instances coexist. Provide `try_reserve`, `reserve_with_deadline` and release semantics. Budget arithmetic must be overflow-safe.

```rust
let permit = budget.try_reserve_memory(8 * 1024 * 1024)?;
let buffer = permit.allocate_bytes()?;
```

Do not allocate first and charge later. Third-party allocations that cannot be intercepted must be estimated conservatively and separately monitored. A Rust `Vec` allocation or foreign codec may still fail despite an internal budget; handle recoverable errors where possible and isolate risky workloads.

### Pressure handling

| Pressure | Proposed action |
|---|---|
| Normal | Accept work within configured concurrency and byte budgets. |
| Warning | Evict optional cache, shrink prefetch, avoid speculative work. |
| Throttled | Reduce work concurrency, delay bounded jobs, apply stream flow control. |
| Critical | Reject new work; protect active control paths and orderly completion. |
| Sustained overload | Report health, shed optional work, recover with hysteresis. |

Use protocol-appropriate behaviour: HTTP `503` (overload) or `429` (rate policy) with suitable retry hints; gRPC `RESOURCE_EXHAUSTED`; framed IPC `Overloaded`; UDP drop accounting; connection admission failures or application-specific flow control. Never promise flow control for UDP itself. Backpressure must propagate to producers; bounded queues without upstream throttling can merely move the memory problem elsewhere.

Reserve capacity for authentication, health checks, shutdown and control traffic. Apply per-connection/per-client/per-tenant limits where applicable. Avoid starvation and deadlocks when a consumer requires memory to release another reservation.

### Cooperative versus hard limits

| Scope | What can be enforced |
|---|---|
| Library-owned resources | Managed buffers, queues, reservations and scheduled tasks can be bounded. |
| Library CPU | Cooperative concurrency/time budgets; exact CPU attribution is difficult in shared runtimes. |
| Entire process/container | Optional OS mechanisms (Linux cgroups v2, Docker/Kubernetes quotas, Windows Job Objects). |
| macOS | Cooperative accounting plus applicable OS process limits; do not promise cgroup-equivalent enforcement. |
| Foreign code / application | Cannot guarantee that arbitrary allocations or CPU use obey the library budget. |

Hard process isolation is appropriate for risky native extensions or user-provided callbacks. It must remain optional; the standard library is embedded. Linux memory ceilings can cause process termination if reclaim fails. No product should promise that OOM can never occur. Design for predictable bounded owned resources, graceful rejection and early warning. Windows Job Object constraints apply to assigned processes; do not silently alter the host application or external processes. Any OS enforcement requires an explicit opt-in and sufficient privileges.


## 7. Security, middleware and extension points

Security and extensibility must be easy to use but not turn into a framework. Provide typed native handlers, simple callback registration and a small middleware chain. Middleware that decides permission or admission runs synchronously with the logical request (possibly async I/O); telemetry aggregation happens in background workers.

```rust
server.before_request(|ctx| async move {
    authorize(ctx).await?;
    Ok(())
});
server.use_middleware(MyAuditMiddleware);
server.observe_with(observer);
```

A proposed interface:

```rust
#[async_trait::async_trait]
pub trait Middleware: Send + Sync {
    async fn handle(&self, ctx: RequestContext, next: Next)
        -> Result<Response, Error>;
}
```

Use capability-specific contexts for connection admission, requests, messages, datagrams, stream lifecycle . Avoid invoking application middleware for every RTP packet  unless explicitly required. Contexts expose normalized metadata, deadlines, cancellation and peer identity, without copying unnecessary payloads.

| Extension interface | Responsibilities |
|---|---|
| `Authenticator` / `Authorizer` | Identity and permission before execution |
| `Middleware` | Request, connection or session interception |
| `AuditSink` | Configurable structured durable audit events |
| `Observer` / `MetricExporter` | Optional telemetry and custom exporters |
| `Transport` / `Codec` | Protocol extension and serialization |
| `ResourcePolicy` | Admission and pressure handling |
| 

Provide optional API-key/JWT validators, CORS policies, rate limiting, request IDs, IP/peer allowlists, peer authorization and endpoint access policies. OAuth/OIDC may integrate with application-provided identity providers. TLS authenticates endpoint identity and encrypts transport; it does not authorize a user's application actions.

#### Mandatory safety requirements

- Local bind by default. Explicit configuration required for LAN/public listeners.
- Verify certificate names, chain and expiry; never globally disable TLS checks.
- Secure named pipe ACLs and Unix socket filesystem ownership/permissions; protect against stale-path and symlink attacks.
- Validate frame lengths, decompression size, HTTP headers, timeouts and message limits; reject malformed FlatBuffers safely.
- Control origin and host validation for browser-facing endpoints, prevent permissive CORS and cross-site WebSocket abuse, and trust forwarded headers only from configured proxies.
- Redact tokens, SQL parameters and personal information from default logs and traces.
- Mandatory audit: choose durable storage, bounded backpressure and fail-closed policy for critical actions. Do not silently drop compliance events as ordinary telemetry.

No custom security policy is forced on the application beyond safe transport defaults and resource safety. A public service must explicitly configure its chosen authentication and exposure policy or deliberately mark a route public.

## 8. Language SDKs, native ABI and browser WebAssembly

### Binding architecture

The Rust implementation is shared across supported native languages. Provide stable C-compatible ABI handles and an idiomatic wrapper in each language. Do not require users to write C wrappers themselves.

| SDK | Implementation |
|---|---|
| Rust | Direct native API; async/sync integration where appropriate |
| Go | `purego` dynamic calls into Rust `cdylib`; `CGO_ENABLED=0` on validated desktop/server targets |
| Python | PyO3/maturin wheels; async and sync wrappers |
| Node.js | N-API native addon, Promise/stream wrappers |
| Java | FFM or JNI, with optional Spring integration |
| .NET | P/Invoke and Task/async stream wrappers |
| Browser JS/TS | Browser networking, networking and stream APIs; WASM for shared compatible logic |

The `purego` project explicitly supports no-cgo native calls, but describes itself as beta; pin a tested version and validate its architecture-specific constraints. Its platform notes indicate that some targets, including its listed Android/iOS targets, require cgo; do not promise no-cgo Go mobile support. For initial Go release, target Windows, Linux/WSL2 and macOS amd64/arm64. Native Rust libraries remain necessary at runtime even when the Go build uses no cgo.

Package signed/checksummed platform-specific `.dll`, `.so`, `.dylib` assets. Go may use `embed` plus a secure, versioned extraction cache as an optional single-file distribution; avoid world-writable paths, symlink races and arbitrary library discovery. Support explicit paths and validate ABI version at load. Linux libc compatibility, Windows dependencies and Apple code signing require release validation.

### ABI and asynchronous execution

```c
#include <stdint.h>
#include <stddef.h>
typedef uint64_t uni_handle;
int32_t uni_abi_version(void);
int32_t uni_connect(const char* endpoint, uni_handle* out);
int32_t uni_submit(uni_handle handle, const uint8_t* data, size_t len,
                   uint64_t* request_id);
int32_t uni_poll(uni_handle handle, uint32_t timeout_ms, /* event */ void* out);
int32_t uni_cancel(uni_handle handle, uint64_t request_id);
void uni_buffer_free(void* ptr, size_t len);
int32_t uni_close(uni_handle handle);
```

This is a sketch, not a final ABI header. Prefer explicit fixed-width fields, documented structs with size/version, opaque handles and clear ownership. No Rust ABI, references, trait objects or futures cross FFI. Define which allocator releases a buffer, and never free with the wrong allocator. Do not retain unmanaged Go pointers across calls. Catch Rust panics before they unwind through foreign code; ensure exceptions/callback failures cannot corrupt runtime state. Use bounded event queues and completion IDs; Go/Python/Java wrappers dispatch callbacks on their own safe runtimes. Avoid holding Rust locks while invoking foreign user code. Benchmark callback and copy overhead separately. Provide clean cancellation and deterministic close/shutdown semantics.

Python callbacks need GIL-aware scheduling; Node callbacks need event-loop-safe dispatch; Java and .NET handlers need runtime thread attachment/marshalling where applicable. Never assume arbitrary code in these languages becomes fast simply because the networking engine is Rust.

### Browser WASM

Build compatible shared components for `wasm32-unknown-unknown` using wasm-bindgen/web-sys as appropriate. Use Fetch, WebSocket, WebTransport and RTCPeerConnection provided by the browser. WASM cannot bypass browser networking, mixed-content, CORS, permission or secure-context restrictions. Browsers cannot run native TCP/UDP listeners or open a Windows named pipe. Provide native client APIs for those capabilities outside the browser.

Use native browser decoding and standard video player libraries instead of porting an entire native media stack to WASM. Benchmark native TypeScript vs WASM implementation; use WASM where it improves reuse or computation, not by default for every byte. Test older/unsupported browser behaviour and explicit fallbacks, never silently weaken encryption. If WASI support is added later, keep it separate from browser builds and expose only authorized host capabilities.


## 9. Competitor analysis and differentiation

| Baseline | What to measure | Expected product differentiation (not a performance claim) |
|---|---|---|
| Go `net/http`, Gin/Fiber | HTTP throughput, p99, memory, deployment footprint | Multiple native transports and TLS configuration under one API |
| Spring Boot / Vert.x / Micronaut | Startup, memory, operability, metrics and middleware | Lightweight embedding and cross-language use |
| FastAPI/Uvicorn | Function-to-endpoint ergonomics and runtime overhead | Native protocol engines with Python convenience |
| Axum/Hyper/Tonic | Native Rust throughput and ergonomics | Unified socket, IPC, TLS, RPC and codec facade |
| ZeroMQ / NNG | Local messaging latency, message throughput | First-class standard web protocol interoperability |
| ConnectRPC / gRPC | Schema/toolchain, browser access and protocol compatibility | Optional raw/IPC/QUIC modes without custom standard protocol replacements |
| Caddy/Kestrel | Automatic HTTPS, cert rotation, HTTP/3 compatibility | Embeddability rather than external proxy requirements |

The target is not to replace Spring Boot or outperform every runtime unconditionally. Any speed or memory advantage must be demonstrated using equivalent workloads and the exact engines used under UniComm.

## 10. Performance plan and test matrix

Benchmark direct engine versus UniComm on the same hardware: TCP streams, UDP datagrams, Windows named pipes, Unix sockets, HTTP/1.1, HTTP/2, HTTP/3, WebSocket, gRPC and QUIC. Use fixed payload sizes (64 B, 1 KiB, 64 KiB, 1 MiB where applicable), hot/warm and cold connections, 1/10/100/1000 concurrency where safe, encryption on/off only for protocols where standards permit it. Report throughput, p50/p95/p99, allocations, CPU, RSS, startup and binary sizes. Include the incremental cost of FlatBuffers/JSON, middleware, observations and FFI.

**Proposed goals, subject to benchmark validation:** near direct-engine throughput (initial engineering target within 5% for representative steady-state workloads); basic instrumentation initially targets less than 2% throughput penalty for representative RPC, with rates adjusted from evidence; bounded queues and declared budget compliance under sustained overload. These are goals, not measured results.

**Conformance matrix:** native Rust clients; Go `CGO_ENABLED=0`; Python and Node wrappers; browser Fetch/WebSocket/WebTransport where supported; standard curl and gRPC clients; Windows, Linux, macOS, WSL2 cross-VM networking and Docker. Add malformed inputs, certificate expiry/renewal, UDP blocked fallback, trust-store differences, cancellation, SIGTERM, memory-pressure and repeated open/close tests.

## 11. Repository, artifacts and release plan

```text
unicom/
  Cargo.toml
  crates/
    unicom/                 # public facade
    unicom-core/
    unicom-native/
    unicom-ipc/
    unicom-http/
    unicom-quic/
    unicom-codec/
    unicom-tls/
    unicom-observe/
    unicom-resource/
    unicom-wasm/
    unicom-ffi/
  bindings/
    go/ python/ node/ browser/ java/ dotnet/
  examples/
    echo/ multi-transport/ local-https/ docker/
  configs/
    localhost.toml dev.toml prod.toml container.toml
  benchmarks/
  conformance/
  grafana/
  docs/
```

Publish independently versioned Cargo crate(s), Go modules with native shared binaries, Python wheels, npm packages and optional JVM/.NET wrappers. Keep ABI versioned separately from the Rust API. Produce signed artifacts, SBOM, license review, architecture/OS CI, security fuzzing and protocol conformance reports. A CLI can assist configuration, trust establishment, diagnostics and benchmarks; it is not required at runtime.

## 12. Independent milestones and release gates

| Gate | Scope | Required evidence |
|---|---|---|
| N0 — Feasibility | Stable ABI and `purego` proof, runtime-embedding spike, TLS/HTTP3 dependency validation | Go no-cgo smoke test and supported platform matrix |
| N1 — Local core | TCP, UDP, Windows named pipes, Unix sockets, stdio, framing | Cross-language echo and bounded-memory stress tests |
| N2 — Secure web | HTTPS/WSS, HTTP1/2, local CA trust workflow, ACME staging, HTTP3, **post-quantum hybrid X25519MLKEM768 (always on, Phase 1)** | Standards client conformance, expiry/renewal, UDP fallback |
| N3 — Higher-level protocols | gRPC, native QUIC, WebTransport, schema adapters | Protocol interop, streaming/cancellation and ALPN tests |
| N4 — SDKs and browser | Rust stable API, Go purego, Python, Node, browser + WASM; Java/.NET staged | ABI compatibility and cross-platform packaging |
| N5 — Production hardening | Prometheus/Grafana, bounded queues and resource budgets, security/middleware, optional gateway | p99/throughput benchmarks, overload recovery and release audit |

**First demo:** one Rust echo handler accessible via IPC and HTTPS; a Go client compiled with `CGO_ENABLED=0`, ordinary curl and a browser call it. Enable metrics, show a Grafana dashboard, and demonstrate bounded rejection under overload. No UniMedia or external infrastructure required.

## 13. Risks, unresolved design choices and references

**Key risks:** Rust ABI change, FFI callback overhead and native packaging; certificate trust installation across Windows/WSL2/containers; HTTP/3/QUIC protocol stack incompatibilities; exact CPU/memory budgets inside shared application runtimes; browser WASM restrictions; cross-protocol semantic mismatch; permission errors on local IPC. Every risk needs a regression test and documented mitigation before production release.

**Design choices requiring prototypes:** owned vs borrowed buffers across FFI; async completion queue/callback model; raw QUIC ALPN; browser WebTransport fallback; exact supported Go platform/architecture triples; TLS persistence/replica coordination; metrics collection default; memory accounting boundaries and hard-limit opt-in; API names and feature flags.

**Primary technical references**

- [Tokio](https://tokio.rs/), [Hyper](https://hyper.rs/), [Tonic](https://github.com/hyperium/tonic), [Quinn](https://github.com/quinn-rs/quinn), [interprocess](https://docs.rs/interprocess/).
- [HTTP/3 RFC 9114](https://www.rfc-editor.org/rfc/rfc9114); [QUIC RFC 9000](https://www.rfc-editor.org/rfc/rfc9000); [QUIC-TLS RFC 9001](https://www.rfc-editor.org/rfc/rfc9001).
- [Caddy automatic HTTPS](https://caddyserver.com/docs/automatic-https), [Let's Encrypt challenge types](https://letsencrypt.org/docs/challenge-types/), [ACME RFC 8555](https://www.rfc-editor.org/rfc/rfc8555).
- [FlatBuffers](https://flatbuffers.dev/), [WebTransport API](https://developer.mozilla.org/en-US/docs/Web/API/WebTransport), [purego](https://github.com/ebitengine/purego).
- [OpenTelemetry Rust](https://github.com/open-telemetry/opentelemetry-rust), [Prometheus](https://prometheus.io/docs/practices/instrumentation/).
- [Linux cgroups v2](https://docs.kernel.org/admin-guide/cgroup-v2.html), [Windows Job Objects](https://learn.microsoft.com/en-us/windows/win32/procthread/job-objects).

---

**Acceptance principle:** A developer independently imports UniComm, reaches it through standard and native communication interfaces, configures TLS/metrics/resource limits externally, and measures predictable behavior without relying on any other Deemwar product.


---

## Appendix A — Post-quantum cryptography (added v1.1, 3 December 2026)

> Proposed design. Full detail: `docs/architecture/pqc-architecture.md` and ADRs 0001–0019. Never describe the result as "quantum-proof".

**Principle.** Key exchange is protected now with a hybrid scheme, against harvest-now-decrypt-later. Signatures move to post-quantum where both ends are ours. Symmetric keys are 256-bit. Anything that depends on a peer or the wider ecosystem is listed as a gap, not claimed as covered.

| Surface | Decision |
|---|---|
| HTTPS, WSS, gRPC-TLS, HTTP/3, raw QUIC, WebTransport | TLS 1.3 **X25519MLKEM768 only** (no classical fallback, ADR-0014; `cnsa2`: MLKEM1024 only, ADR-0016); rustls + **aws-lc-rs** provider; optional FIPS provider |
| Policy | `[tls.pq] key_exchange = "require"` on every listener and client: PQ is mandatory (decision 2026-12-03). No `prefer`, no `off`; a classical-only peer fails closed (`TlsFailure{KeyExchangePolicy}`) |
| Raw TCP/UDP, IPC, stdio | No crypto. Never presented as secure; use `https`/`quic` for remote links |
| SSH tunnel connector | Require `mlkem768x25519-sha256` (OpenSSH 10 default) |
| Container behind gateway | PQ terminates at the gateway (Caddy 2.10+ defaults to hybrid); the internal plaintext hop is **not** PQ; **mandatory** internal mTLS with `require` (Appendix B) |
| Public certificates (ACME) | ECDSA **P-384** (never P-256 for new issuance; ADR-0015) until Merkle Tree Certificates (Let's Encrypt staging late 2026, prod 2027) |
| Private/local CA | ECDSA P-384/SHA-384 root and leaves by default (ADR-0015); ML-DSA-87 chain under `cnsa2` and optional ML-DSA-65 chain for peers that advertise ML-DSA, where the rustls/rcgen stack allows |
| Tokens / JWT | HMAC when the issuer verifies; ML-DSA (RFC 9964) or hybrid Ed25519+ML-DSA for third-party verification |
| Release artifacts | ML-DSA-87 detached signatures (ADR-0019) + classical (Sigstore / ECDSA P-384) during the transition; Go loader pins SHA-384 |
| Browser WASM | Browser does TLS; app-level PQ via libcrux-ml-kem / RustCrypto (aws-lc-rs does not target wasm32) |

**Config (proposed):**
```toml
[tls.pq]
key_exchange = "require"
groups = ["X25519MLKEM768"]     # mandatory; profile "cnsa2" = ["MLKEM1024"] (ADR-0014, ADR-0016)
profile = "default"              # or "cnsa2"; there is no weaker profile
fips = false
warn_on_classical = true
```

**Metrics:** `*_tls_handshakes_total{group,pq,outcome}`, `uni_pq_policy_rejections_total{surface}`. `tls status` shows the negotiated group. `doctor` warns when the provider is ring or when a `require` link negotiated classical.

**NSA advisory Dec 2026.** NSA CSA PP-26-4956 (1 Dec 2026), the 2 Dec NSA press release and the ONCD/NSA/CISA joint statement say: inventory crypto; use TLS 1.3 with PQC (hybrid per RFC 10024); remove weaker curves; base roots on RSA-3072 or P-384; reissue certificates and re-sign software; "exclusively use the approved cryptography profile", with no non-PQC defaults; and detect weak crypto in live traffic. This proposal's answer: **`require` everywhere** (X25519MLKEM768 only; `cnsa2` = MLKEM1024 + AES-256-GCM-SHA384 + ML-DSA-87 where the stack allows; ADR-0014, ADR-0016); **certificates ECDSA P-384 now, ML-DSA as the stack allows** (ADR-0015); `unicomm cbom` and `/metrics` for inventory and live detection (ADR-0018); ML-DSA-87 release signing (ADR-0019). The requirement-by-requirement mapping is in `docs/compliance/us-government-guidance.md` §2a.

**Benchmarks and tests:** hybrid vs classical full and resumed handshakes (latency, bytes, CPU, handshakes/s); a QUIC ClientHello split across two Initial packets; middlebox/large-ClientHello failures; PQ↔PQ, PQ↔classical and require-rejects-classical; HelloRetryRequest avoidance; interop with Chrome, Firefox, Safari, curl, Go 1.24+ and OpenSSL 3.5.

**Roadmap:** M0 provider and build-matrix probe · **MVP = Secure-web milestone ships mandatory hybrid (no classical fallback)** · private PQ CA and RFC 9964 tokens next · dual-signed releases at production hardening.

**Risks:** aws-lc-rs native build on Windows/musl/cross targets; rustls version skew across quinn/tonic/ACME crates; large-ClientHello middlebox failures (no fallback by design: classical-only peers are refused, ADR-0014); ML-DSA handshake size (hence no public PQ chains before MTC).

**References:** FIPS 203/204/205; NIST IR 8547 (final, Oct 2026); RFC 10024 (was draft-ietf-tls-ecdhe-mlkem); draft-becker-cnsa2-tls-profile; NSA CSA PP-26-4956 (Dec 2026); RFC 9964; RFC 9147; RFC 9605; RFC 9420; RFC 9180; rustls manual (defaults, FIPS); Cloudflare "State of the post-quantum Internet 2025"; OpenSSH pq.html; Let's Encrypt "A Post-Quantum Future" (2026). Full list: `docs/references/pqc-references.md`.


---

## Appendix B — Mandatory TLS everywhere and load balancing (added v1.1, 3 December 2026)

> Owner requirements: WebSocket over TLS locally and everywhere; a load balancer; TLS on every hop. See ADR-0010 and ADR-0011.

- **Local:** automatic local CA, so `https://localhost` and `wss://localhost` work by default after `trust install`.
- **TLS everywhere:** this **supersedes** the v1.0 plaintext container profile. Gateway/LB → app is re-encrypted over **mTLS** with private-CA certificates. `ws://`, `http://` and h2c exist only behind a compile-time `insecure-plaintext` feature, on loopback, for tests. All hops use hybrid PQ TLS (Appendix A). TURN is `turns:` only. Same-host IPC stays OS-ACL protected.
- **Load balancer (mandatory):** ≥2 LB instances. L7 for HTTPS, gRPC and WSS (Upgrade, socket-lifetime affinity, drain with close 1001 and jittered reconnect). L4/QUIC-LB connection-ID routing for HTTP/3, QUIC and WebTransport. SFU media goes direct to each SFU's advertised IP, with room placement by consistent hash. HLS/DASH can hit any replica plus an optional CDN. PROXY protocol v2 / trusted X-Forwarded-For. The library provides `/healthz`, `/readyz`, graceful drain, PROXY-v2 parsing and CID/room-placement hooks.

```toml
# container / replica profile (replaces tls.mode = "external")
[server]
bind = "0.0.0.0"
port = 8443

[tls]
mode = "internal"            # private-CA cert, mTLS from the LB
client_auth = "require"      # only the LB / peers with CA-issued certs
[tls.pq]
key_exchange = "require"     # both ends are ours

[lb]
trusted_proxies = ["10.0.0.0/8"]
proxy_protocol = "v2"
drain_timeout_s = 30
readiness_path = "/readyz"
```

**Tests:** rolling deploy with zero dropped HTTP requests, measured WSS reconnect time, QUIC migration through the LB, SFU failover, and a `doctor` failure on any plaintext listener.
