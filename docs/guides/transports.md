# unicomm net: raw transports

`unicomm net send|listen|ping <endpoint>` moves bytes over tcp, tls, udp, unix sockets, Windows named pipes and stdio.
Implementation: `mvp/src/transport.rs`. Tests: `cd mvp && cargo test --test transport`.

| endpoint | notes |
|---|---|
| `tls://host:port` | rustls with the UniComm policy setup. Prints `* tls key_exchange=... post_quantum=... policy=...`. Honours `--policy hybrid\|pq-required\|cnsa2\|classical` and `--cacert`. |
| `tcp://host:port` | plaintext |
| `udp://host:port` | plaintext datagrams; listener caps datagram size and prints the peer |
| `unix:///path.sock` | plaintext, unix only |
| `npipe://./pipe/name` | plaintext, Windows only, send/ping only (not compiled or tested on other platforms) |
| `stdio://cmd?arg=a&arg=b` or `stdio://` + `--exec "cmd args"` | spawns the command, talks over its stdin/stdout |

**Only tls:// is encrypted.** Everything else has no cryptography; the CLI prints
`* plaintext transport: not post-quantum, not encrypted` and, under `--policy pq-required|cnsa2`, refuses with an error.

## Examples

```
unicomm net listen tcp://127.0.0.1:7000 --echo --frame        # shell 1
unicomm net send   tcp://127.0.0.1:7000 -d hello --frame      # shell 2
unicomm net ping   tcp://127.0.0.1:7000 --frame -c 5

unicomm net listen tls://127.0.0.1:7001 --echo --policy pq-required
unicomm net send   tls://127.0.0.1:7001 -d hi --policy pq-required --hex
unicomm net listen tcp://127.0.0.1:7002 --exec "tr a-z A-Z"   # each connection bridged to a command
```

The TLS listener uses the local dev CA in `--cert-dir` (default `./certs`, created if missing, same as `unicomm server`) or `--cert/--key`.

## Framing

`--frame` = u32 big-endian length prefix per message. The announced length is checked against `--max-frame`
(default 1 MiB) before any payload buffer exists; the buffer grows only as bytes arrive. Framing sits behind the `Framer`
trait so the codec framing can replace `LengthPrefix` later.

## Limits (bounded memory)

`--max-frame`, `--max-datagram` (default 65507), `--max-conns` (64; at the limit the listener stops accepting),
`--read-timeout` (30 s, one timeout around a whole frame, so a slow-loris trickle is cut off), `--conn-timeout` (300 s),
client `--timeout` (10 s) and `--max-read` (1 MiB).

Without `--read`, send writes, half-closes and reads to EOF; `--read N` reads up to N bytes (`--read 0`: none).
