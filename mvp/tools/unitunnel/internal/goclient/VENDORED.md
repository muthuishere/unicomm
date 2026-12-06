# Vendored pure-Go relay client with the UniComm TLS policy

`client.go` and `policy.go` are verbatim copies (package `goclient`) of `mvp/relay/goclient` in this repository
(last changed in commit 7d3e43b). They are copied, not imported across modules or worktrees, so unitunnel builds
on its own. It uses only crypto/tls (Go's X25519MLKEM768) and has no CGO, so it cross-compiles to android/arm64.

Local changes: none. Do not edit here; re-copy from `mvp/relay/goclient` and re-run `go test ./...`.
The client is the "shop" side of ownshop-relay.v1 (yamux server over a websocket); in tunnel mode the "shop" is the
user's machine and the visitor requests it serves are proxied to a local port by `../../proxy.go`.
