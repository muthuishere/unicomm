# Vendored shop relay client

`relay.go` is a verbatim, unmodified copy of the real OwnShop shop client:

- source: `ownshopsession/wt/relay-client/relay/relay.go` (package `relay`, upstream module `github.com/ownshopai/ownshopai`)
- upstream commit: 4b3a45d (relay-client worktree)
- sha256: 4b3a45d40dd2fdf33c451f3eac1c5999ec91e9f6a96e236e7d810d1254cb3a1c

It is copied (not imported) so the conformance suite and the bench drive the exact client the shops ship, with no
dependency on the upstream repo. Do not edit it here; re-copy it and update the sha256 above.
