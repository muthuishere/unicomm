# Vendored pure-Go shop client with the UniComm TLS policy

`client.go` and `policy.go` are verbatim copies (package `goclient`) of
`postquant-wt/relay-goclient/mvp/relay/goclient` (branch relay/goclient). Copied, not imported across worktrees.
It uses only crypto/tls (Go X25519MLKEM768), so the tests show what an Android/CGO-free shop negotiates.
Do not edit here; re-copy.
