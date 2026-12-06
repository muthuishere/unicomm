//go:build !go1.25

package interop

import "crypto/tls"

// Go 1.24 has no ConnectionState.CurveID: the server-side log is the evidence there.
func curveOf(tls.ConnectionState) string { return "n/a(go1.24)" }
