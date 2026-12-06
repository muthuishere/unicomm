//go:build go1.25

package interop

import "crypto/tls"

// curveOf reports the key-exchange group the Go client says it negotiated (ConnectionState.CurveID, Go 1.25+).
func curveOf(s tls.ConnectionState) string { return s.CurveID.String() }
