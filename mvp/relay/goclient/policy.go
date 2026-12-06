// Package goclient is the pure-Go, CGO-free shop side of the ownshop-relay.v1 protocol with the
// UniComm TLS policy. It uses only crypto/tls (Go 1.24+ ships X25519MLKEM768), so it builds and runs
// natively on android/arm64 where dlopen of the Rust core is not an option (Android 10+ cannot exec
// files an app writes).
package goclient

import (
	"crypto/tls"
	"errors"
	"fmt"
)

// Policy mirrors the UniComm core policies that crypto/tls can express.
// cnsa2 (ML-KEM-1024 only) is not offered: Go's TLS stack has no MLKEM1024 group.
type Policy string

const (
	Hybrid     Policy = "hybrid"      // X25519MLKEM768 first, classical fallback, always reported
	PQRequired Policy = "pq-required" // X25519MLKEM768 only; classical peers are refused
	Classical  Policy = "classical"   // explicit opt-in
)

// ErrPQRequired is returned when the policy demands post-quantum and the session is not.
var ErrPQRequired = errors.New("PQ_REQUIRED: peer did not negotiate X25519MLKEM768")

// TLSConfig returns the crypto/tls configuration for p. An empty policy means Hybrid.
func TLSConfig(p Policy) (*tls.Config, error) {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	switch p {
	case "", Hybrid:
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384}
	case PQRequired:
		c.MinVersion = tls.VersionTLS13
		c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	case Classical:
		c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}
	default:
		return nil, fmt.Errorf("unknown policy %q", p)
	}
	return c, nil
}

// KeyExchange reports the negotiated group and whether it is post-quantum.
func KeyExchange(s tls.ConnectionState) (name string, postQuantum bool) {
	pq := s.CurveID == tls.X25519MLKEM768
	return s.CurveID.String(), pq
}
