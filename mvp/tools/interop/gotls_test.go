package interop

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

const grpGo = "Go crypto/tls client vs UniComm server"

var _ = testing.Short

func rootPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pem, _ := os.ReadFile(caFile)
	pool.AppendCertsFromPEM(pem)
	return pool
}

// goTLS returns a client that dials addr, handshakes with a Go crypto/tls config shaped by mod, and does one GET.
func goTLS(mod func(*tls.Config)) func(addr string) (string, error) {
	return func(addr string) (string, error) {
		cfg := &tls.Config{RootCAs: rootPool(), ServerName: "localhost", NextProtos: []string{"http/1.1"}}
		mod(cfg)
		raw, err := net.DialTimeout("tcp", addr, 3*time.Second)
		if err != nil {
			return "", err
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(6 * time.Second))
		c := tls.Client(raw, cfg)
		if err := c.Handshake(); err != nil {
			return "", err
		}
		st := c.ConnectionState()
		fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
		body, _ := io.ReadAll(c)
		line := ""
		if i := strings.LastIndex(strings.TrimSpace(string(body)), "\n"); i >= 0 {
			line = strings.TrimSpace(string(body))[i+1:]
		}
		return fmt.Sprintf("%s curve=%s cipher=%s | %s", tls.VersionName(st.Version), curveOf(st), tls.CipherSuiteName(st.CipherSuite), line), nil
	}
}

func TestGoClient(t *testing.T) {
	goVer := "Go " + goVersion()
	def := func(*tls.Config) {}
	classical := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} }
	tls12 := func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }
	pqOnly := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} }
	hrr := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.X25519MLKEM768} }
	secp256 := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveID(gSecP256MLKEM)} }
	mlkem1024 := func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveID(gMLKEM1024)} }
	cases := []tcase{
		{scenario: "default config (offers X25519MLKEM768 first)", port: portHybrid, want: "pq", run: goTLS(def)},
		{scenario: "default config", port: portPQ, want: "pq", run: goTLS(def)},
		{scenario: "default config (no pure MLKEM1024 group offered)", port: portCnsa2, want: "refused:no_shared_group", run: goTLS(def)},
		{scenario: "CurvePreferences=[MLKEM1024] (cnsa2 also needs ML-DSA-87 chain verification in Go: toolchain dependent, observed not asserted)", port: portCnsa2, want: "info", run: goTLS(mlkem1024)},
		{scenario: "downgrade: classical-only (X25519, P-256)", port: portHybrid, want: "classical", run: goTLS(classical)},
		{scenario: "downgrade: classical-only (X25519, P-256)", port: portPQ, want: "refused:no_shared_group", run: goTLS(classical)},
		{scenario: "classical-only", port: portClassic, want: "classical", run: goTLS(classical)},
		{scenario: "downgrade: TLS 1.2 only (MaxVersion=1.2)", port: portHybrid, want: "classical", run: goTLS(tls12)},
		{scenario: "downgrade: TLS 1.2 only (MaxVersion=1.2)", port: portPQ, want: "refused:protocol_version", run: goTLS(tls12)},
		{scenario: "downgrade: TLS 1.2 only", port: portCnsa2, want: "refused:protocol_version", run: goTLS(tls12)},
		{scenario: "PQ-only client (X25519MLKEM768 only)", port: portClassic, want: "refused:no_shared_group", run: goTLS(pqOnly)},
		{scenario: "other PQ hybrid only (SecP256r1MLKEM768): pq-required accepts X25519MLKEM768 only", port: portPQ, want: "refused:no_shared_group", run: goTLS(secp256)},
		{scenario: "CurvePreferences [X25519, X25519MLKEM768]: Go ignores the order and sends the PQ share first, so no HelloRetryRequest (cannot exercise the HRR path; see the raw and OpenSSL rows)", port: portPQ, want: "pq", wantHRR: bp(false), run: goTLS(hrr)},
		{scenario: "same ordering against hybrid: Go still leads with X25519MLKEM768", port: portHybrid, want: "pq", wantHRR: bp(false), run: goTLS(hrr)},
	}
	for _, c := range cases {
		c.group, c.client = grpGo, goVer
		runCase(t, c)
	}
}
