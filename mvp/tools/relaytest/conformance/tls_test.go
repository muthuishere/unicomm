package conformance

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/goclient"
	"github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/harness"
	"github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/pki"
)

// requireRust skips a case that exercises a Rust-relay-only flag or leg (TLS policy, --recheck-secs, unix forward,
// --dropped-window-secs). The Go reference relay is plain-only.
func requireRust(t *testing.T) {
	t.Helper()
	if relayName == "refrelay (Go reference)" {
		t.Skip("Rust relay only (needs RELAY_BIN)")
	}
}

func startTLSRelay(t *testing.T, policy string, extra ...string) (*harness.Relay, *pki.Bundle) {
	t.Helper()
	b, err := pki.Make(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	keys := harness.WriteKeys(t.TempDir(), map[string]string{name: key})
	return harness.StartRelay(t, relayBin, harness.RelayOpts{KeysFile: keys, TLSCert: b.CertFile, TLSKey: b.KeyFile, Policy: policy, Extra: extra}), b
}

// goShop runs the pure-Go policy client against r. It records the negotiated key exchange and every state change.
type goShop struct {
	mu     sync.Mutex
	kx     string
	pq     bool
	conn   bool
	states []string
	errs   []error
	done   chan error
	cancel context.CancelFunc
}

func runGoShop(t *testing.T, r *harness.Relay, b *pki.Bundle, p goclient.Policy, trust bool) *goShop {
	t.Helper()
	s := &goShop{done: make(chan error, 1)}
	cfg := goclient.Config{
		URL: r.ShopURL(), Name: name, AppKey: func() string { return key }, Handler: tag("go-shop"), Policy: p,
		MaxBackoff: 200 * time.Millisecond,
		OnConnect: func(kx string, pq bool) {
			s.mu.Lock()
			s.kx, s.pq, s.conn = kx, pq, true
			s.mu.Unlock()
		},
		OnState: func(st string, err error) {
			s.mu.Lock()
			s.states = append(s.states, st)
			if err != nil {
				s.errs = append(s.errs, err)
			}
			s.mu.Unlock()
		},
	}
	if trust {
		cfg.TLS = &tls.Config{RootCAs: b.Pool}
	}
	ctx, cancel := context.WithCancel(context.Background())
	s.cancel = cancel
	go func() { s.done <- goclient.Run(ctx, cfg) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-s.done:
		case <-time.After(3 * time.Second):
		}
	})
	return s
}

func (s *goShop) snapshot() (kx string, pq, conn bool, errs []error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.kx, s.pq, s.conn, append([]error(nil), s.errs...)
}

func (s *goShop) waitConnected(t *testing.T) (string, bool) {
	t.Helper()
	waitFor(t, 10*time.Second, "pure-Go shop online over wss", func() bool { _, _, c, _ := s.snapshot(); return c })
	kx, pq, _, _ := s.snapshot()
	return kx, pq
}

// Hybrid policy: the pure-Go (CGO-free, crypto/tls) shop negotiates X25519MLKEM768 and visitors reach it end to end.
func TestTLSHybridNegotiatesPQ(t *testing.T) {
	requireRust(t)
	t.Parallel()
	r, b := startTLSRelay(t, "hybrid")
	s := runGoShop(t, r, b, goclient.Hybrid, true)
	kx, pq := s.waitConnected(t)
	if !pq || kx != "X25519MLKEM768" {
		t.Errorf("hybrid relay + hybrid pure-Go shop negotiated %q (pq=%v), want X25519MLKEM768", kx, pq)
	}
	res, body := visit(t, r, httpClient(), name, "GET", "/chat", nil, nil)
	if res.StatusCode != 200 || string(body) != "go-shop" {
		t.Errorf("visit through wss shop: %d %q, want 200 go-shop", res.StatusCode, body)
	}
}

// Hybrid policy keeps classical-only shops working (reported as non-PQ), pq-required would not.
func TestTLSHybridAcceptsClassicalShop(t *testing.T) {
	requireRust(t)
	t.Parallel()
	r, b := startTLSRelay(t, "hybrid")
	s := runGoShop(t, r, b, goclient.Classical, true)
	kx, pq := s.waitConnected(t)
	if pq || kx == "X25519MLKEM768" {
		t.Errorf("classical shop reported pq=%v kx=%q, want classical", pq, kx)
	}
	res, body := visit(t, r, httpClient(), name, "GET", "/chat", nil, nil)
	if res.StatusCode != 200 || string(body) != "go-shop" {
		t.Errorf("visit through classical wss shop: %d %q", res.StatusCode, body)
	}
}

// pq-required: a PQ-capable shop connects and negotiates X25519MLKEM768 ...
func TestTLSPQRequiredAcceptsPQShop(t *testing.T) {
	requireRust(t)
	t.Parallel()
	r, b := startTLSRelay(t, "pq-required")
	s := runGoShop(t, r, b, goclient.PQRequired, true)
	kx, pq := s.waitConnected(t)
	if !pq || kx != "X25519MLKEM768" {
		t.Errorf("pq-required relay negotiated %q (pq=%v)", kx, pq)
	}
	res, body := visit(t, r, httpClient(), name, "GET", "/chat", nil, nil)
	if res.StatusCode != 200 || string(body) != "go-shop" {
		t.Errorf("visit: %d %q", res.StatusCode, body)
	}
}

// ... and a classical-only shop client is refused at the handshake: it never gets online, the relay never registers
// a session, and visitors get 503 shop_offline. Checked with the real client and with a bare crypto/tls dial.
func TestTLSPQRequiredRefusesClassicalShop(t *testing.T) {
	requireRust(t)
	t.Parallel()
	r, b := startTLSRelay(t, "pq-required", "--hold-secs", "1")
	s := runGoShop(t, r, b, goclient.Classical, true)
	waitFor(t, 10*time.Second, "classical shop client to report a failed dial", func() bool { _, _, _, e := s.snapshot(); return len(e) > 0 })
	time.Sleep(1500 * time.Millisecond) // a few backoff retries; none may succeed
	_, _, conn, errs := s.snapshot()
	if conn {
		t.Fatal("classical-only shop client connected to a pq-required relay")
	}
	var ref *goclient.Refused
	for _, e := range errs {
		if errors.As(e, &ref) {
			t.Errorf("handshake refusal surfaced as an HTTP refusal %v, want a TLS failure", e)
		}
	}
	// raw handshakes: classical-only TLS 1.3, and a TLS 1.2 hello, both fail; X25519MLKEM768 succeeds
	dial := func(cfg *tls.Config) (*tls.ConnectionState, error) {
		cfg.RootCAs = b.Pool
		cfg.ServerName = "localhost"
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", r.ShopAddr, cfg)
		if err != nil {
			return nil, err
		}
		defer c.Close()
		st := c.ConnectionState()
		return &st, nil
	}
	if st, err := dial(&tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519}}); err == nil {
		t.Errorf("classical X25519-only handshake succeeded against pq-required (curve %s)", st.CurveID)
	}
	if st, err := dial(&tls.Config{MaxVersion: tls.VersionTLS12}); err == nil {
		t.Errorf("TLS 1.2 handshake succeeded against pq-required (version %x)", st.Version)
	}
	st, err := dial(&tls.Config{MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}})
	if err != nil || st.CurveID != tls.X25519MLKEM768 {
		t.Errorf("PQ handshake against pq-required: err=%v", err)
	}
	res, body := visit(t, r, httpClient(), name, "GET", "/chat", nil, nil)
	if res.StatusCode != 503 || !strings.Contains(string(body), "shop_offline") {
		t.Errorf("visit with no shop session: %d %q, want 503 shop_offline", res.StatusCode, body)
	}
}

// A shop that does not trust the relay's CA must not connect (the cert is really checked).
func TestTLSUntrustedCertRefused(t *testing.T) {
	requireRust(t)
	t.Parallel()
	r, b := startTLSRelay(t, "hybrid")
	s := runGoShop(t, r, b, goclient.Hybrid, false)
	waitFor(t, 10*time.Second, "untrusted dial to fail", func() bool { _, _, _, e := s.snapshot(); return len(e) > 0 })
	if _, _, conn, errs := s.snapshot(); conn || !strings.Contains(errs[0].Error(), "certificate") {
		t.Errorf("untrusted CA: connected=%v err=%v, want a certificate error", conn, errs)
	}
}
