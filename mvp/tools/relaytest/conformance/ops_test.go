package conformance

import (
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/harness"
	relay "github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/shopclient"
)

// --auth-url re-check: with a still-valid key the session survives several re-checks; the relay really calls the
// auth service again (call count grows); when the auth service starts answering 401/403/404 for the name the live
// session is cut, the shop client is refused on redial, and visitors get 503 shop_offline.
func TestAuthURLRecheckKeepsValidSession(t *testing.T) {
	requireRust(t)
	t.Parallel()
	stub := harness.NewAuthStub(key)
	defer stub.Close()
	r := harness.StartRelay(t, relayBin, harness.RelayOpts{AuthURL: stub.URL, Extra: []string{"--recheck-secs", "1"}})
	startShop(t, r, name, key, tag("rechecked"))
	n0 := stub.CallCount()
	time.Sleep(3500 * time.Millisecond)
	if n := stub.CallCount(); n < n0+3 {
		t.Errorf("auth service called %d times in 3.5 s with --recheck-secs 1 (was %d), want >= 3 more", n, n0)
	}
	res, body := visit(t, r, httpClient(), name, "GET", "/chat", nil, nil)
	if res.StatusCode != 200 || string(body) != "rechecked" {
		t.Errorf("after re-checks: %d %q, want 200 rechecked", res.StatusCode, body)
	}
}

func TestAuthURLRevocation(t *testing.T) {
	requireRust(t)
	for _, code := range []int{401, 403, 404} {
		code := code
		t.Run(http.StatusText(code), func(t *testing.T) {
			t.Parallel()
			stub := harness.NewAuthStub(key)
			defer stub.Close()
			r := harness.StartRelay(t, relayBin, harness.RelayOpts{AuthURL: stub.URL, Extra: []string{"--recheck-secs", "1", "--hold-secs", "1"}})
			a, _, err := rawDial(t, r, name, key, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer a.Close()
			if res, b := visit(t, r, httpClient(), name, "GET", "/chat", nil, nil); res.StatusCode != 200 {
				t.Fatalf("before revocation: %d %q", res.StatusCode, b)
			}
			stub.Set(name, code)
			t0 := time.Now()
			select {
			case <-a.Sess.CloseChan():
			case <-time.After(5 * time.Second):
				t.Fatalf("session still alive 5 s after the auth service answered %d (--recheck-secs 1)", code)
			}
			t.Logf("revoked session cut %.1fs after the auth service answered %d", time.Since(t0).Seconds(), code)
			// a redial is refused with the auth service's status, passed straight through
			if _, st, _ := rawDial(t, r, name, key, nil); st != code {
				t.Errorf("redial after revocation: HTTP %d, want %d", st, code)
			}
			res, body := visit(t, r, httpClient(), name, "GET", "/chat", nil, nil)
			if res.StatusCode != 503 || !strings.Contains(string(body), "shop_offline") {
				t.Errorf("visit after revocation: %d %q, want 503 shop_offline", res.StatusCode, body)
			}
		})
	}
}

// A real shop client whose link is revoked mid-session stops for good (it gets the 401/403/404 on redial).
func TestAuthURLRevocationStopsRealClient(t *testing.T) {
	requireRust(t)
	t.Parallel()
	stub := harness.NewAuthStub(key)
	defer stub.Close()
	r := harness.StartRelay(t, relayBin, harness.RelayOpts{AuthURL: stub.URL, Extra: []string{"--recheck-secs", "1", "--hold-secs", "1"}})
	c := startShop(t, r, name, key, tag("x"))
	stub.Set(name, 403)
	waitFor(t, 8*time.Second, "real client to stop after revocation", func() bool { return c.Status().State == relay.Stopped })
}

// If the auth service is unreachable at re-check time the live session is kept (fail open for a running shop);
// a NEW dial is not served while it is down.
func TestAuthURLUnavailableKeepsSession(t *testing.T) {
	requireRust(t)
	t.Parallel()
	stub := harness.NewAuthStub(key)
	r := harness.StartRelay(t, relayBin, harness.RelayOpts{AuthURL: stub.URL, Extra: []string{"--recheck-secs", "1"}})
	startShop(t, r, name, key, tag("still-here"))
	stub.Close()
	time.Sleep(3 * time.Second)
	res, body := visit(t, r, httpClient(), name, "GET", "/chat", nil, nil)
	if res.StatusCode != 200 || string(body) != "still-here" {
		t.Errorf("auth service down at re-check: %d %q, want the session kept (200 still-here)", res.StatusCode, body)
	}
}

// Forward leg on a unix socket: /up, /metrics, a proxied request, and X-Relay-Name routing all work over it;
// the socket file exists; a stale socket from a killed relay does not stop a restart.
func TestForwardUnixSocket(t *testing.T) {
	requireRust(t)
	t.Parallel()
	keys := harness.WriteKeys(t.TempDir(), map[string]string{name: key})
	r := harness.StartRelay(t, relayBin, harness.RelayOpts{KeysFile: keys, ForwardUnix: true})
	if st, err := os.Stat(r.Sock()); err != nil || st.Mode()&os.ModeSocket == 0 {
		t.Fatalf("forward socket %s: %v", r.Sock(), err)
	}
	c := r.Client()
	get := func(path string) (int, string) {
		res, err := c.Get(r.FwdURL() + path)
		if err != nil {
			t.Fatalf("GET %s over unix: %v", path, err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	if code, _ := get("/up"); code != 200 {
		t.Errorf("/up over unix: %d", code)
	}
	if code, body := get("/metrics"); code != 200 || !strings.Contains(body, "session") {
		t.Errorf("/metrics over unix: %d %.100q", code, body)
	}
	startShop(t, r, name, key, harness.NewShop().Handler())
	e := visitEcho(t, r, nil, "GET", "/chat", nil, map[string]string{"CF-Connecting-IP": "203.0.113.9"})
	if e.Host != name+".ownshopai.store" {
		t.Errorf("Host over the unix leg = %q, want %s.ownshopai.store", e.Host, name)
	}
	if res, b := visit(t, r, nil, "nobody", "GET", "/chat", nil, nil); res.StatusCode != 503 || !strings.Contains(string(b), "shop_offline") {
		t.Errorf("unknown shop over unix: %d %q", res.StatusCode, b)
	}
	r.Kill()
	if _, err := os.Stat(r.Sock()); err != nil {
		t.Logf("socket removed on SIGKILL? %v", err)
	}
	r.Restart() // StartRelay's readiness check goes over the unix socket
}

// The forward leg refuses a public address (contract: loopback or unix socket only).
func TestForwardLegRefusesPublicAddress(t *testing.T) {
	requireRust(t)
	t.Parallel()
	keys := harness.WriteKeys(t.TempDir(), map[string]string{name: key})
	cmd := exec.Command(relayBin, "--plain", "--listen", harness.FreeAddr(), "--forward-listen", "0.0.0.0:"+portOf(harness.FreeAddr()), "--keys-file", keys)
	done := make(chan error, 1)
	var out strings.Builder
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		if err == nil {
			t.Error("relay accepted --forward-listen 0.0.0.0 and exited 0")
		}
	case <-time.After(3 * time.Second):
		cmd.Process.Kill()
		<-done
		t.Errorf("relay kept running with --forward-listen 0.0.0.0 (public address): %s", out.String())
	}
}

func portOf(addr string) string { _, p, _ := net.SplitHostPort(addr); return p }

// A shop that dropped longer ago than the window gets NO hold: immediate 503 shop_offline + X-Relay-Offline: 1,
// while one inside the window is held. Fast variant: --dropped-window-secs 2 --hold-secs 6.
func TestDroppedBeyondWindowNoHold(t *testing.T) {
	requireRust(t)
	t.Parallel()
	r := harness.StartRelay(t, relayBin, harness.RelayOpts{KeysFile: harness.WriteKeys(t.TempDir(), map[string]string{name: key}),
		Extra: []string{"--dropped-window-secs", "2", "--hold-secs", "6"}})
	a, _, err := rawDial(t, r, name, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	time.Sleep(300 * time.Millisecond)
	// inside the window: held (the shop redials after 1.5 s and the request is answered)
	done := make(chan time.Duration, 1)
	t0 := time.Now()
	go func() { visit(t, r, httpClient(), name, "GET", "/chat", nil, nil); done <- time.Since(t0) }()
	time.Sleep(1500 * time.Millisecond)
	b, _, err := rawDial(t, r, name, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d := <-done; d < 1200*time.Millisecond {
		t.Errorf("request inside the window answered in %s, want it held until the redial (~1.5 s)", d)
	}
	b.Close()
	time.Sleep(2800 * time.Millisecond) // now beyond the 2 s window
	t1 := time.Now()
	res, body := visit(t, r, httpClient(), name, "GET", "/chat", nil, nil)
	d := time.Since(t1)
	if res.StatusCode != 503 || !strings.Contains(string(body), "shop_offline") || res.Header.Get("X-Relay-Offline") != "1" {
		t.Errorf("beyond the window: %d %q X-Relay-Offline=%q", res.StatusCode, body, res.Header.Get("X-Relay-Offline"))
	}
	if d > time.Second {
		t.Errorf("beyond the window the request took %s, want an immediate 503 (no 6 s hold)", d)
	}
}

// Same at the contract's real numbers: dropped 125 s ago (default 2 min window, default 15 s hold) -> immediate 503.
func TestDroppedOverTwoMinutesNoHold(t *testing.T) {
	requireRust(t)
	if testing.Short() {
		t.Skip("takes 125 s")
	}
	t.Parallel()
	r := startRelay(t)
	a, _, err := rawDial(t, r, name, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	time.Sleep(125 * time.Second)
	t0 := time.Now()
	res, body := visit(t, r, httpClient(), name, "GET", "/chat", nil, nil)
	d := time.Since(t0)
	if res.StatusCode != 503 || !strings.Contains(string(body), "shop_offline") || res.Header.Get("X-Relay-Offline") != "1" {
		t.Errorf("dropped 125 s ago: %d %q X-Relay-Offline=%q", res.StatusCode, body, res.Header.Get("X-Relay-Offline"))
	}
	if d > time.Second {
		t.Errorf("dropped 125 s ago: request took %s, want immediate (no hold)", d)
	}
}
