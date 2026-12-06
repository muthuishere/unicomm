package conformance

import (
	"context"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/harness"
	relay "github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/shopclient"
)

// A shop that dropped moments ago is held up to 15 s: a quick redial loses nothing.
func TestHoldUntilRedial(t *testing.T) {
	t.Parallel()
	r := startRelay(t)
	a, _, err := rawDial(t, r, name, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	time.Sleep(300 * time.Millisecond) // the relay notices the drop
	c := httpClient()
	type out struct {
		code int
		body string
		d    time.Duration
	}
	done := make(chan out, 1)
	t0 := time.Now()
	go func() {
		res, b := visit(t, r, c, name, "GET", "/chat", nil, nil)
		done <- out{res.StatusCode, string(b), time.Since(t0)}
	}()
	time.Sleep(3 * time.Second)
	b, _, err := rawDial(t, r, name, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	select {
	case o := <-done:
		if o.code != 200 || o.body != "raw" {
			t.Errorf("held request answered %d %q, want 200 from the redialed shop", o.code, o.body)
		}
		if o.d < 2500*time.Millisecond || o.d > 8*time.Second {
			t.Errorf("held request took %s, want about 3 s (waiting for the redial)", o.d)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("held request never answered")
	}
}

// ... and after 15 s without a redial the visitor gets 503 {"error":"shop_offline"} + X-Relay-Offline: 1.
func TestHoldExpiresShopOffline(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 15 s")
	}
	t.Parallel()
	r := startRelay(t)
	a, _, err := rawDial(t, r, name, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	a.Close()
	time.Sleep(300 * time.Millisecond)
	t0 := time.Now()
	res, body := visit(t, r, httpClient(), name, "GET", "/chat", nil, nil)
	d := time.Since(t0)
	if res.StatusCode != 503 || !strings.Contains(string(body), "shop_offline") || res.Header.Get("X-Relay-Offline") != "1" {
		t.Errorf("after the hold: %d %q X-Relay-Offline=%q", res.StatusCode, body, res.Header.Get("X-Relay-Offline"))
	}
	if d < 14*time.Second || d > 17*time.Second {
		t.Errorf("held for %s, want 15 s", d)
	}
}

// 30 s per request: a shop that never answers is cut off by the relay at about 30 s (any 5xx; Go: 504).
func TestRequestTimeout30s(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 30 s")
	}
	t.Parallel()
	r := startRelay(t)
	shop := harness.NewShop()
	startShop(t, r, name, key, shop.Handler())
	t0 := time.Now()
	res, err := r.Visit(httpClient(), name, "GET", "/chat?sleep=40000", nil, nil)
	d := time.Since(t0)
	if err == nil {
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode < 500 {
			t.Errorf("a request the shop sat on for 40 s ended %d, want a 5xx at about 30 s", res.StatusCode)
		}
	}
	if d < 28*time.Second || d > 34*time.Second {
		t.Errorf("request cut after %s, want about 30 s", d)
	}
	// the relay keeps serving
	visitEcho(t, r, httpClient(), "GET", "/chat", nil, nil)
}

// The relay (yamux client, keepalive on) pings the shop; a shop that answers stays connected.
func TestKeepalivePings(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 35 s")
	}
	t.Parallel()
	r := startRelay(t)
	rs, _, err := rawDial(t, r, name, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	waitFor(t, 40*time.Second, "a keepalive ping from the relay", func() bool { return rs.Frames()[harness.FramePing] > 0 })
	if rs.Sess.IsClosed() {
		t.Fatal("session closed although the shop answered the ping")
	}
	if res, body := visit(t, r, httpClient(), name, "GET", "/chat", nil, nil); res.StatusCode != 200 || string(body) != "raw" {
		t.Errorf("after the ping: %d %q", res.StatusCode, body)
	}
}

// A shop that stops answering pings is dropped by the relay, so a vanished shop (NAT timeout, doze) does not stay
// "online" forever. The Go relay (yamux keepalive 30 s + 10 s write timeout) notices in about 40 s; the contract only
// says "keepalive on", so anything within RELAY_DEAD_SHOP_WAIT (default 90 s, under the 2 min redial-hold window) passes.
// The shop stops READING (so neither yamux pings nor websocket pings are answered); we look after the wait.
func TestKeepaliveDetectsDeadShop(t *testing.T) {
	if testing.Short() {
		t.Skip("takes 90 s")
	}
	t.Parallel()
	wait := 90 * time.Second
	if v, err := time.ParseDuration(os.Getenv("RELAY_DEAD_SHOP_WAIT")); err == nil {
		wait = v
	}
	r := startRelay(t)
	rs, _, err := rawDial(t, r, name, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	rs.Freeze()
	time.Sleep(wait)
	rs.Thaw()
	select {
	case <-rs.Sess.CloseChan():
	case <-time.After(3 * time.Second):
		t.Fatalf("relay kept a shop that did not answer keepalive pings for %s", wait)
	}
}

// Drain = yamux GoAway on SIGTERM: in-flight requests finish, new ones are refused, the process exits.
func TestGoAwayDrain(t *testing.T) {
	t.Parallel()
	r := startRelay(t)
	rs, _, err := rawDial(t, r, name, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer rs.Close()
	c := httpClient()
	type out struct {
		code int
		body string
	}
	done := make(chan out, 1)
	go func() {
		res, b := visit(t, r, c, name, "GET", "/chat?sleep=2000", nil, nil)
		done <- out{res.StatusCode, string(b)}
	}()
	time.Sleep(500 * time.Millisecond)
	r.Term()
	waitFor(t, 3*time.Second, "yamux GoAway from the relay", rs.SawGoAway)
	// new requests are not forwarded any more
	if res, err := r.Visit(&http.Client{Timeout: 3 * time.Second}, name, "GET", "/chat", nil, nil); err == nil {
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode == 200 {
			t.Errorf("a request after GoAway was served (200); a draining relay must refuse new work")
		}
	}
	select {
	case o := <-done:
		if o.code != 200 || o.body != "raw" {
			t.Errorf("in-flight request across the drain: %d %q, want 200", o.code, o.body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("in-flight request never finished")
	}
	select {
	case <-r.Exited():
	case <-time.After(15 * time.Second):
		t.Errorf("relay still running 15 s after SIGTERM and a finished drain: %s", r.Log())
	}
}

// kill -9 the relay, start it again on the same ports: the real shop client redials and serves.
func TestKillReconnect(t *testing.T) {
	t.Parallel()
	r := startRelay(t)
	shop := harness.NewShop()
	cl := startShop(t, r, name, key, shop.Handler())
	c := httpClient()
	visitEcho(t, r, c, "GET", "/chat", nil, nil)
	for cycle := 1; cycle <= 3; cycle++ {
		r.Kill()
		waitFor(t, 5*time.Second, "the shop client to notice the dead relay", func() bool { return cl.Status().State != relay.Online })
		r.Restart()
		waitState(t, cl, relay.Online, 15*time.Second)
		var wg sync.WaitGroup
		wg.Add(1)
		go func() { // may need to wait for the redial: poll for up to 10 s
			defer wg.Done()
			deadline := time.Now().Add(10 * time.Second)
			for {
				res, err := r.Visit(c, name, "GET", "/chat", nil, nil)
				if err == nil {
					io.Copy(io.Discard, res.Body)
					res.Body.Close()
					if res.StatusCode == 200 {
						return
					}
				}
				if time.Now().After(deadline) {
					t.Errorf("cycle %d: no 200 after the relay restarted", cycle)
					return
				}
				time.Sleep(50 * time.Millisecond)
			}
		}()
		wg.Wait()
	}
	if s := cl.Status(); s.State != relay.Online {
		t.Errorf("shop client %s after 3 relay kills (%s)", s.State, s.LastErr)
	}
}

// The shop client's Kick (network changed) redials; the relay replaces the old session and keeps serving.
func TestClientKickRedials(t *testing.T) {
	t.Parallel()
	r := startRelay(t)
	shop := harness.NewShop()
	cl := startShop(t, r, name, key, shop.Handler())
	c := httpClient()
	visitEcho(t, r, c, "GET", "/chat", nil, nil)
	first := cl.Status().LastConnected
	cl.Kick()
	waitFor(t, 5*time.Second, "a second connection", func() bool {
		s := cl.Status()
		return s.State == relay.Online && s.LastConnected.After(first)
	})
	visitEcho(t, r, c, "GET", "/chat", nil, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	cl.Stop(ctx)
}
