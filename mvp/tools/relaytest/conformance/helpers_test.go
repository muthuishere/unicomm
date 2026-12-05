package conformance

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/harness"
	relay "github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/shopclient"
)

const (
	name = "rosa"
	key  = "k-secret-1"
)

// startRelay starts the relay under test with a keys file {rosa: k-secret-1}.
func startRelay(t *testing.T) *harness.Relay {
	t.Helper()
	keys := harness.WriteKeys(t.TempDir(), map[string]string{name: key, "other": "k-other"})
	return harness.StartRelay(t, relayBin, harness.RelayOpts{KeysFile: keys})
}

// startShop runs the REAL shop client against r and waits until it is online.
func startShop(t *testing.T, r *harness.Relay, nm, k string, h http.Handler) *relay.Client {
	t.Helper()
	c := relay.New(relay.Config{URL: r.ShopURL(), Name: nm, AppKey: func() string { return k }, Handler: h,
		MaxBackoff: 200 * time.Millisecond})
	c.Start(context.Background())
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		c.Stop(ctx)
	})
	waitState(t, c, relay.Online, 5*time.Second)
	return c
}

func waitState(t *testing.T, c *relay.Client, want relay.State, d time.Duration) relay.Status {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if s := c.Status(); s.State == want {
			return s
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("shop client state %s, want %s (%s)", c.Status().State, want, c.Status().LastErr)
	return relay.Status{}
}

func waitFor(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout after %s waiting for %s", d, what)
}

func httpClient() *http.Client {
	return &http.Client{Timeout: 40 * time.Second, Transport: &http.Transport{MaxIdleConnsPerHost: 128}}
}

func visit(t *testing.T, r *harness.Relay, c *http.Client, nm, method, path string, body io.Reader, hdr map[string]string) (*http.Response, []byte) {
	t.Helper()
	res, err := r.Visit(c, nm, method, path, body, hdr)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return res, b
}

func visitEcho(t *testing.T, r *harness.Relay, c *http.Client, method, path string, body io.Reader, hdr map[string]string) harness.Echo {
	t.Helper()
	res, b := visit(t, r, c, name, method, path, body, hdr)
	if res.StatusCode != 200 {
		t.Fatalf("%s %s: status %d: %.200s", method, path, res.StatusCode, b)
	}
	var e harness.Echo
	if err := json.Unmarshal(b, &e); err != nil {
		t.Fatalf("%s %s: not an echo: %v: %.200s", method, path, err, b)
	}
	return e
}

// tag is a handler that answers with its own label (to tell two shops apart).
func tag(label string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if v := r.URL.Query().Get("sleep"); v != "" {
			d, _ := time.ParseDuration(v + "ms")
			time.Sleep(d)
		}
		fmt.Fprint(w, label)
	})
}

// wsRefused dials as a raw shop and returns the HTTP status of a refusal (0 if it upgraded).
func rawDial(t *testing.T, r *harness.Relay, nm, k string, sub []string) (*harness.RawShop, int, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	rs, err := harness.DialRawShop(ctx, r.ShopURL(), harness.RawShopOpts{Name: nm, Key: k, Subprotocols: sub, Handler: tag("raw")})
	st := 0
	if rs != nil && rs.Resp != nil {
		st = rs.Resp.StatusCode
	}
	return rs, st, err
}

func isIP(s string) bool { return net.ParseIP(s) != nil }

// waitSecondOfMinute avoids a fixed-window rate-limit counter rolling over mid-test.
func waitSecondOfMinute(max int) {
	for time.Now().Second() >= max {
		time.Sleep(500 * time.Millisecond)
	}
}
