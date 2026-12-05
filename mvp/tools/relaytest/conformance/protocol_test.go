package conformance

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/harness"
	relay "github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/shopclient"
)

// Pre-upgrade refusals: 401 unauthorized, 404 link_not_found, 403 link_disabled (keys-file mode: 401 and 404).
func TestAuthKeysFile(t *testing.T) {
	t.Parallel()
	r := startRelay(t)
	cases := []struct {
		name, key string
		want      int
	}{
		{name, "wrong-key", 401},
		{name, "", 401},
		{"nobody", key, 404},
	}
	for _, c := range cases {
		_, st, err := rawDial(t, r, c.name, c.key, nil)
		if err == nil || st != c.want {
			t.Errorf("name=%q key=%q: status %d err=%v, want %d", c.name, c.key, st, err, c.want)
		}
	}
	rs, st, err := rawDial(t, r, name, key, nil)
	if err != nil || st != 101 {
		t.Fatalf("good credentials: status %d err=%v", st, err)
	}
	rs.Close()
}

// --auth-url: the relay POSTs {"name","key"} and passes 200|401|403|404 straight through.
func TestAuthURL(t *testing.T) {
	t.Parallel()
	stub := harness.NewAuthStub(key)
	defer stub.Close()
	stub.Set("off", 403)
	stub.Set("gone", 404)
	stub.Set("bad", 401)
	r := harness.StartRelay(t, relayBin, harness.RelayOpts{AuthURL: stub.URL})
	for _, c := range []struct {
		name, key string
		want      int
	}{{"off", key, 403}, {"gone", key, 404}, {"bad", key, 401}, {name, "nope", 401}} {
		_, st, err := rawDial(t, r, c.name, c.key, nil)
		if err == nil || st != c.want {
			t.Errorf("name=%q key=%q: status %d err=%v, want %d", c.name, c.key, st, err, c.want)
		}
	}
	rs, st, err := rawDial(t, r, name, key, nil)
	if err != nil || st != 101 {
		t.Fatalf("good credentials: status %d err=%v", st, err)
	}
	rs.Close()
	if stub.CallCount() == 0 {
		t.Error("the relay never called --auth-url")
	}
}

// The real shop client: 401/403/404 stop it (Stopped, LastErr names the code), no retry loop.
func TestRealClientRefusals(t *testing.T) {
	t.Parallel()
	stub := harness.NewAuthStub(key)
	defer stub.Close()
	stub.Set("off", 403)
	stub.Set("gone", 404)
	stub.Set("bad", 401)
	r := harness.StartRelay(t, relayBin, harness.RelayOpts{AuthURL: stub.URL})
	for nm, code := range map[string]string{"off": "403", "gone": "404", "bad": "401"} {
		c := relay.New(relay.Config{URL: r.ShopURL(), Name: nm, AppKey: func() string { return key }, Handler: tag("x"), MaxBackoff: 100 * time.Millisecond})
		c.Start(context.Background())
		waitFor(t, 5*time.Second, nm+" refused", func() bool { return strings.Contains(c.Status().LastErr, code) })
		time.Sleep(400 * time.Millisecond)
		if s := c.Status(); s.State != relay.Stopped || s.Attempt != 1 {
			t.Errorf("%s: state %s attempt %d (%s), want stopped after one refusal", nm, s.State, s.Attempt, s.LastErr)
		}
	}
}

// The relay must negotiate ownshop-relay.v1 and refuse a shop that does not offer it.
func TestSubprotocol(t *testing.T) {
	t.Parallel()
	r := startRelay(t)
	rs, st, err := rawDial(t, r, name, key, nil)
	if err != nil || st != 101 {
		t.Fatalf("with the subprotocol: status %d err=%v", st, err)
	}
	if got := rs.Resp.Header.Get("Sec-WebSocket-Protocol"); got != "ownshop-relay.v1" {
		t.Errorf("negotiated subprotocol %q, want ownshop-relay.v1", got)
	}
	rs.Close()
	for _, sub := range [][]string{{"wrong.v9"}, {}} {
		rs, st, err := rawDial(t, r, name, key, sub)
		if err != nil {
			continue // refused in the handshake: fine
		}
		if st == 101 && rs.Resp.Header.Get("Sec-WebSocket-Protocol") != "" {
			t.Errorf("offered %v, relay negotiated %q", sub, rs.Resp.Header.Get("Sec-WebSocket-Protocol"))
		}
		// upgraded without a subprotocol: the relay must hang up at once
		select {
		case <-rs.Sess.CloseChan():
		case <-time.After(3 * time.Second):
			t.Errorf("offered subprotocols %v: relay kept the connection open", sub)
		}
		rs.Close()
	}
}

// A newer connection for the same name replaces the older one (the old one is closed).
func TestReplaceOnReconnect(t *testing.T) {
	t.Parallel()
	r := startRelay(t)
	a, _, err := rawDial(t, r, name, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := httpClient()
	if _, b := visit(t, r, c, name, "GET", "/chat", nil, nil); string(b) != "raw" {
		t.Fatalf("first shop answered %q", b)
	}
	b, _, err := rawDial(t, r, name, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-a.Sess.CloseChan():
	case <-time.After(3 * time.Second):
		t.Fatal("older connection was not closed when a newer one arrived")
	}
	if b.Sess.IsClosed() {
		t.Fatal("the newer connection must stay up")
	}
	// the newer one serves
	b.Close()
	b2, _, err := rawDial(t, r, name, key, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer b2.Close()
	if res, body := visit(t, r, c, name, "GET", "/chat", nil, nil); res.StatusCode != 200 || string(body) != "raw" {
		t.Fatalf("after replace: %d %q", res.StatusCode, body)
	}
}

// Forward GET/POST through the REAL shop client: what the shop receives, what the visitor receives.
func TestForwardGetPost(t *testing.T) {
	t.Parallel()
	r := startRelay(t)
	shop := harness.NewShop()
	startShop(t, r, name, key, shop.Handler())
	c := httpClient()

	e := visitEcho(t, r, c, "GET", "/chat?a=1&b=two", nil, map[string]string{
		"X-Forwarded-For": "9.9.9.9", "CF-Connecting-IP": "203.0.113.7", "X-Real-Ip": "8.8.8.8", "Cookie": "s=1"})
	if e.Method != "GET" || e.Path != "/chat" || e.Query != "a=1&b=two" {
		t.Errorf("request line: %+v", e)
	}
	if e.Host != name+".ownshopai.store" {
		t.Errorf("Host = %q, want %s.ownshopai.store", e.Host, name)
	}
	if v := e.Header.Get("X-Forwarded-Proto"); v != "https" {
		t.Errorf("X-Forwarded-Proto = %q", v)
	}
	if v := e.Header.Get("X-Forwarded-Host"); v != name+".ownshopai.store" {
		t.Errorf("X-Forwarded-Host = %q", v)
	}
	if v := e.Header.Get("CF-Connecting-IP"); !isIP(v) {
		t.Errorf("CF-Connecting-IP = %q, want an address", v)
	} else {
		t.Logf("CF-Connecting-IP seen by the shop: %s (visitor sent 203.0.113.7)", v)
	}
	if v := e.Header.Get("X-Forwarded-For"); v != "" {
		t.Errorf("X-Forwarded-For must not reach the shop, got %q", v)
	}
	if v := e.Header.Get("X-Relay-Name"); v != "" {
		t.Errorf("X-Relay-Name must not reach the shop, got %q", v)
	}
	if e.Header.Get("Cookie") != "s=1" {
		t.Errorf("Cookie not forwarded: %q", e.Header.Get("Cookie"))
	}
	if !e.Close {
		t.Errorf("the shop must see a Connection: close request (one request per stream)")
	}

	for _, n := range []int{0, 100, 64 << 10} {
		body := bytes.Repeat([]byte("x"), n)
		sum := sha256.Sum256(body)
		e := visitEcho(t, r, c, "POST", "/api/send", bytes.NewReader(body), map[string]string{"Content-Type": "application/json"})
		if e.Method != "POST" || e.BodyLen != n || e.BodySum != hex.EncodeToString(sum[:]) {
			t.Errorf("POST %d bytes: shop saw method %s len %d", n, e.Method, e.BodyLen)
		}
		if n > 0 && e.Header.Get("Content-Type") != "application/json" {
			t.Errorf("Content-Type lost: %q", e.Header.Get("Content-Type"))
		}
	}
	// status and headers come back as the shop sent them
	if res, _ := visit(t, r, c, name, "GET", "/chat?status=418", nil, nil); res.StatusCode != 418 {
		t.Errorf("shop status 418 came back as %d", res.StatusCode)
	}
	// HEAD
	if res, b := visit(t, r, c, name, "HEAD", "/chat", nil, nil); res.StatusCode != 200 || len(b) != 0 {
		t.Errorf("HEAD /chat: %d, %d body bytes", res.StatusCode, len(b))
	}
	// 40 concurrent distinct requests all get their own answer
	var wg sync.WaitGroup
	for i := range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := r.Visit(c, name, "GET", fmt.Sprintf("/chat?i=%d", i), nil, nil)
			if err != nil {
				t.Errorf("concurrent %d: %v", i, err)
				return
			}
			defer res.Body.Close()
			var buf bytes.Buffer
			buf.ReadFrom(res.Body)
			if !strings.Contains(buf.String(), fmt.Sprintf("\"query\":\"i=%d\"", i)) {
				t.Errorf("concurrent %d got %.120s", i, buf.String())
			}
		}()
	}
	wg.Wait()
}

// /up and /metrics on the forward leg; an unknown shop is shop_offline at once.
func TestForwardLegBasics(t *testing.T) {
	t.Parallel()
	r := startRelay(t)
	shop := harness.NewShop()
	startShop(t, r, name, key, shop.Handler())
	c := httpClient()
	res, err := c.Get(r.FwdURL() + "/up")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("GET /up: %v %v", res, err)
	}
	res.Body.Close()
	for range 5 {
		visitEcho(t, r, c, "GET", "/chat", nil, nil)
	}
	res, err = c.Get(r.FwdURL() + "/metrics")
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("GET /metrics: %v %v", res, err)
	}
	var buf bytes.Buffer
	buf.ReadFrom(res.Body)
	res.Body.Close()
	m := strings.ToLower(buf.String())
	for _, want := range []string{"session", "stream", "latency", "_bucket"} {
		if !strings.Contains(m, want) {
			t.Errorf("/metrics has no %q:\n%.600s", want, buf.String())
		}
	}
	// a shop that never connected: 503 shop_offline + X-Relay-Offline: 1, immediately (nothing to hold for)
	t0 := time.Now()
	res2, b := visit(t, r, c, "other", "GET", "/chat", nil, nil)
	if res2.StatusCode != 503 || !strings.Contains(string(b), "shop_offline") || res2.Header.Get("X-Relay-Offline") != "1" {
		t.Errorf("never-connected shop: %d %q X-Relay-Offline=%q", res2.StatusCode, b, res2.Header.Get("X-Relay-Offline"))
	}
	if d := time.Since(t0); d > 2*time.Second {
		t.Errorf("never-connected shop took %s to answer 503; it must not hold", d)
	}
}

// Only the allowlisted public paths are forwarded; everything else is 404 at the relay and never reaches the shop.
func TestAllowlist(t *testing.T) {
	t.Parallel()
	r := startRelay(t)
	shop := harness.NewShop()
	startShop(t, r, name, key, shop.Handler())
	c := httpClient()
	type rq struct{ method, path string }
	allowed := []rq{}
	for _, p := range []string{"/", "/chat", "/products", "/style.css", "/manifest.webmanifest", "/sw.js", "/icon-192.png", "/icon-512.png",
		"/api/me", "/api/messages", "/api/push/key", "/img/logo.png", "/api/image/abc123"} {
		allowed = append(allowed, rq{"GET", p})
	}
	allowed = append(allowed, rq{"HEAD", "/chat"})
	for _, p := range []string{"/api/signin", "/api/signout", "/api/send", "/api/push/subscribe", "/api/push/unsubscribe"} {
		allowed = append(allowed, rq{"POST", p})
	}
	for _, a := range allowed {
		before := shop.Seen.Load()
		var body *bytes.Reader
		if a.method == "POST" {
			body = bytes.NewReader([]byte("{}"))
		}
		var res *http.Response
		var err error
		if body != nil {
			res, err = r.Visit(c, name, a.method, a.path, body, nil)
		} else {
			res, err = r.Visit(c, name, a.method, a.path, nil, nil)
		}
		if err != nil {
			t.Errorf("%s %s: %v", a.method, a.path, err)
			continue
		}
		res.Body.Close()
		if res.StatusCode != 200 || shop.Seen.Load() != before+1 {
			t.Errorf("%s %s: status %d, reached shop=%v; want 200 and forwarded", a.method, a.path, res.StatusCode, shop.Seen.Load() == before+1)
		}
	}
	denied := []rq{
		{"GET", "/admin"}, {"GET", "/orders"}, {"GET", "/settings"}, {"GET", "/users"}, {"GET", "/relay/status"},
		{"GET", "/api/queue"}, {"GET", "/api/send"}, {"GET", "/api/signin"}, {"POST", "/"}, {"POST", "/chat"},
		{"POST", "/api/me"}, {"DELETE", "/chat"}, {"PUT", "/api/send"}, {"OPTIONS", "/chat"}, {"PATCH", "/"},
		{"GET", "/img/"}, {"GET", "/img/a/b"}, {"GET", "/img/../orders"}, {"GET", "/img/%2e%2e"}, {"GET", "/img/a%2fb"},
		{"GET", "/api/image/"}, {"GET", "/api/image/a.b"}, {"GET", "/api/image/a/b"}, {"GET", "/api/image/%2e"},
		{"GET", "/CHAT"}, {"GET", "/chat/"}, {"GET", "//chat"}, {"GET", "/chat/../orders"}, {"GET", "/api/messages/1"},
		{"GET", "/style.css/x"}, {"GET", "/.env"}, {"GET", "/api/push/key/"},
	}
	for _, d := range denied {
		before := shop.Seen.Load()
		res, err := r.Visit(c, name, d.method, d.path, nil, nil)
		if err != nil {
			t.Errorf("%s %s: %v", d.method, d.path, err)
			continue
		}
		res.Body.Close()
		if res.StatusCode != 404 || shop.Seen.Load() != before {
			t.Errorf("%s %s: status %d, reached shop=%v; want 404 at the relay", d.method, d.path, res.StatusCode, shop.Seen.Load() != before)
		}
	}
}
