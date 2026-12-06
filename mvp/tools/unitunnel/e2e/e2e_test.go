package e2e

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/muthuishere/unicomm/mvp/tools/unitunnel/internal/goclient"
)

// up starts relay + app + the real unitunnel for one tunnel name.
func up(t *testing.T, name string, o rigOpts, policy string) (*rig, *tunnelProc, string) {
	t.Helper()
	r := newRig(t, o)
	_, port := startApp(t)
	tok := r.addToken(name)
	p := r.startTunnel(name, tok, port, policy)
	p.waitFor(t, "tunnel      online", 15*time.Second)
	return r, p, port
}

func TestRoutingAndHeaders(t *testing.T) {
	r, p, _ := up(t, "demo", rigOpts{}, "hybrid")
	c := r.visitor(goclient.Hybrid)
	req, _ := http.NewRequest("POST", r.url("demo", "/echo?x=1&y=%20z"), strings.NewReader("hello"))
	req.Header.Set("Cookie", "a=b")
	req.Header.Set("X-Forwarded-For", "6.6.6.6") // a visitor's lie
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	var j map[string]any
	if err := json.Unmarshal(b, &j); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	t.Logf("through the tunnel: %s", b)
	want := map[string]any{"method": "POST", "uri": "/echo?x=1&y=%20z", "host": "demo." + r.publicHost(), "xfh": "demo." + r.publicHost(), "xfp": "https", "xff": "127.0.0.1", "cookie": "a=b", "body_len": float64(5)}
	for k, v := range want {
		if j[k] != v {
			t.Errorf("%s = %v, want %v", k, j[k], v)
		}
	}
	if res.TLS == nil || res.TLS.CurveID != tls.X25519MLKEM768 {
		t.Errorf("visitor leg did not negotiate X25519MLKEM768: %+v", res.TLS)
	}
	// the printed URL and the request log
	deadline := time.Now().Add(3 * time.Second)
	for !strings.Contains(p.out.String(), "POST   /echo") && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
	}
	out := p.out.String()
	for _, w := range []string{"Forwarding   https://demo." + zone, "X25519MLKEM768 (post-quantum)", "POST   /echo?x=1&y=%20z", " 200 "} {
		if !strings.Contains(out, w) {
			t.Errorf("unitunnel output lacks %q:\n%s", w, out)
		}
	}
}

func TestOfflineAndUnknownPages(t *testing.T) {
	r := newRig(t, rigOpts{})
	c := r.visitor(goclient.Hybrid)
	r.addToken("sleepy")
	time.Sleep(1200 * time.Millisecond) // registry stat throttle
	get := func(name string) (int, string, string) {
		res, err := c.Get(r.url(name, "/"))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, res.Header.Get("X-Tunnel-Status"), string(b)
	}
	if code, st, body := get("sleepy"); code != 502 || st != "tunnel_offline" || !strings.Contains(body, "Tunnel offline") {
		t.Errorf("offline: %d %s %s", code, st, body)
	}
	if code, st, body := get("ghost"); code != 404 || st != "no_such_tunnel" || !strings.Contains(body, "No such tunnel") {
		t.Errorf("unknown: %d %s %s", code, st, body)
	}
}

func TestSSEStreamsAndBigBody(t *testing.T) {
	r, _, _ := up(t, "demo", rigOpts{}, "hybrid")
	c := r.visitor(goclient.Hybrid)
	t0 := time.Now()
	res, err := c.Get(r.url("demo", "/sse"))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	br := bufio.NewReader(res.Body)
	var first time.Duration
	n := 0
	for {
		line, err := br.ReadString('\n')
		if strings.HasPrefix(line, "data:") {
			n++
			if n == 1 {
				first = time.Since(t0)
			}
		}
		if err != nil {
			break
		}
	}
	total := time.Since(t0)
	if n != 4 || first > 400*time.Millisecond || total < 600*time.Millisecond {
		t.Errorf("events=%d first=%v total=%v: want 4 events, the first well before the last", n, first, total)
	}
	t.Logf("SSE: first event after %v, 4 events over %v", first.Round(time.Millisecond), total.Round(time.Millisecond))
	res2, err := c.Get(r.url("demo", "/big"))
	if err != nil {
		t.Fatal(err)
	}
	nb, _ := io.Copy(io.Discard, res2.Body)
	res2.Body.Close()
	if nb != 24<<20 {
		t.Errorf("big body: %d bytes, want %d", nb, 24<<20)
	}
}

func TestWebSocketEcho(t *testing.T) {
	r, _, _ := up(t, "demo", rigOpts{}, "hybrid")
	c := r.visitor(goclient.Hybrid)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, strings.Replace(r.url("demo", "/ws"), "https", "wss", 1), &websocket.DialOptions{HTTPClient: c})
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	var rtts []time.Duration
	for i := 0; i < 200; i++ {
		msg := []byte(fmt.Sprintf("msg-%d-%s", i, strings.Repeat("x", i*50)))
		t0 := time.Now()
		if err := ws.Write(ctx, websocket.MessageText, msg); err != nil {
			t.Fatal(err)
		}
		_, got, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		rtts = append(rtts, time.Since(t0))
		if string(got) != string(msg) {
			t.Fatalf("echo %d mismatch", i)
		}
	}
	sort.Slice(rtts, func(i, j int) bool { return rtts[i] < rtts[j] })
	t.Logf("websocket echo through the tunnel: 200 messages, rtt p50=%v p99=%v", rtts[len(rtts)/2], rtts[len(rtts)*99/100])
	if m := r.metrics(); !strings.Contains(m, "unicomm_relay_tunnel_upgrades_total 1") {
		t.Errorf("metrics lack the upgrade:\n%s", m)
	}
	ws.Close(websocket.StatusNormalClosure, "")
}

func TestHundredConcurrent(t *testing.T) {
	r, _, _ := up(t, "demo", rigOpts{}, "hybrid")
	c := r.visitor(goclient.Hybrid)
	var wg sync.WaitGroup
	var mu sync.Mutex
	bad := map[string]int{}
	t0 := time.Now()
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			body := strings.Repeat("a", 1000+i)
			res, err := c.Post(r.url("demo", fmt.Sprintf("/echo?i=%d", i)), "text/plain", strings.NewReader(body))
			key := ""
			if err != nil {
				key = err.Error()
			} else {
				b, _ := io.ReadAll(res.Body)
				res.Body.Close()
				if res.StatusCode != 200 || !strings.Contains(string(b), fmt.Sprintf("\"body_len\":%d", len(body))) {
					key = fmt.Sprintf("status %d body %.80s", res.StatusCode, b)
				}
			}
			if key != "" {
				mu.Lock()
				bad[key]++
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	if len(bad) != 0 {
		t.Errorf("failures out of 100: %v", bad)
	}
	t.Logf("100 concurrent POSTs through the tunnel, all 200 and the right body length, in %v", time.Since(t0).Round(time.Millisecond))
}

func TestRevokeCutsTheSession(t *testing.T) {
	r, p, _ := up(t, "demo", rigOpts{}, "hybrid")
	c := r.visitor(goclient.Hybrid)
	if res, err := c.Get(r.url("demo", "/ping")); err != nil || res.StatusCode != 200 {
		t.Fatalf("before revoke: %v %v", res, err)
	}
	t0 := time.Now()
	r.tokenCmd("revoke", "demo")
	var firstBad time.Duration
	for {
		res, err := c.Get(r.url("demo", "/ping"))
		if err == nil {
			res.Body.Close()
			if res.StatusCode == 404 && res.Header.Get("X-Tunnel-Status") == "no_such_tunnel" {
				firstBad = time.Since(t0)
				break
			}
		}
		if time.Since(t0) > 10*time.Second {
			t.Fatalf("visitors still reach a revoked tunnel after 10 s; last status %v err %v\nrelay log:\n%s\nunitunnel:\n%s", res, err, r.relayLog.String(), p.out.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
	select {
	case <-p.exited:
	case <-time.After(15 * time.Second):
		t.Fatalf("unitunnel did not stop after the revoke:\n%s", p.out.String())
	}
	stopped := time.Since(t0)
	if p.code != 1 || !strings.Contains(p.errb.String(), "refused by the relay (HTTP 401)") {
		t.Errorf("exit code %d stderr %q", p.code, p.errb.String())
	}
	if strings.Count(p.out.String(), "tunnel      online") != 1 {
		t.Errorf("the client re-established the tunnel after the revoke:\n%s", p.out.String())
	}
	t.Logf("revoke: visitors got 404 after %v, unitunnel stopped (exit 1, \"%s\") after %v", firstBad.Round(time.Millisecond), strings.TrimSpace(strings.Split(p.errb.String(), "\n")[0]), stopped.Round(time.Millisecond))
}

func TestReconnectAfterRelayRestart(t *testing.T) {
	r, p, _ := up(t, "demo", rigOpts{}, "hybrid")
	c := r.visitor(goclient.Hybrid)
	r.killRelay()
	p.waitFor(t, "tunnel      offline", 10*time.Second)
	t0 := time.Now()
	r.startRelay()
	for {
		res, err := c.Get(r.url("demo", "/ping"))
		if err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				break
			}
		}
		if time.Since(t0) > 30*time.Second {
			t.Fatalf("tunnel never came back:\n%s", p.out.String())
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("relay killed and restarted: tunnel serving again %v after the relay was back (client backoff max 2 s)", time.Since(t0).Round(time.Millisecond))
}

func TestPQRequiredBothLegs(t *testing.T) {
	r, _, _ := up(t, "demo", rigOpts{ClientPolicy: "pq-required", VisitorPolicy: "pq-required"}, "pq-required")
	pq := r.visitor(goclient.PQRequired)
	res, err := pq.Get(r.url("demo", "/ping"))
	if err != nil || res.StatusCode != 200 {
		t.Fatalf("pq visitor: %v %v", res, err)
	}
	res.Body.Close()
	if res.TLS.CurveID != tls.X25519MLKEM768 {
		t.Errorf("visitor group %v", res.TLS.CurveID)
	}
	classical := r.visitor(goclient.Classical)
	if res, err := classical.Get(r.url("demo", "/ping")); err == nil {
		res.Body.Close()
		t.Errorf("a classical-only visitor got through a pq-required listener (status %d)", res.StatusCode)
	} else {
		t.Logf("classical-only visitor refused by the pq-required visitor leg: %v", err)
	}
	m := r.metrics()
	for _, w := range []string{"unicomm_relay_tls_handshakes_total{group=\"X25519MLKEM768\",pq=\"true\"}", "unicomm_relay_visitor_tls_handshakes_total{group=\"X25519MLKEM768\",pq=\"true\"}"} {
		if !strings.Contains(m, w) {
			t.Errorf("metrics lack %s", w)
		}
	}
	// client leg: a hybrid unitunnel offers X25519MLKEM768, so a pq-required relay accepts it (after the registry's 1 s reload)...
	tok := r.addToken("other")
	time.Sleep(1300 * time.Millisecond)
	tp := r.startTunnel("other", tok, "9", "pq-required")
	tp.waitFor(t, "tunnel      online", 10*time.Second)
	if !strings.Contains(tp.out.String(), "X25519MLKEM768 (post-quantum)") {
		t.Errorf("pq-required client leg did not report a PQ key exchange:\n%s", tp.out.String())
	}
	// ...and a client that offers only classical groups (the vendored client with the Classical policy; unitunnel itself refuses that policy) is refused
	pw, _ := os.ReadFile(tok)
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	var states []string
	var smu sync.Mutex
	tc := &tls.Config{RootCAs: r.pki.Pool}
	goclient.Run(ctx, goclient.Config{URL: "wss://" + r.clientAddr + "/v1/relay", Name: "other", AppKey: func() string { return strings.TrimSpace(string(pw)) }, Policy: goclient.Classical, TLS: tc,
		Handler: http.NotFoundHandler(), MaxBackoff: time.Second,
		OnState: func(s string, err error) {
			smu.Lock()
			defer smu.Unlock()
			if err != nil {
				s += ": " + err.Error()
			}
			states = append(states, s)
		}})
	smu.Lock()
	defer smu.Unlock()
	joined := strings.Join(states, " | ")
	for _, s := range states {
		if s == "online" {
			t.Errorf("a classical-only client connected to a pq-required client leg: %s", joined)
		}
	}
	if !strings.Contains(joined, "handshake failure") {
		t.Errorf("expected a TLS handshake failure for the classical client, got: %s", joined)
	}
	t.Logf("classical-only client vs pq-required client leg: %s", joined)
}

func TestUnitunnelFlags(t *testing.T) {
	bin := unitunnelBin(t)
	run := func(args ...string) (int, string) {
		b, err := exec.Command(bin, args...).CombinedOutput()
		code := 0
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
		}
		return code, string(b)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"http", "3000", "--name", "x", "--server", "ws://relay.example.com", "--token-file", "/nonexistent"}, "only allowed for a loopback relay"},
		{[]string{"http", "3000", "--name", "Bad_Name", "--server", "wss://relay.example.com"}, "--name must be a DNS label"},
		{[]string{"http", "3000", "--name", "x", "--server", "wss://relay.example.com", "--policy", "classical"}, "hybrid or pq-required"},
		{[]string{"http", "notaport", "--name", "x", "--server", "wss://relay.example.com"}, "local port"},
		{[]string{"http", "3000", "--name", "abc", "--server", "wss://relay.example.com"}, "no token"},
	} {
		code, out := run(c.args...)
		if code != 2 || !strings.Contains(out, c.want) {
			t.Errorf("%v: exit %d, want 2 with %q, got %s", c.args, code, c.want, out)
		}
	}
	if code, out := run("version"); code != 0 || !strings.HasPrefix(out, "unitunnel ") {
		t.Errorf("version: %d %s", code, out)
	}
}

// ---- latency: same client, same keep-alive, direct to the app vs through relay + unitunnel ----

func pct(d []time.Duration, q float64) time.Duration {
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	i := int(float64(len(s))*q+0.5) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(s) {
		i = len(s) - 1
	}
	return s[i]
}

func measure(c *http.Client, url string, n, workers int) []time.Duration {
	var mu sync.Mutex
	var all []time.Duration
	var wg sync.WaitGroup
	per := n / workers
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var mine []time.Duration
			for i := 0; i < per; i++ {
				t0 := time.Now()
				res, err := c.Get(url)
				if err != nil {
					panic(err)
				}
				io.Copy(io.Discard, res.Body)
				res.Body.Close()
				if res.StatusCode != 200 {
					panic(fmt.Sprintf("status %d", res.StatusCode))
				}
				mine = append(mine, time.Since(t0))
			}
			mu.Lock()
			all = append(all, mine...)
			mu.Unlock()
		}()
	}
	wg.Wait()
	return all
}

func TestLatency(t *testing.T) {
	n := 3000
	if v, _ := strconv.Atoi(os.Getenv("UNITUNNEL_LAT_N")); v > 0 {
		n = v
	}
	r, _, port := up(t, "demo", rigOpts{}, "hybrid")
	direct := &http.Client{Transport: &http.Transport{MaxIdleConnsPerHost: 256}}
	tun := r.visitor(goclient.Hybrid)
	directURL := "http://127.0.0.1:" + port + "/ping"
	tunURL := r.url("demo", "/ping")
	measure(direct, directURL, 300, 1)
	measure(tun, tunURL, 300, 1)
	var rows []string
	for _, workers := range []int{1, 16} {
		d := measure(direct, directURL, n, workers)
		x := measure(tun, tunURL, n, workers)
		row := fmt.Sprintf("c=%-2d n=%d  direct p50=%-9v p99=%-9v | tunnel p50=%-9v p99=%-9v | added p50=%-9v p99=%-9v",
			workers, len(d), pct(d, .5).Round(time.Microsecond), pct(d, .99).Round(time.Microsecond), pct(x, .5).Round(time.Microsecond), pct(x, .99).Round(time.Microsecond),
			(pct(x, .5) - pct(d, .5)).Round(time.Microsecond), (pct(x, .99) - pct(d, .99)).Round(time.Microsecond))
		rows = append(rows, row)
	}
	t.Logf("LATENCY (loopback, release relay, hybrid PQ TLS on both legs, keep-alive, 8 B body):\n  %s", strings.Join(rows, "\n  "))
	for _, l := range strings.Split(r.metrics(), "\n") {
		if strings.HasPrefix(l, "unicomm_relay_added_latency_seconds_bucket") || strings.HasPrefix(l, "unicomm_relay_added_latency_seconds_count") {
			t.Log(l)
		}
	}
}
