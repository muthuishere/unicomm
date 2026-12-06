package conformance

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"sync"
	"testing"
	"time"

	"github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/harness"
)

// Request body limit 1 MiB: exactly 1 MiB passes; one byte more is refused (>= 400, expected 413) and the shop never
// receives more than 1 MiB. The relay keeps serving afterwards.
func TestRequestBodyLimit(t *testing.T) {
	t.Parallel()
	r := startRelay(t)
	shop := harness.NewShop()
	startShop(t, r, name, key, shop.Handler())
	c := httpClient()
	const limit = 1 << 20

	e := visitEcho(t, r, c, "POST", "/api/send", bytes.NewReader(make([]byte, limit)), nil)
	if e.BodyLen != limit {
		t.Errorf("1 MiB body: shop got %d bytes", e.BodyLen)
	}
	// known length, one byte over
	res, err := r.Visit(c, name, "POST", "/api/send", bytes.NewReader(make([]byte, limit+1)), nil)
	if err == nil {
		res.Body.Close()
		if res.StatusCode < 400 {
			t.Errorf("1 MiB + 1 byte: status %d, want a refusal (expected 413)", res.StatusCode)
		} else if res.StatusCode != 413 {
			t.Logf("note: 1 MiB + 1 refused with %d (413 is the natural code)", res.StatusCode)
		}
	}
	// unknown length (chunked), 1 MiB + 8 KiB
	pr, pw := io.Pipe()
	go func() {
		pw.Write(make([]byte, limit+8192))
		pw.Close()
	}()
	req, _ := http.NewRequest("POST", r.FwdURL()+"/api/send", pr)
	req.Header.Set("X-Relay-Name", name)
	res, err = c.Do(req)
	if err == nil {
		res.Body.Close()
		if res.StatusCode < 400 {
			t.Errorf("chunked 1 MiB + 8 KiB: status %d, want a refusal", res.StatusCode)
		}
	}
	if got := shop.LastBody.Load(); got > limit {
		t.Errorf("the shop received %d bytes of body, more than the 1 MiB limit", got)
	}
	visitEcho(t, r, c, "GET", "/chat", nil, nil) // still serving
}

// Response limit 10 MiB: exactly 10 MiB passes in full; anything larger never reaches the visitor beyond 10 MiB.
func TestResponseBodyLimit(t *testing.T) {
	t.Parallel()
	r := startRelay(t)
	shop := harness.NewShop()
	startShop(t, r, name, key, shop.Handler())
	c := httpClient()
	const limit = 10 << 20

	for _, mode := range []string{"size", "stream"} {
		res, err := r.Visit(c, name, "GET", fmt.Sprintf("/chat?%s=%d", mode, limit), nil, nil)
		if err != nil {
			t.Fatalf("%s=10 MiB: %v", mode, err)
		}
		n, rerr := io.Copy(io.Discard, res.Body)
		res.Body.Close()
		if res.StatusCode != 200 || n != limit || rerr != nil {
			t.Errorf("%s=10 MiB: status %d, %d bytes, err %v; want all %d", mode, res.StatusCode, n, rerr, limit)
		}
	}
	for _, mode := range []string{"size", "stream"} {
		res, err := r.Visit(c, name, "GET", fmt.Sprintf("/chat?%s=%d", mode, limit+(1<<20)), nil, nil)
		if err != nil {
			continue // connection aborted before headers: refused, fine
		}
		n, rerr := io.Copy(io.Discard, res.Body)
		res.Body.Close()
		ok := res.StatusCode >= 400 || rerr != nil
		if !ok || n > limit {
			t.Errorf("%s=11 MiB: status %d, %d bytes, err %v; want a refusal or an aborted body, never more than 10 MiB", mode, res.StatusCode, n, rerr)
		}
	}
	visitEcho(t, r, c, "GET", "/chat", nil, nil)
}

// 64 concurrent streams per shop: the 65th is refused at once (503 busy or 429), and the 64 in flight finish.
func TestStreamCap64(t *testing.T) {
	t.Parallel()
	r := startRelay(t)
	shop := harness.NewShop()
	startShop(t, r, name, key, shop.Handler())
	c := httpClient()
	type result struct {
		code int
		err  error
	}
	results := make(chan result, 64)
	var wg sync.WaitGroup
	for range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := r.Visit(c, name, "GET", "/chat?hold=1", nil, nil)
			if err != nil {
				results <- result{0, err}
				return
			}
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
			results <- result{res.StatusCode, nil}
		}()
	}
	waitFor(t, 10*time.Second, "64 requests parked in the shop", func() bool { return shop.Active.Load() == 64 })
	t0 := time.Now()
	res, body := visit(t, r, c, name, "GET", "/chat", nil, nil)
	if res.StatusCode != 503 && res.StatusCode != 429 {
		t.Errorf("65th concurrent request: status %d %q, want 503 (busy) or 429", res.StatusCode, body)
	}
	if d := time.Since(t0); d > 3*time.Second {
		t.Errorf("65th request took %s to be refused; it must fail fast", d)
	}
	if shop.Active.Load() != 64 || shop.MaxSeen.Load() != 64 {
		t.Errorf("shop active %d, peak %d, want 64/64", shop.Active.Load(), shop.MaxSeen.Load())
	}
	shop.Release()
	wg.Wait()
	close(results)
	for res := range results {
		if res.err != nil || res.code != 200 {
			t.Errorf("one of the 64 in-flight requests ended %d %v", res.code, res.err)
		}
	}
	visitEcho(t, r, c, "GET", "/chat", nil, nil) // slots are free again
}

// Rate limits: 300 requests/minute per visitor address, 3000/minute per shop. The 429 is the visible edge.
func TestRateLimits(t *testing.T) {
	t.Parallel()
	waitSecondOfMinute(40)
	r := startRelay(t)
	shop := harness.NewShop()
	startShop(t, r, name, key, shop.Handler())
	c := httpClient()
	get := func(ip string) int {
		res, err := r.Visit(c, name, "GET", "/chat", nil, map[string]string{"CF-Connecting-IP": ip})
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		return res.StatusCode
	}
	for i := 1; i <= 300; i++ {
		if code := get("198.51.100.1"); code != 200 {
			t.Fatalf("request %d from one address: %d, want 200 (300/min allowed)", i, code)
		}
	}
	if code := get("198.51.100.1"); code != 429 {
		t.Errorf("request 301 from one address: %d, want 429", code)
	}
	if code := get("198.51.100.2"); code != 200 {
		t.Logf("note: a second visitor address got %d after the first was limited: the relay keys the per-address limit on the peer, not CF-Connecting-IP", code)
		t.Skip("per-shop limit not testable when the visitor address cannot be varied")
	}
	// 3000/min per shop: spread over many addresses (each below 300). 301 used so far in this window.
	n200 := 301 // 300 + the 198.51.100.2 request
	var first429 int
	for i := 0; i < 3500 && first429 == 0; i++ {
		ip := fmt.Sprintf("203.0.113.%d", 1+i%200) // 200 addresses, <= 18 each over 3500
		switch code := get(ip); code {
		case 200:
			n200++
		case 429:
			first429 = n200
		default:
			t.Fatalf("unexpected %d", code)
		}
	}
	if first429 == 0 {
		t.Fatalf("no 429 after %d accepted requests; the per-shop limit is 3000/min", n200)
	}
	if first429 < 2900 || first429 > 3100 {
		t.Errorf("per-shop 429 began after %d accepted requests, want about 3000", first429)
	}
}
