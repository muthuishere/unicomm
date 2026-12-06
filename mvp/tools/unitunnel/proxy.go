package main

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"time"
)

// reqLog prints one line per finished request (and one when a WebSocket opens).
type reqLog struct {
	mu  sync.Mutex
	out io.Writer
}

func (l *reqLog) printf(format string, a ...any) {
	if l == nil || l.out == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	fmt.Fprintf(l.out, format, a...)
}

// recorder captures status and bytes while staying a Flusher and a Hijacker (WebSocket upgrades).
type recorder struct {
	http.ResponseWriter
	status   int
	bytes    int64
	onWS     func()
	hijacked bool
}

func (r *recorder) WriteHeader(code int) {
	if r.status == 0 || code >= 200 || code == http.StatusSwitchingProtocols {
		r.status = code
	}
	if code == http.StatusSwitchingProtocols && r.onWS != nil {
		r.onWS()
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(b)
	r.bytes += int64(n)
	return n, err
}

func (r *recorder) Flush() {
	if f, ok := r.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (r *recorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h, ok := r.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, fmt.Errorf("response writer cannot hijack")
	}
	c, rw, err := h.Hijack()
	if err == nil {
		// ReverseProxy writes the 101 straight onto the hijacked connection, so this is where an upgrade becomes visible
		r.hijacked, r.status = true, http.StatusSwitchingProtocols
		if r.onWS != nil {
			r.onWS()
		}
	}
	return c, rw, err
}

func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func human(n int64) string {
	switch {
	case n < 1<<10:
		return fmt.Sprintf("%dB", n)
	case n < 1<<20:
		return fmt.Sprintf("%.1fKB", float64(n)/(1<<10))
	default:
		return fmt.Sprintf("%.1fMB", float64(n)/(1<<20))
	}
}

func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	return r.RemoteAddr
}

// newProxy forwards every visitor request to the local app. Streaming (FlushInterval -1) and WebSocket / Upgrade
// pass through; the relay's X-Forwarded-* headers are kept (ReverseProxy would drop them in Rewrite mode); the Host the
// visitor used is kept unless hostHeader is set.
func newProxy(target *url.URL, hostHeader string, log *reqLog) http.Handler {
	tr := &http.Transport{
		Proxy:               nil, // never send a loopback app through an environment proxy
		DialContext:         (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConnsPerHost: 64,
		IdleConnTimeout:     60 * time.Second,
		DisableCompression:  true, // pass the app's bytes through untouched
		ForceAttemptHTTP2:   false,
	}
	rp := &httputil.ReverseProxy{
		FlushInterval: -1,
		Transport:     tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(target)
			pr.Out.Host = pr.In.Host
			if hostHeader != "" {
				pr.Out.Host = hostHeader
			}
			for _, h := range []string{"X-Forwarded-For", "X-Forwarded-Host", "X-Forwarded-Proto"} {
				if v := pr.In.Header.Values(h); len(v) > 0 {
					pr.Out.Header[h] = v
				}
			}
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.printf("%s  %-6s %s  -> local app unreachable: %v\n", time.Now().Format("15:04:05"), r.Method, r.URL.RequestURI(), err)
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusBadGateway)
			fmt.Fprintf(w, "unitunnel: the tunnel is up but nothing answered on %s.\nStart your app (or check the port) and reload.\n", target.Host)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t0 := time.Now()
		rec := &recorder{ResponseWriter: w}
		path, ip, method := r.URL.RequestURI(), clientIP(r), r.Method
		rec.onWS = func() {
			log.printf("%s  %-6s %s  101  websocket open  %s\n", t0.Format("15:04:05"), method, path, ip)
		}
		rp.ServeHTTP(rec, r)
		st := rec.status
		if st == 0 {
			st = http.StatusOK
		}
		d := time.Since(t0)
		if rec.hijacked || st == http.StatusSwitchingProtocols {
			log.printf("%s  %-6s %s  websocket closed after %s  %s\n", time.Now().Format("15:04:05"), method, path, d.Round(time.Millisecond), ip)
			return
		}
		log.printf("%s  %-6s %-40s %d  %7s  %8s  %s\n", t0.Format("15:04:05"), method, trunc(path, 40), st, d.Round(100*time.Microsecond), human(rec.bytes), ip)
	})
}

func trunc(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n-1] + "…"
}
