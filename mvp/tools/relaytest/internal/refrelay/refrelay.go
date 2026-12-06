// Package refrelay is a small Go reference implementation of the unicomm-relay contract
// (RELAY-CONTRACT.md / linkservice API.md section 3a). It exists so the conformance suite can be proven
// correct before the Rust relay exists, and it doubles as the "Go relay path" in the bench: the forwarding
// code deliberately mirrors linkservice/internal/api/relay.go (httputil.ReverseProxy over a yamux dialer),
// minus Postgres, accounts and the offline queue.
package refrelay

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

const (
	Subprotocol   = "ownshop-relay.v1"
	MaxReqBody    = 1 << 20
	MaxRespBody   = 10 << 20
	MaxStreams    = 64
	PerMinute     = 3000
	IPPerMinute   = 300
	RequestTime   = 30 * time.Second
	KeepAlive     = 30 * time.Second
	MaxHeld       = 256
	droppedWindow = 2 * time.Minute
	OfflineHeader = "X-Relay-Offline"
	NameHeader    = "X-Relay-Name"
)

type Config struct {
	KeysFile string        // JSON {name: key}
	AuthURL  string        // POST {"name","key"} -> 200|401|403|404
	HoldFor  time.Duration // default 15 s
	Log      io.Writer
}

type conn struct {
	name  string
	sess  *yamux.Session
	slots chan struct{}
	proxy *httputil.ReverseProxy

	mu     sync.Mutex
	window int64
	count  int
}

func (c *conn) allow() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	m := time.Now().Unix() / 60
	if m != c.window {
		c.window, c.count = m, 0
	}
	c.count++
	return c.count <= PerMinute
}

type Server struct {
	cfg  Config
	keys map[string]string

	mu      sync.Mutex
	conns   map[string]*conn
	dropped map[string]time.Time
	wakeC   chan struct{}
	held    chan struct{}
	ipWin   int64
	ipCount map[string]int

	draining atomic.Bool
	inflight sync.WaitGroup
	hc       *http.Client

	sessions  atomic.Int64
	streams   atomic.Int64
	requests  atomic.Int64
	hist      [12]atomic.Int64 // len(buckets)+1
	histSumNs atomic.Int64
}

var buckets = []float64{50e-6, 100e-6, 250e-6, 500e-6, 1e-3, 2.5e-3, 5e-3, 10e-3, 50e-3, 0.25, 1}

func New(cfg Config) (*Server, error) {
	if cfg.HoldFor == 0 {
		cfg.HoldFor = 15 * time.Second
	}
	s := &Server{cfg: cfg, conns: map[string]*conn{}, dropped: map[string]time.Time{}, wakeC: make(chan struct{}),
		held: make(chan struct{}, MaxHeld), hc: &http.Client{Timeout: 5 * time.Second}}
	if cfg.KeysFile != "" {
		b, err := os.ReadFile(cfg.KeysFile)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(b, &s.keys); err != nil {
			return nil, err
		}
	}
	return s, nil
}

func (s *Server) logf(f string, a ...any) {
	if s.cfg.Log != nil {
		fmt.Fprintf(s.cfg.Log, f+"\n", a...)
	}
}

// ShopHandler serves the shop leg (GET /v1/relay).
func (s *Server) ShopHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/relay", s.relayConnect)
	mux.HandleFunc("GET /up", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok\n") })
	return mux
}

// ForwardHandler serves the forward leg (loopback only).
func (s *Server) ForwardHandler() http.Handler {
	return http.HandlerFunc(s.forward)
}

func jsonErr(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	fmt.Fprintf(w, "{\"error\":%q}\n", msg)
}

func (s *Server) auth(name, key string) int {
	if s.cfg.AuthURL != "" {
		body, _ := json.Marshal(map[string]string{"name": name, "key": key})
		res, err := s.hc.Post(s.cfg.AuthURL, "application/json", bytes.NewReader(body))
		if err != nil {
			return http.StatusBadGateway
		}
		io.Copy(io.Discard, res.Body)
		res.Body.Close()
		switch res.StatusCode {
		case 200, 401, 403, 404:
			return res.StatusCode
		}
		return http.StatusBadGateway
	}
	want, ok := s.keys[name]
	if !ok {
		return 404
	}
	if want != key {
		return 401
	}
	return 200
}

func (s *Server) relayConnect(w http.ResponseWriter, r *http.Request) {
	key, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	name := r.URL.Query().Get("name")
	if !ok || key == "" {
		jsonErr(w, 401, "unauthorized")
		return
	}
	switch s.auth(name, key) {
	case 200:
	case 401:
		jsonErr(w, 401, "unauthorized")
		return
	case 403:
		jsonErr(w, 403, "link_disabled")
		return
	case 404:
		jsonErr(w, 404, "link_not_found")
		return
	default:
		jsonErr(w, 502, "auth_unavailable")
		return
	}
	if s.draining.Load() {
		jsonErr(w, 503, "draining")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}})
	if err != nil {
		return
	}
	if ws.Subprotocol() != Subprotocol {
		ws.Close(websocket.StatusPolicyViolation, "subprotocol "+Subprotocol+" required")
		return
	}
	ws.SetReadLimit(-1)
	nc := websocket.NetConn(context.WithoutCancel(r.Context()), ws, websocket.MessageBinary)
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = true
	cfg.KeepAliveInterval = KeepAlive
	cfg.ConnectionWriteTimeout = 10 * time.Second
	cfg.LogOutput = io.Discard
	cfg.AcceptBacklog = 1
	sess, err := yamux.Client(nc, cfg)
	if err != nil {
		nc.Close()
		return
	}
	go func() {
		for {
			st, err := sess.Accept()
			if err != nil {
				return
			}
			st.Close()
		}
	}()
	c := &conn{name: name, sess: sess, slots: make(chan struct{}, MaxStreams)}
	c.proxy = s.newProxy(c)
	s.mu.Lock()
	old := s.conns[name]
	s.conns[name] = c
	close(s.wakeC)
	s.wakeC = make(chan struct{})
	s.mu.Unlock()
	if old != nil {
		old.sess.Close()
	}
	s.sessions.Add(1)
	s.logf("shop connected: %s", name)
	<-sess.CloseChan()
	s.sessions.Add(-1)
	s.mu.Lock()
	if s.conns[name] == c {
		delete(s.conns, name)
		for n, t := range s.dropped {
			if time.Since(t) > droppedWindow {
				delete(s.dropped, n)
			}
		}
		s.dropped[name] = time.Now()
	}
	s.mu.Unlock()
	s.logf("shop closed: %s", name)
	ws.CloseNow()
}

func (s *Server) newProxy(c *conn) *httputil.ReverseProxy {
	tr := &http.Transport{
		DialContext:            func(ctx context.Context, _, _ string) (net.Conn, error) { return c.sess.Open() },
		DisableKeepAlives:      true,
		ResponseHeaderTimeout:  RequestTime,
		MaxResponseHeaderBytes: 64 << 10,
	}
	return &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(pr *httputil.ProxyRequest) {
			host := pr.In.Header.Get("X-Relay-Host")
			pr.Out.URL.Scheme = "http"
			pr.Out.URL.Host = host
			pr.Out.Host = host
			// Rewrite strips X-Forwarded-* and Forwarded; set what the contract promises.
			pr.Out.Header.Del("X-Relay-Host")
			pr.Out.Header.Del(NameHeader)
			pr.Out.Header.Del("X-Real-Ip")
			pr.Out.Header.Set("CF-Connecting-IP", pr.In.Header.Get("X-Relay-Visitor-Ip"))
			pr.Out.Header.Del("X-Relay-Visitor-Ip")
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Header.Set("X-Forwarded-Host", host)
			pr.Out.Header.Set("Connection", "close")
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp.ContentLength > MaxRespBody {
				return errors.New("response too large")
			}
			resp.Body = &capped{r: resp.Body, left: MaxRespBody}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			var mbe *http.MaxBytesError
			switch {
			case errors.As(err, &mbe):
				jsonErr(w, 413, "request_too_large")
			case strings.Contains(err.Error(), "response too large"):
				jsonErr(w, 502, "response_too_large")
			case errors.Is(err, context.DeadlineExceeded):
				jsonErr(w, 504, "shop_timeout")
			default:
				s.logf("forward failed: %s: %v", c.name, err)
				w.Header().Set(OfflineHeader, "1")
				jsonErr(w, 503, "shop_offline")
			}
		},
	}
}

type capped struct {
	r    io.ReadCloser
	left int64
}

func (c *capped) Read(p []byte) (int, error) {
	if c.left <= 0 {
		// exactly at the limit: only an extra byte is an error (the linkservice's capped has this off-by-one)
		var one [1]byte
		if n, err := c.r.Read(one[:]); n == 0 && err != nil {
			return 0, err
		}
		return 0, errors.New("relay: response larger than the limit")
	}
	if int64(len(p)) > c.left {
		p = p[:c.left]
	}
	n, err := c.r.Read(p)
	c.left -= int64(n)
	return n, err
}
func (c *capped) Close() error { return c.r.Close() }

// PublicRoute: the only shop paths forwarded (API.md 3a).
func PublicRoute(method, path string) bool {
	switch method {
	case http.MethodGet, http.MethodHead:
		switch path {
		case "/", "/chat", "/products", "/style.css", "/manifest.webmanifest", "/sw.js", "/icon-192.png", "/icon-512.png",
			"/api/me", "/api/messages", "/api/push/key":
			return true
		}
		if f, ok := strings.CutPrefix(path, "/img/"); ok {
			return f != "" && !strings.ContainsAny(f, "/%") && !strings.Contains(f, "..")
		}
		if id, ok := strings.CutPrefix(path, "/api/image/"); ok {
			return id != "" && !strings.ContainsAny(id, "/.%")
		}
	case http.MethodPost:
		switch path {
		case "/api/signin", "/api/signout", "/api/send", "/api/push/subscribe", "/api/push/unsubscribe":
			return true
		}
	}
	return false
}

func (s *Server) get(name string) *conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.conns[name]
}

func (s *Server) ipAllow(ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := time.Now().Unix() / 60
	if m != s.ipWin || s.ipCount == nil {
		s.ipWin, s.ipCount = m, map[string]int{}
	}
	s.ipCount[ip]++
	return s.ipCount[ip] <= IPPerMinute
}

func visitorIP(r *http.Request) string {
	if v := r.Header.Get("CF-Connecting-IP"); v != "" && net.ParseIP(v) != nil {
		return v
	}
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func (s *Server) offline(w http.ResponseWriter) {
	w.Header().Set(OfflineHeader, "1")
	w.Header().Set("Retry-After", "30")
	jsonErr(w, 503, "shop_offline")
}

func (s *Server) forward(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == "GET" && r.URL.Path == "/up" && r.Header.Get(NameHeader) == "":
		io.WriteString(w, "ok\n")
		return
	case r.Method == "GET" && r.URL.Path == "/metrics" && r.Header.Get(NameHeader) == "":
		s.metrics(w)
		return
	}
	name := r.Header.Get(NameHeader)
	if name == "" {
		jsonErr(w, 400, "missing_relay_name")
		return
	}
	if !PublicRoute(r.Method, r.URL.Path) {
		jsonErr(w, 404, "not_found")
		return
	}
	if s.draining.Load() {
		w.Header().Set("Retry-After", "5")
		jsonErr(w, 503, "draining")
		return
	}
	s.inflight.Add(1)
	defer s.inflight.Done()
	t0 := time.Now()
	ip := visitorIP(r)
	if r.ContentLength > MaxReqBody {
		jsonErr(w, 413, "request_too_large")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, MaxReqBody)
	if !s.ipAllow(ip) {
		jsonErr(w, 429, "rate_limited")
		return
	}
	c := s.get(name)
	if c == nil {
		c = s.hold(r, name)
		if c == nil {
			s.offline(w)
			return
		}
	}
	if !c.allow() {
		jsonErr(w, 429, "rate_limited")
		return
	}
	select {
	case c.slots <- struct{}{}:
		defer func() { <-c.slots }()
	default:
		jsonErr(w, 503, "busy")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), RequestTime)
	defer cancel()
	out := r.Clone(ctx)
	out.Header.Set("X-Relay-Host", name+".ownshopai.store")
	out.Header.Set("X-Relay-Visitor-Ip", ip)
	s.requests.Add(1)
	s.streams.Add(1)
	defer s.streams.Add(-1)
	c.proxy.ServeHTTP(&timedWriter{ResponseWriter: w, s: s, t0: t0}, out)
}

// timedWriter records the relay-added latency up to the first response byte (excludes shop time only roughly).
type timedWriter struct {
	http.ResponseWriter
	s    *Server
	t0   time.Time
	done bool
}

func (t *timedWriter) WriteHeader(code int) {
	if !t.done {
		t.done = true
		t.s.observe(time.Since(t.t0))
	}
	t.ResponseWriter.WriteHeader(code)
}
func (t *timedWriter) Write(b []byte) (int, error) {
	if !t.done {
		t.WriteHeader(200)
	}
	return t.ResponseWriter.Write(b)
}
func (t *timedWriter) Flush()                      { http.NewResponseController(t.ResponseWriter).Flush() }
func (t *timedWriter) Unwrap() http.ResponseWriter { return t.ResponseWriter }

func (s *Server) observe(d time.Duration) {
	sec := d.Seconds()
	i := sort.SearchFloat64s(buckets, sec)
	s.hist[i].Add(1)
	s.histSumNs.Add(int64(d))
}

// hold waits up to HoldFor for a shop that dropped less than 2 minutes ago to redial.
func (s *Server) hold(r *http.Request, name string) *conn {
	s.mu.Lock()
	t, ok := s.dropped[name]
	s.mu.Unlock()
	if !ok || time.Since(t) >= droppedWindow {
		return nil
	}
	select {
	case s.held <- struct{}{}:
		defer func() { <-s.held }()
	default:
		return nil
	}
	deadline := time.NewTimer(s.cfg.HoldFor)
	defer deadline.Stop()
	for {
		s.mu.Lock()
		c, wake := s.conns[name], s.wakeC
		s.mu.Unlock()
		if c != nil {
			return c
		}
		select {
		case <-wake:
		case <-deadline.C:
			return nil
		case <-r.Context().Done():
			return nil
		}
	}
}

func (s *Server) metrics(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	fmt.Fprintf(w, "# TYPE relay_sessions gauge\nrelay_sessions %d\n", s.sessions.Load())
	fmt.Fprintf(w, "# TYPE relay_streams gauge\nrelay_streams %d\n", s.streams.Load())
	fmt.Fprintf(w, "# TYPE relay_requests_total counter\nrelay_requests_total %d\n", s.requests.Load())
	fmt.Fprint(w, "# TYPE relay_added_latency_seconds histogram\n")
	var cum int64
	for i, b := range buckets {
		cum += s.hist[i].Load()
		fmt.Fprintf(w, "relay_added_latency_seconds_bucket{le=\"%g\"} %d\n", b, cum)
	}
	cum += s.hist[len(buckets)].Load()
	fmt.Fprintf(w, "relay_added_latency_seconds_bucket{le=\"+Inf\"} %d\nrelay_added_latency_seconds_sum %g\nrelay_added_latency_seconds_count %d\n",
		cum, float64(s.histSumNs.Load())/1e9, cum)
}

// Drain sends yamux GoAway on every shop session, refuses new requests and waits for the ones in flight.
func (s *Server) Drain(ctx context.Context) {
	s.draining.Store(true)
	s.mu.Lock()
	cs := make([]*conn, 0, len(s.conns))
	for _, c := range s.conns {
		cs = append(cs, c)
	}
	s.mu.Unlock()
	for _, c := range cs {
		c.sess.GoAway()
	}
	done := make(chan struct{})
	go func() { s.inflight.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
	}
}
