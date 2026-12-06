package goclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

// fakeRelay is a Go reference of the link-service side: yamux CLIENT, one HTTP/1.1 request per stream.
func fakeRelay(t *testing.T, curves []tls.CurveID, sessions chan *yamux.Session) (*httptest.Server, *x509.CertPool) {
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer k1" {
			http.Error(w, "unauthorized", 401)
			return
		}
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{Subprotocols: []string{Subprotocol}})
		if err != nil {
			return
		}
		ws.SetReadLimit(-1)
		nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
		s, err := yamux.Client(nc, nil)
		if err != nil {
			return
		}
		sessions <- s
		<-s.CloseChan()
	})
	s := httptest.NewUnstartedServer(h)
	s.TLS = &tls.Config{CurvePreferences: curves}
	s.StartTLS()
	pool := x509.NewCertPool()
	pool.AddCert(s.Certificate())
	return s, pool
}

func get(t *testing.T, s *yamux.Session, path string) string {
	st, err := s.Open()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	fmt.Fprintf(st, "GET %s HTTP/1.1\r\nHost: shop.test\r\nConnection: close\r\n\r\n", path)
	b, _ := io.ReadAll(st)
	return string(b)
}

func TestHybridIsPostQuantumAndServes(t *testing.T) {
	sessions := make(chan *yamux.Session, 1)
	srv, pool := fakeRelay(t, nil, sessions)
	defer srv.Close()
	kx := make(chan string, 1)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, Config{
		URL: "wss" + strings.TrimPrefix(srv.URL, "https") + "/v1/relay", Name: "shop", AppKey: func() string { return "k1" },
		Handler:   http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hello ", r.URL.Path) }),
		TLS:       &tls.Config{RootCAs: pool},
		OnConnect: func(k string, pq bool) { kx <- fmt.Sprint(k, pq) },
	})
	select {
	case s := <-sessions:
		if out := get(t, s, "/chat"); !strings.Contains(out, "hello /chat") {
			t.Fatalf("bad response: %q", out)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no session")
	}
	if got := <-kx; got != "X25519MLKEM768true" {
		t.Fatalf("key exchange = %s", got)
	}
}

func TestHeartbeatKeepsServing(t *testing.T) {
	sessions := make(chan *yamux.Session, 1)
	srv, pool := fakeRelay(t, nil, sessions)
	defer srv.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go Run(ctx, Config{
		URL: "wss" + strings.TrimPrefix(srv.URL, "https") + "/v1/relay", Name: "shop", AppKey: func() string { return "k1" },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "ok") }),
		TLS:     &tls.Config{RootCAs: pool}, Heartbeat: true, HeartbeatIdle: 20 * time.Millisecond, HeartbeatBusy: 10 * time.Millisecond,
	})
	s := <-sessions
	time.Sleep(300 * time.Millisecond) // ~15+ idle pings and then busy ones
	if out := get(t, s, "/"); !strings.Contains(out, "ok") {
		t.Fatalf("bad response after heartbeats: %q", out)
	}
	time.Sleep(200 * time.Millisecond)
	if _, err := s.Ping(); err != nil {
		t.Fatalf("session unhealthy: %v", err)
	}
}

func TestPQRequiredRefusesClassicalServer(t *testing.T) {
	sessions := make(chan *yamux.Session, 1)
	srv, pool := fakeRelay(t, []tls.CurveID{tls.X25519}, sessions)
	defer srv.Close()
	_, err := serveOnce(context.Background(), Config{
		URL: "wss" + strings.TrimPrefix(srv.URL, "https") + "/v1/relay", Name: "shop", AppKey: func() string { return "k1" },
		Policy: PQRequired, Handler: http.NotFoundHandler(),
	}, mustClient(t, PQRequired, pool), &http.Server{})
	if err == nil {
		t.Fatal("pq-required connected to a classical-only server")
	}
}

func TestRefusedStopsRetrying(t *testing.T) {
	sessions := make(chan *yamux.Session, 1)
	srv, pool := fakeRelay(t, nil, sessions)
	defer srv.Close()
	err := Run(context.Background(), Config{
		URL: "wss" + strings.TrimPrefix(srv.URL, "https") + "/v1/relay", Name: "shop", AppKey: func() string { return "bad" },
		Handler: http.NotFoundHandler(), TLS: &tls.Config{RootCAs: pool},
	})
	if r, ok := err.(*Refused); !ok || r.Status != 401 {
		t.Fatalf("want 401 Refused, got %v", err)
	}
}

func mustClient(t *testing.T, p Policy, pool *x509.CertPool) *http.Client {
	tc, err := TLSConfig(p)
	if err != nil {
		t.Fatal(err)
	}
	tc.RootCAs = pool
	return &http.Client{Transport: &http.Transport{TLSClientConfig: tc, DialContext: (&net.Dialer{}).DialContext}}
}
