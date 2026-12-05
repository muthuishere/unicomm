package goclient

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

const Subprotocol = "ownshop-relay.v1"

// Refused is a pre-upgrade 401/403/404: retrying cannot help until the owner acts.
type Refused struct {
	Status int
	Body   string
}

func (e *Refused) Error() string {
	return "relay refused: HTTP " + http.StatusText(e.Status) + " " + e.Body
}

// Config configures a shop-side relay client.
type Config struct {
	URL        string        // wss://host/v1/relay
	Name       string        // claimed link name
	AppKey     func() string // read on every dial
	Handler    http.Handler  // PUBLIC handler served on every visitor stream
	Policy     Policy        // default Hybrid
	TLS        *tls.Config   // optional base (RootCAs for tests); policy fields are applied over it
	MaxBackoff time.Duration // default 60 s
	// OnConnect is called with the negotiated key exchange once the websocket is up.
	OnConnect func(keyExchange string, postQuantum bool)
	// OnState is called with "connecting", "online", "offline", "stopped" and the last error.
	OnState func(state string, err error)
}

// Run dials and serves until ctx ends or the service refuses the link. Backoff 1 s doubling to
// MaxBackoff with jitter; a connection that lived >= 10 s redials at once.
func Run(ctx context.Context, cfg Config) error {
	if cfg.MaxBackoff <= 0 {
		cfg.MaxBackoff = 60 * time.Second
	}
	tc, err := TLSConfig(cfg.Policy)
	if err != nil {
		return err
	}
	if cfg.TLS != nil {
		base := cfg.TLS.Clone()
		base.MinVersion, base.CurvePreferences = tc.MinVersion, tc.CurvePreferences
		tc = base
	}
	srv := &http.Server{Handler: cfg.Handler, ReadHeaderTimeout: 30 * time.Second}
	hc := &http.Client{Transport: &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}}
	state := func(s string, e error) {
		if cfg.OnState != nil {
			cfg.OnState(s, e)
		}
	}
	const first = time.Second
	backoff := first
	for {
		state("connecting", nil)
		lived, err := serveOnce(ctx, cfg, hc, srv)
		if ctx.Err() != nil {
			state("stopped", nil)
			return nil
		}
		var ref *Refused
		if errors.As(err, &ref) {
			state("stopped", err)
			return err
		}
		state("offline", err)
		good := lived >= 10*time.Second
		wait := time.Duration(0)
		if good {
			backoff = first
		} else {
			wait = backoff/2 + rand.N(backoff/2+1)
			backoff = min(backoff*2, cfg.MaxBackoff)
		}
		select {
		case <-ctx.Done():
			state("stopped", nil)
			return nil
		case <-time.After(wait):
		}
	}
}

func serveOnce(ctx context.Context, cfg Config, hc *http.Client, srv *http.Server) (time.Duration, error) {
	u, err := url.Parse(cfg.URL)
	if err != nil {
		return 0, &Refused{Status: 404, Body: "bad relay URL"}
	}
	q := u.Query()
	q.Set("name", cfg.Name)
	u.RawQuery = q.Encode()
	key := ""
	if cfg.AppKey != nil {
		key = cfg.AppKey()
	}
	if key == "" {
		return 0, &Refused{Status: 401, Body: "not signed in"}
	}
	dctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	ws, res, err := websocket.Dial(dctx, u.String(), &websocket.DialOptions{
		HTTPClient: hc, HTTPHeader: http.Header{"Authorization": {"Bearer " + key}}, Subprotocols: []string{Subprotocol},
	})
	cancel()
	if err != nil {
		if res != nil && (res.StatusCode == 401 || res.StatusCode == 403 || res.StatusCode == 404) {
			b, _ := io.ReadAll(io.LimitReader(res.Body, 512))
			return 0, &Refused{Status: res.StatusCode, Body: string(b)}
		}
		if cfg.Policy == PQRequired {
			return 0, errors.Join(ErrPQRequired, err)
		}
		return 0, err
	}
	ws.SetReadLimit(-1)
	nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	yc := yamux.DefaultConfig()
	yc.EnableKeepAlive = true
	yc.KeepAliveInterval = 30 * time.Second
	yc.ConnectionWriteTimeout = 10 * time.Second
	yc.LogOutput = io.Discard
	sess, err := yamux.Server(nc, yc) // the relay is the yamux client; the shop is the server
	if err != nil {
		nc.Close()
		return 0, err
	}
	start := time.Now()
	if cfg.OnConnect != nil && res.TLS != nil {
		cfg.OnConnect(KeyExchange(*res.TLS))
	}
	if cfg.OnState != nil {
		cfg.OnState("online", nil)
	}
	go func() {
		select {
		case <-ctx.Done():
			sess.Close()
		case <-sess.CloseChan():
		}
	}()
	err = srv.Serve(&listener{sess})
	sess.Close()
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) || errors.Is(err, yamux.ErrSessionShutdown) {
		err = nil
	}
	return time.Since(start), err
}

type listener struct{ s *yamux.Session }

func (l *listener) Accept() (net.Conn, error) {
	c, err := l.s.Accept()
	if err != nil {
		return nil, yamux.ErrSessionShutdown // permanent: http.Server retries temporary errors forever
	}
	return c, nil
}
func (l *listener) Close() error   { return l.s.Close() }
func (l *listener) Addr() net.Addr { return l.s.Addr() }
