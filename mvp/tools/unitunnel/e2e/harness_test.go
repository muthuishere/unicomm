// Package e2e runs the real unicomm-relay (tunnel mode, wss with the UniComm policy) and the real unitunnel binary
// against a local HTTP app. The relay binary: $RELAY_BIN or mvp/target/release/unicomm-relay (cargo build --release --bin unicomm-relay).
package e2e

import (
	"bytes"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/muthuishere/unicomm/mvp/tools/unitunnel/internal/goclient"
	"github.com/muthuishere/unicomm/mvp/tools/unitunnel/internal/pki"
)

const zone = "tunnel.localhost"

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func freeAddr(t testing.TB) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

var (
	buildOnce sync.Once
	unitBin   string
	buildErr  error
)

func relayBin(t testing.TB) string {
	t.Helper()
	p := os.Getenv("RELAY_BIN")
	if p == "" {
		p, _ = filepath.Abs("../../../target/release/unicomm-relay")
	}
	if st, err := os.Stat(p); err != nil || st.IsDir() {
		t.Fatalf("relay binary %s not found: build it with 'cargo build --release --bin unicomm-relay' in mvp/ (or set RELAY_BIN)", p)
	}
	return p
}

func unitunnelBin(t testing.TB) string {
	t.Helper()
	buildOnce.Do(func() {
		dir, err := os.MkdirTemp("", "unitunnel-bin")
		if err != nil {
			buildErr = err
			return
		}
		unitBin = filepath.Join(dir, "unitunnel")
		cmd := exec.Command("go", "build", "-o", unitBin, ".")
		cmd.Dir = ".."
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			buildErr = fmt.Errorf("go build unitunnel: %v\n%s", err, out)
		}
	})
	if buildErr != nil {
		t.Fatal(buildErr)
	}
	return unitBin
}

type rig struct {
	t                           testing.TB
	dir                         string
	pki                         *pki.Bundle
	bin                         string
	clientAddr, publicAddr, fwd string
	tokens                      string
	relay                       *exec.Cmd
	relayDone                   chan struct{}
	relayLog                    *syncBuf
	extra                       []string
	clientPolicy, visitPolicy   string
}

type rigOpts struct {
	ClientPolicy, VisitorPolicy string // relay policies, default hybrid
	Extra                       []string
}

func newRig(t testing.TB, o rigOpts) *rig {
	t.Helper()
	dir := t.TempDir()
	b, err := pki.Make(dir, zone)
	if err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, dir: dir, pki: b, bin: relayBin(t), clientAddr: freeAddr(t), publicAddr: freeAddr(t), fwd: freeAddr(t),
		tokens: filepath.Join(dir, "tokens.json"), extra: o.Extra, clientPolicy: o.ClientPolicy, visitPolicy: o.VisitorPolicy}
	if r.clientPolicy == "" {
		r.clientPolicy = "hybrid"
	}
	if r.visitPolicy == "" {
		r.visitPolicy = "hybrid"
	}
	r.startRelay()
	return r
}

func (r *rig) startRelay() {
	t := r.t
	t.Helper()
	args := []string{"--listen", r.clientAddr, "--public-listen", r.publicAddr, "--forward-listen", r.fwd,
		"--cert", r.pki.CertFile, "--key", r.pki.KeyFile, "--policy", r.clientPolicy, "--public-policy", r.visitPolicy,
		"--zone", zone, "--tokens-file", r.tokens, "--per-minute", "10000000", "--ip-per-minute", "10000000", "--drain-secs", "1"}
	args = append(args, r.extra...)
	r.relayLog = &syncBuf{}
	cmd := exec.Command(r.bin, args...)
	cmd.Stdout, cmd.Stderr = r.relayLog, r.relayLog
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	r.relay = cmd
	done := make(chan struct{})
	r.relayDone = done
	go func() { cmd.Wait(); close(done) }()
	t.Cleanup(func() { cmd.Process.Kill(); <-done })
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-done:
			t.Fatalf("relay exited: %s", r.relayLog.String())
		default:
		}
		if res, err := http.Get("http://" + r.fwd + "/up"); err == nil {
			res.Body.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("relay never came up: %s", r.relayLog.String())
}

func (r *rig) killRelay() {
	r.relay.Process.Kill()
	<-r.relayDone // the goroutine that owns Wait; a second Wait on the same Cmd races it
}

// addToken runs the real admin CLI and returns the token file path.
func (r *rig) addToken(name string) string {
	r.t.Helper()
	out := filepath.Join(r.dir, name+".token")
	if b, err := exec.Command(r.bin, "tokens", "add", name, "--file", r.tokens, "--out", out).CombinedOutput(); err != nil {
		r.t.Fatalf("tokens add: %v\n%s", err, b)
	}
	return out
}

func (r *rig) tokenCmd(args ...string) string {
	r.t.Helper()
	b, err := exec.Command(r.bin, append([]string{"tokens"}, append(args, "--file", r.tokens)...)...).CombinedOutput()
	if err != nil {
		r.t.Fatalf("tokens %v: %v\n%s", args, err, b)
	}
	return string(b)
}

func (r *rig) publicHost() string {
	_, port, _ := net.SplitHostPort(r.publicAddr)
	return zone + ":" + port
}

type tunnelProc struct {
	cmd    *exec.Cmd
	out    *syncBuf
	errb   *syncBuf
	exited chan struct{}
	code   int
}

// startTunnel runs the real unitunnel binary and waits until the tunnel says online.
func (r *rig) startTunnel(name, tokenFile string, port string, policy string, extra ...string) *tunnelProc {
	t := r.t
	t.Helper()
	_, pubPort, _ := net.SplitHostPort(r.publicAddr)
	args := []string{"http", port, "--name", name, "--server", "wss://" + r.clientAddr, "--token-file", tokenFile, "--ca", r.pki.CAFile, "--policy", policy,
		"--public-url", "https://{name}." + zone + ":" + pubPort, "--max-backoff", "2s", "--heartbeat", "1s"}
	cmd := exec.Command(unitunnelBin(t), append(args, extra...)...)
	p := &tunnelProc{cmd: cmd, out: &syncBuf{}, errb: &syncBuf{}, exited: make(chan struct{})}
	cmd.Stdout, cmd.Stderr = p.out, p.errb
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		err := cmd.Wait()
		p.code = cmd.ProcessState.ExitCode()
		_ = err
		close(p.exited)
	}()
	t.Cleanup(func() { cmd.Process.Kill(); <-p.exited })
	return p
}

func (p *tunnelProc) waitFor(t testing.TB, what string, d time.Duration) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if strings.Contains(p.out.String(), what) {
			return
		}
		select {
		case <-p.exited:
			if strings.Contains(p.out.String(), what) {
				return
			}
			t.Fatalf("unitunnel exited (%d) before %q:\nstdout:\n%s\nstderr:\n%s", p.code, what, p.out.String(), p.errb.String())
		case <-time.After(10 * time.Millisecond):
		}
	}
	t.Fatalf("timed out waiting for %q:\nstdout:\n%s\nstderr:\n%s", what, p.out.String(), p.errb.String())
}

// visitor is an HTTP client that resolves every name to the relay's public listener (like curl --resolve) and trusts the test CA.
func (r *rig) visitor(policy goclient.Policy) *http.Client {
	tc, err := goclient.TLSConfig(policy)
	if err != nil {
		r.t.Fatal(err)
	}
	tc.RootCAs = r.pki.Pool
	tr := &http.Transport{
		TLSClientConfig:   tc,
		ForceAttemptHTTP2: false,
		TLSNextProto:      map[string]func(string, *tls.Conn) http.RoundTripper{},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, r.publicAddr)
		},
		MaxIdleConnsPerHost: 256,
	}
	r.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 30 * time.Second}
}

func (r *rig) url(name, path string) string {
	_, port, _ := net.SplitHostPort(r.publicAddr)
	return "https://" + name + "." + zone + ":" + port + path
}

func (r *rig) metrics() string {
	res, err := http.Get("http://" + r.fwd + "/metrics")
	if err != nil {
		r.t.Fatal(err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return string(b)
}

// startApp is the "local app" being exposed: echo JSON, SSE, WebSocket echo, big body.
func startApp(t testing.TB) (*httptest.Server, string) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, "{\"method\":%q,\"uri\":%q,\"host\":%q,\"xfh\":%q,\"xfp\":%q,\"xff\":%q,\"cookie\":%q,\"body_len\":%d}",
			r.Method, r.URL.RequestURI(), r.Host, r.Header.Get("X-Forwarded-Host"), r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-For"), r.Header.Get("Cookie"), len(body))
	})
	mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fl := w.(http.Flusher)
		for i := 0; i < 4; i++ {
			fmt.Fprintf(w, "data: tick %d\n\n", i)
			fl.Flush()
			time.Sleep(200 * time.Millisecond)
		}
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 1<<20)
		for i := 0; i < 24; i++ {
			w.Write(b)
		}
	})
	mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.CloseNow()
		for {
			typ, b, err := c.Read(r.Context())
			if err != nil {
				return
			}
			if err := c.Write(r.Context(), typ, b); err != nil {
				return
			}
		}
	})
	s := httptest.NewServer(mux)
	t.Cleanup(s.Close)
	_, port, _ := net.SplitHostPort(s.Listener.Addr().String())
	return s, port
}
