package harness

import (
	"bytes"
	"context"
	"encoding/json"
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
	"syscall"
	"testing"
	"time"
)

// FreeAddr returns a loopback address that was free a moment ago.
func FreeAddr() string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// AuthStub is a tiny --auth-url target: it answers 200/401/403/404 per name (default 200 for known keys).
type AuthStub struct {
	*httptest.Server
	mu     sync.Mutex
	status map[string]int // name -> status
	key    string
	Calls  int
}

func NewAuthStub(key string) *AuthStub {
	a := &AuthStub{key: key, status: map[string]int{}}
	a.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct{ Name, Key string }
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &req)
		a.mu.Lock()
		a.Calls++
		st, ok := a.status[req.Name]
		a.mu.Unlock()
		switch {
		case ok:
			w.WriteHeader(st)
		case req.Key != a.key:
			w.WriteHeader(401)
		default:
			w.WriteHeader(200)
		}
	}))
	return a
}

// CallCount is how many auth requests the stub has answered.
func (a *AuthStub) CallCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.Calls
}

// Set makes the stub answer code for name (0 removes the override).
func (a *AuthStub) Set(name string, code int) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if code == 0 {
		delete(a.status, name)
	} else {
		a.status[name] = code
	}
}

// RelayOpts selects how the relay under test is started.
type RelayOpts struct {
	KeysFile string // --keys-file
	AuthURL  string // --auth-url
	Extra    []string
	// TLS serves wss:// on the shop leg (no --plain) with this cert chain and key and the given --policy.
	TLSCert, TLSKey, Policy string
	ForwardUnix             bool // forward leg on a unix socket in a temp dir instead of loopback TCP
}

// Relay is a running relay process under test.
type Relay struct {
	Bin      string
	ShopAddr string
	FwdAddr  string
	sock     string // unix forward socket path when ForwardUnix
	opts     RelayOpts
	cmd      *exec.Cmd
	log      *bytes.Buffer
	logMu    sync.Mutex
	exited   chan struct{}
	t        testing.TB
}

// BinFromEnv resolves the relay binary: RELAY_BIN, else the reference relay built by the caller.
type Binary struct {
	Path string
	Name string // "unicomm-relay (Rust)" or "refrelay (Go reference)"
}

// WriteKeys writes a keys file {name: key} and returns its path.
func WriteKeys(dir string, keys map[string]string) string {
	p := filepath.Join(dir, "keys.json")
	b, _ := json.Marshal(keys)
	if err := os.WriteFile(p, b, 0o600); err != nil {
		panic(err)
	}
	return p
}

// StartRelay starts bin and waits for GET /up on the forward leg. Cleanup kills it.
func StartRelay(t testing.TB, bin string, o RelayOpts) *Relay {
	t.Helper()
	r := &Relay{Bin: bin, ShopAddr: FreeAddr(), FwdAddr: FreeAddr(), opts: o, t: t}
	if o.ForwardUnix {
		d, err := os.MkdirTemp("", "rt")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(d) })
		r.sock = filepath.Join(d, "fwd.sock")
		r.FwdAddr = "unix:" + r.sock
	}
	r.start()
	t.Cleanup(func() { r.Kill() })
	return r
}

func (r *Relay) args() []string {
	listenFlag := os.Getenv("RELAY_SHOP_LISTEN_FLAG")
	if listenFlag == "" {
		listenFlag = "--listen"
	}
	a := []string{listenFlag, r.ShopAddr, "--forward-listen", r.FwdAddr}
	if r.opts.TLSCert == "" {
		a = append([]string{"--plain"}, a...)
	} else {
		a = append(a, "--cert", r.opts.TLSCert, "--key", r.opts.TLSKey, "--policy", r.opts.Policy)
	}
	if r.opts.KeysFile != "" {
		a = append(a, "--keys-file", r.opts.KeysFile)
	}
	if r.opts.AuthURL != "" {
		a = append(a, "--auth-url", r.opts.AuthURL)
	}
	a = append(a, strings.Fields(os.Getenv("RELAY_EXTRA_ARGS"))...)
	return append(a, r.opts.Extra...)
}

func (r *Relay) start() {
	r.t.Helper()
	r.log = &bytes.Buffer{}
	r.cmd = exec.Command(r.Bin, r.args()...)
	r.cmd.Stdout = &lockedWriter{&r.logMu, r.log}
	r.cmd.Stderr = &lockedWriter{&r.logMu, r.log}
	if err := r.cmd.Start(); err != nil {
		r.t.Fatalf("start relay %s: %v", r.Bin, err)
	}
	ex := make(chan struct{})
	r.exited = ex
	cmd := r.cmd
	go func() { cmd.Wait(); close(ex) }()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case <-ex:
			r.t.Fatalf("relay exited at start: %s", r.Log())
		default:
		}
		res, err := r.Client().Get(r.FwdURL() + "/up")
		if err == nil {
			res.Body.Close()
			if res.StatusCode == 200 {
				return
			}
		}
		time.Sleep(20 * time.Millisecond)
	}
	r.Kill()
	r.t.Fatalf("relay never answered GET /up on %s: %s", r.FwdAddr, r.Log())
}

type lockedWriter struct {
	mu *sync.Mutex
	b  *bytes.Buffer
}

func (w *lockedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

// Log is what the relay printed so far.
func (r *Relay) Log() string {
	r.logMu.Lock()
	defer r.logMu.Unlock()
	return r.log.String()
}

// ShopURL is the websocket URL a shop dials.
func (r *Relay) ShopURL() string {
	if r.opts.TLSCert != "" {
		return "wss://" + r.ShopAddr + "/v1/relay"
	}
	return "ws://" + r.ShopAddr + "/v1/relay"
}

// Sock is the unix forward socket path ("" unless ForwardUnix).
func (r *Relay) Sock() string { return r.sock }

// Client is an HTTP client that reaches the forward leg (dials the unix socket when ForwardUnix).
func (r *Relay) Client() *http.Client {
	if r.sock == "" {
		return http.DefaultClient
	}
	return &http.Client{Timeout: 40 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", r.sock)
	}}}
}

// FwdURL is the forward leg base URL.
func (r *Relay) FwdURL() string {
	if r.sock != "" {
		return "http://relay.unix"
	}
	return "http://" + r.FwdAddr
}

// Kill sends SIGKILL and waits.
func (r *Relay) Kill() {
	if r.cmd == nil || r.cmd.Process == nil {
		return
	}
	r.cmd.Process.Kill()
	<-r.exited
}

// Term sends SIGTERM; Exited reports when the process is gone.
func (r *Relay) Term() { r.cmd.Process.Signal(syscall.SIGTERM) }

// Exited is closed when the process exits.
func (r *Relay) Exited() <-chan struct{} { return r.exited }

// Restart starts a fresh process on the same ports (after Kill or exit).
func (r *Relay) Restart() {
	r.t.Helper()
	select {
	case <-r.exited:
	default:
		r.Kill()
	}
	// the listener ports may linger briefly
	r.start()
}

// PID of the process.
func (r *Relay) PID() int { return r.cmd.Process.Pid }

// Visit sends one visitor request to the forward leg for shop name.
func (r *Relay) Visit(client *http.Client, name, method, path string, body io.Reader, hdr map[string]string) (*http.Response, error) {
	req, err := http.NewRequest(method, r.FwdURL()+path, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Relay-Name", name)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	if client == nil {
		client = r.Client()
	}
	return client.Do(req)
}

func (r *Relay) String() string {
	return fmt.Sprintf("relay{%s shop=%s fwd=%s}", r.Bin, r.ShopAddr, r.FwdAddr)
}
