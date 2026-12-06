// Package unicomm is the Go binding for the UniComm post-quantum HTTP client.
//
// Every connection is TLS 1.3. The key exchange is chosen by a Policy: hybrid
// (the default) offers X25519MLKEM768 first and falls back to classical groups,
// pq-required and cnsa2 refuse peers that cannot do post-quantum (an *Error whose
// Code is PQRequired), and classical offers only classical groups. Response
// reports what was actually negotiated in PostQuantum.
//
//	resp, err := unicomm.Get("https://example.com/")
//	var ue *unicomm.Error
//	if errors.As(err, &ue) { fmt.Println(ue.Code, ue.Hint) }
//
// The native core is loaded through purego (no cgo) from $UNICOMM_LIB, then next
// to the executable, then the nearest mvp/target/release.
package unicomm

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"github.com/ebitengine/purego"
)

// Policy selects the TLS key-exchange policy.
type Policy string

const (
	// PolicyHybrid (the default) offers X25519MLKEM768, X25519, secp256r1,
	// secp384r1: post-quantum when the peer supports it, classical otherwise.
	PolicyHybrid Policy = "hybrid"
	// PolicyPQRequired offers X25519MLKEM768 only; classical-only peers fail with PQRequired.
	PolicyPQRequired Policy = "pq-required"
	// PolicyCNSA2 offers MLKEM1024 only (NSA CNSA 2.0); not available over HTTP/3.
	PolicyCNSA2 Policy = "cnsa2"
	// PolicyClassical offers X25519, secp256r1, secp384r1 only.
	PolicyClassical Policy = "classical"
)

// Profile is the older name for Policy.
//
// Deprecated: use Policy.
type Profile = Policy

const (
	// ProfileDefault is an alias of PolicyHybrid.
	//
	// Deprecated: use PolicyHybrid.
	ProfileDefault = PolicyHybrid
	// ProfileCNSA2 is an alias of PolicyCNSA2.
	//
	// Deprecated: use PolicyCNSA2.
	ProfileCNSA2 = PolicyCNSA2
)

// Error codes. Compare with errors.As and (*Error).Code.
const (
	PQRequired    = "PQ_REQUIRED"    // pq-required/cnsa2 policy and the peer cannot do post-quantum key exchange
	TLSHandshake  = "TLS_HANDSHAKE"  // TLS failed for another reason
	CertUntrusted = "CERT_UNTRUSTED" // the server certificate does not chain to a trusted root
	Timeout       = "TIMEOUT"
	BadInput      = "BAD_INPUT" // e.g. a non-https URL
	Connect       = "CONNECT"   // DNS, refused, unreachable
	HTTP          = "HTTP"      // protocol error after the handshake
	LibraryLoad   = "LIBRARY"   // binding-side: native core missing or too old
)

// Error is returned for every failure. Hint says how to fix it.
type Error struct {
	Code    string `json:"error_code"`
	Message string `json:"error"`
	Hint    string `json:"hint"`
}

func (e *Error) Error() string {
	if e.Hint != "" {
		return fmt.Sprintf("unicomm %s: %s (hint: %s)", e.Code, e.Message, e.Hint)
	}
	return fmt.Sprintf("unicomm %s: %s", e.Code, e.Message)
}

// Response of a successful request. PostQuantum is true only when a
// post-quantum group was negotiated (false for a classical group under the
// hybrid or classical policy). Policy is the policy that was applied.
type Response struct {
	Status      int               `json:"status"`
	Headers     map[string]string `json:"headers"`
	Body        []byte            `json:"-"`
	Protocol    string            `json:"protocol"`
	KeyExchange string            `json:"key_exchange"`
	Cipher      string            `json:"cipher"`
	PostQuantum bool              `json:"post_quantum"`
	Policy      Policy            `json:"policy"`
	Profile     Policy            `json:"profile"` // same value as Policy
}

// Text returns the body as a string.
func (r *Response) Text() string { return string(r.Body) }

// JSON decodes the body into v.
func (r *Response) JSON(v any) error { return json.Unmarshal(r.Body, v) }

// Request is a full request for Client.Do.
type Request struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    string
	Policy  Policy // per-request override of Client.Policy; "" = use the client's
}

// Client holds defaults. The zero value is ready: hybrid policy, OS trust store.
type Client struct {
	CAPath  string            // extra PEM CA file trusted in addition to the OS store; "" = OS store only
	Policy  Policy            // "" = PolicyHybrid
	Profile Policy            // Deprecated: use Policy; used only when Policy is ""
	HTTP3   bool              // use HTTP/3 over QUIC
	Timeout time.Duration     // 0 = core default
	Headers map[string]string // sent with every request
}

// Get with the client defaults.
func (c *Client) Get(url string) (*Response, error) { return c.Do(Request{Method: "GET", URL: url}) }

// Post sends body with the given content type.
func (c *Client) Post(url, contentType, body string) (*Response, error) {
	h := map[string]string{}
	if contentType != "" {
		h["content-type"] = contentType
	}
	return c.Do(Request{Method: "POST", URL: url, Headers: h, Body: body})
}

// Do sends any request.
func (c *Client) Do(req Request) (*Response, error) {
	if err := load(); err != nil {
		return nil, err
	}
	if !strings.HasPrefix(strings.ToLower(req.URL), "https://") {
		return nil, &Error{Code: BadInput, Message: "url must start with https:// (got " + req.URL + ")", Hint: "UniComm only speaks TLS 1.3; use an https:// URL"}
	}
	method := req.Method
	if method == "" {
		method = "GET"
	}
	headers := map[string]string{}
	for k, v := range c.Headers {
		headers[k] = v
	}
	for k, v := range req.Headers {
		headers[k] = v
	}
	policy := req.Policy
	if policy == "" {
		policy = c.Policy
	}
	if policy == "" {
		policy = c.Profile
	}
	if policy == "" || policy == "default" {
		policy = PolicyHybrid
	}
	opts := map[string]any{"url": req.URL, "method": strings.ToUpper(method), "headers": headers, "http3": c.HTTP3, "policy": string(policy)}
	if req.Body != "" {
		opts["body"] = req.Body
	}
	if c.CAPath != "" {
		opts["ca_path"] = c.CAPath
	}
	if c.Timeout > 0 {
		opts["timeout_ms"] = c.Timeout.Milliseconds()
	}
	in, _ := json.Marshal(opts)
	var out uintptr
	requestJSON(string(in), &out)
	s := takeString(out)
	var raw struct {
		Response
		OK   bool   `json:"ok"`
		Body string `json:"body"`
		Error
	}
	if err := json.Unmarshal([]byte(s), &raw); err != nil {
		return nil, &Error{Code: HTTP, Message: "invalid reply from native core: " + err.Error()}
	}
	if !raw.OK {
		e := raw.Error
		if e.Code == "" {
			e.Code = HTTP
		}
		return nil, &e
	}
	r := raw.Response
	r.Body = []byte(raw.Body)
	return &r, nil
}

var defaultClient = &Client{}

// Get uses a zero-value Client.
func Get(url string) (*Response, error) { return defaultClient.Get(url) }

// Post uses a zero-value Client.
func Post(url, contentType, body string) (*Response, error) {
	return defaultClient.Post(url, contentType, body)
}

// VersionInfo describes the native core.
type VersionInfo struct {
	ABI           int               `json:"abi"`
	Version       string            `json:"version"`
	Policies      []string          `json:"policies"`
	DefaultPolicy string            `json:"default_policy"`
	Profiles      []string          `json:"profiles"` // same as Policies
	KeyExchange   map[string]string `json:"key_exchange"`
}

// Version reports the native core version and its policies.
func Version() (VersionInfo, error) {
	var v VersionInfo
	if err := load(); err != nil {
		return v, err
	}
	err := json.Unmarshal([]byte(takeString(versionJSON())), &v)
	return v, err
}

var (
	once        sync.Once
	loadErr     error
	abiVersion  func() int32
	stringFree  func(uintptr)
	requestJSON func(string, *uintptr) int32
	versionJSON func() uintptr
	libHandle   uintptr // kept for the optional pqc symbol (pqc.go)
)

func libName() string {
	switch runtime.GOOS {
	case "windows":
		return "unicomm_core.dll"
	case "darwin":
		return "libunicomm_core.dylib"
	}
	return "libunicomm_core.so"
}

func candidates() []string {
	if p := os.Getenv("UNICOMM_LIB"); p != "" {
		return []string{p}
	}
	var c []string
	if exe, err := os.Executable(); err == nil {
		c = append(c, filepath.Join(filepath.Dir(exe), libName()))
	}
	var starts []string
	if wd, err := os.Getwd(); err == nil {
		starts = append(starts, wd)
	}
	if _, f, _, ok := runtime.Caller(0); ok {
		starts = append(starts, filepath.Dir(f))
	}
	for _, d := range starts {
		for ; ; d = filepath.Dir(d) {
			c = append(c, filepath.Join(d, "target", "release", libName()), filepath.Join(d, "mvp", "target", "release", libName()))
			if filepath.Dir(d) == d {
				break
			}
		}
	}
	return c
}

func load() error {
	once.Do(func() {
		var h uintptr
		var tried []string
		for _, p := range candidates() {
			if _, err := os.Stat(p); err != nil {
				continue
			}
			if hh, err := openLibrary(p); err == nil {
				h = hh
				break
			}
			tried = append(tried, p)
		}
		if h == 0 {
			loadErr = &Error{Code: LibraryLoad, Message: "native library " + libName() + " not found", Hint: "build it with 'cargo build --release' in mvp/, or set UNICOMM_LIB to its full path"}
			return
		}
		purego.RegisterLibFunc(&abiVersion, h, "uni_abi_version")
		purego.RegisterLibFunc(&stringFree, h, "uni_string_free")
		if v := abiVersion(); v < 2 {
			loadErr = &Error{Code: LibraryLoad, Message: fmt.Sprintf("native core ABI %d is too old (need 2)", v), Hint: "rebuild the core: cargo build --release in mvp/"}
			return
		}
		libHandle = h
		purego.RegisterLibFunc(&requestJSON, h, "uni_request_json")
		purego.RegisterLibFunc(&versionJSON, h, "uni_version_json")
	})
	return loadErr
}

func takeString(p uintptr) string {
	if p == 0 {
		return ""
	}
	n := 0
	for *(*byte)(unsafe.Pointer(p + uintptr(n))) != 0 {
		n++
	}
	s := string(unsafe.Slice((*byte)(unsafe.Pointer(p)), n))
	stringFree(p)
	return s
}
