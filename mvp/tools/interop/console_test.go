package interop

// The UniComm client (policies hybrid / pq-required / cnsa2 / classical) is exercised through the server's local
// console endpoint POST /api/request, which runs the same code as the C ABI uni_request_json. That is where the
// stable error codes PQ_REQUIRED and TLS_HANDSHAKE live; the server itself only logs a refusal reason.

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

const (
	grpCodes = "UniComm client policies: error codes on downgrade attempts"
	grpOffer = "UniComm client: what each policy puts in its ClientHello"
)

func uniRequest(opts map[string]any) (map[string]any, string) {
	b, _ := json.Marshal(opts)
	req, _ := http.NewRequest("POST", fmt.Sprintf("http://127.0.0.1:%d/api/request", consolePort), bytes.NewReader(b))
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 15 * time.Second}).Do(req)
	if err != nil {
		return map[string]any{"ok": false, "error_code": "CONSOLE_UNREACHABLE", "error": err.Error()}, err.Error()
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	var m map[string]any
	json.Unmarshal(raw, &m)
	if m == nil {
		m = map[string]any{"ok": false, "error_code": "BAD_CONSOLE_REPLY", "error": string(raw)}
	}
	return m, string(raw)
}

// goServer is a plain Go crypto/tls server with the UniComm leaf certificate: a "foreign server" for the UniComm client.
func goServer(mod func(*tls.Config)) (addr string, stop func()) {
	cert, err := tls.LoadX509KeyPair(certDir+"/cert.pem", certDir+"/key.pem")
	if err != nil {
		panic(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	mod(cfg)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		panic(err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.SetDeadline(time.Now().Add(5 * time.Second))
				buf := make([]byte, 4096)
				c.Read(buf)
				io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}()
		}
	}()
	return ln.Addr().String(), func() { ln.Close() }
}

// hostile is a TCP listener that reads one ClientHello, answers with a forged server message, and reports the
// ClientHello it saw plus the alert (if any) the client sent back.
type hostile struct {
	ln    net.Listener
	hello chan clientHello
	reply chan srvResp
}

func newHostile(kind string) *hostile {
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	h := &hostile{ln: ln, hello: make(chan clientHello, 1), reply: make(chan srvResp, 1)}
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(5 * time.Second))
		hdr := make([]byte, 5)
		if _, err := readFull(c, hdr); err != nil {
			return
		}
		body := make([]byte, binary.BigEndian.Uint16(hdr[3:]))
		readFull(c, body)
		ch, _ := parseClientHello(append(hdr, body...))
		h.hello <- ch
		if kind != "capture" {
			c.Write(hostileServerHello(kind, ch.SessionID))
		}
		h.reply <- readServerFlight(c)
	}()
	return h
}

func (h *hostile) addr() string { return h.ln.Addr().String() }

func TestUniCommClientCodes(t *testing.T) {
	type cc struct {
		policy, scenario string
		h3               bool
		target           string // port, or "go-tls13-classical" | "go-tls12" | "hostile:<kind>"
		want             string // ok:pq | ok:classical | CODE | CODE1|CODE2
	}
	cases := []cc{
		{"pq-required", "", false, "8446", "ok:pq"},
		{"pq-required", "", true, "8446", "ok:pq"},
		{"pq-required", "downgrade: server is classical-only", false, "8444", "PQ_REQUIRED"},
		{"pq-required", "downgrade: server is classical-only (QUIC)", true, "8444", "PQ_REQUIRED"},
		{"pq-required", "downgrade: server wants MLKEM1024 only", false, "8445", "PQ_REQUIRED"},
		{"pq-required", "downgrade: Go server, TLS 1.3, X25519 only", false, "go-tls13-classical", "PQ_REQUIRED"},
		{"pq-required", "downgrade: Go server, TLS 1.2 only", false, "go-tls12", "PQ_REQUIRED"},
		{"pq-required", "hostile server: HelloRetryRequest selecting x25519 (never offered)", false, "hostile:hrr-x25519", "TLS_HANDSHAKE"},
		{"pq-required", "hostile server: ServerHello selecting x25519 (classical)", false, "hostile:sh-x25519", "TLS_HANDSHAKE"},
		{"pq-required", "hostile server: TLS 1.2 ServerHello (pq-required never offers TLS 1.2: refused for the version, the sentinel itself is tested on the hybrid rows below)", false, "hostile:sh-tls12", "PQ_REQUIRED"},
		{"hybrid", "hostile server: TLS 1.2 ServerHello with the DOWNGRD sentinel (hybrid client offers TLS 1.3, so the sentinel must trigger)", false, "hostile:sh-tls12", "TLS_HANDSHAKE"},
		{"hybrid", "control: same forged TLS 1.2 ServerHello WITHOUT the sentinel is accepted (client waits for the rest, then times out)", false, "hostile:sh-tls12-plain", "TIMEOUT"},
		{"hybrid", "", false, "8446", "ok:pq"},
		{"hybrid", "", false, "8443", "ok:pq"},
		{"hybrid", "classical fallback allowed by design", false, "8444", "ok:classical"},
		{"hybrid", "classical fallback over QUIC", true, "8444", "ok:classical"},
		{"hybrid", "classical fallback to a TLS 1.2-only server", false, "go-tls12", "ok:classical"},
		{"classical", "downgrade: client classical-only, server pq-required", false, "8446", "TLS_HANDSHAKE"},
		{"classical", "downgrade: client classical-only, server pq-required (QUIC)", true, "8446", "TLS_HANDSHAKE"},
		{"classical", "downgrade: client classical-only, server cnsa2", false, "8445", "TLS_HANDSHAKE"},
		{"classical", "", false, "8443", "ok:classical"},
		{"cnsa2", "", false, "8445", "ok:pq"},
		{"cnsa2", "downgrade: hybrid server has no MLKEM1024", false, "8443", "PQ_REQUIRED"},
		{"cnsa2", "downgrade: pq-required server has no MLKEM1024", false, "8446", "PQ_REQUIRED"},
	}
	var stops []func()
	defer func() {
		for _, s := range stops {
			s()
		}
	}()
	goAddrs := map[string]string{}
	a, s := goServer(func(c *tls.Config) { c.MinVersion = tls.VersionTLS13; c.CurvePreferences = []tls.CurveID{tls.X25519} })
	goAddrs["go-tls13-classical"] = a
	stops = append(stops, s)
	a, s = goServer(func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
	goAddrs["go-tls12"] = a
	stops = append(stops, s)

	for _, c := range cases {
		var addr string
		var hs *hostile
		switch {
		case strings.HasPrefix(c.target, "hostile:"):
			hs = newHostile(strings.TrimPrefix(c.target, "hostile:"))
			addr = hs.addr()
		case strings.HasPrefix(c.target, "go-"):
			addr = goAddrs[c.target]
		default:
			addr = "127.0.0.1:" + c.target
		}
		timeout := 8000
		if strings.HasSuffix(c.target, "plain") {
			timeout = 2500
		}
		opts := map[string]any{"url": "https://" + addr + "/", "policy": c.policy, "ca_path": caFile, "timeout_ms": timeout}
		if c.h3 {
			opts["http3"] = true
		}
		var res map[string]any
		var raw string
		evs := observe(map[bool]int{true: 0, false: 1}[hs != nil || strings.HasPrefix(c.target, "go-")], func() { res, raw = uniRequest(opts) })
		okv, _ := res["ok"].(bool)
		code, _ := res["error_code"].(string)
		kx, _ := res["key_exchange"].(string)
		pq, _ := res["post_quantum"].(bool)
		var got string
		pass := false
		switch {
		case strings.HasPrefix(c.want, "ok:"):
			got = fmt.Sprintf("ok key_exchange=%s post_quantum=%v", kx, pq)
			pass = okv && pq == (c.want == "ok:pq")
		default:
			got = "error_code=" + code
			pass = !okv
			if pass {
				pass = false
				for _, w := range strings.Split(c.want, "|") {
					pass = pass || w == code
				}
			}
		}
		extra := ""
		if hs != nil {
			select {
			case ch := <-hs.hello:
				extra += fmt.Sprintf("\nhostile server saw ClientHello groups=%s key_shares=%s versions=%s", names(ch.Groups, groupName), names(ch.ShareGroups, groupName), names(ch.Versions, versionName))
			case <-time.After(500 * time.Millisecond):
			}
			select {
			case r := <-hs.reply:
				extra += "\nclient answered the forged message with: " + r.String()
			case <-time.After(500 * time.Millisecond):
			}
			hs.ln.Close()
		}
		scen := c.scenario
		if scen == "" {
			scen = "matching policy"
		}
		if c.h3 {
			scen += " [HTTP/3]"
		}
		tgt := map[string]string{"8443": "hybrid :8443", "8444": "classical :8444 (demo)", "8445": "cnsa2 :8445", "8446": "pq-required :8446",
			"go-tls13-classical": "Go server (TLS 1.3, X25519 only)", "go-tls12": "Go server (TLS 1.2 only)",
			"hostile:hrr-x25519": "forged server (HRR to x25519)", "hostile:sh-x25519": "forged server (ServerHello x25519)", "hostile:sh-tls12": "forged server (TLS 1.2 + downgrade sentinel)", "hostile:sh-tls12-plain": "forged server (TLS 1.2, no sentinel)"}[c.target]
		record(t, row{Group: grpCodes, Client: "UniComm client, policy " + c.policy, Target: tgt, Scenario: scen, Want: strings.ReplaceAll(c.want, "|", " or "), Got: got, Pass: pass,
			Evidence: fmt.Sprintf("request: %s\nresponse: %s%s\nserver: %s", mustJSON(opts), trim(raw, 700), extra, evSummary(evs))})
	}
}

func mustJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

// TestUniCommClientOffers shows what each policy sends: a pq-required client has no classical group to be stripped to.
func TestUniCommClientOffers(t *testing.T) {
	want := map[string]struct {
		groups []uint16
		shares []uint16
	}{
		"pq-required": {[]uint16{gX25519MLKEM}, []uint16{gX25519MLKEM}},
		"cnsa2":       {[]uint16{gMLKEM1024}, []uint16{gMLKEM1024}},
	}
	for _, pol := range []string{"pq-required", "cnsa2", "hybrid", "classical"} {
		hs := newHostile("capture")
		uniRequest(map[string]any{"url": "https://" + hs.addr() + "/", "policy": pol, "ca_path": caFile, "timeout_ms": 3000})
		var ch clientHello
		select {
		case ch = <-hs.hello:
		case <-time.After(3 * time.Second):
		}
		hs.ln.Close()
		pass := len(ch.Groups) > 0
		if w, ok := want[pol]; ok {
			pass = pass && names(ch.Groups, groupName) == names(w.groups, groupName) && names(ch.ShareGroups, groupName) == names(w.shares, groupName)
		}
		if pol == "hybrid" {
			pass = pass && len(ch.Groups) > 0 && ch.Groups[0] == gX25519MLKEM
		}
		if pol == "classical" {
			for _, g := range ch.Groups {
				pass = pass && g != gX25519MLKEM && g != gMLKEM1024
			}
		}
		wantTxt := map[string]string{"pq-required": "only X25519MLKEM768", "cnsa2": "only MLKEM1024", "hybrid": "X25519MLKEM768 first, classical after", "classical": "no ML-KEM group"}[pol]
		record(t, row{Group: grpOffer, Client: "UniComm client, policy " + pol, Target: "capture listener", Scenario: "ClientHello supported_groups / key_share", Want: wantTxt,
			Got: fmt.Sprintf("groups=%s key_shares=%s versions=%s", names(ch.Groups, groupName), names(ch.ShareGroups, groupName), names(ch.Versions, versionName)), Pass: pass,
			Evidence: fmt.Sprintf("groups=%s key_shares=%s versions=%s suites=%v", names(ch.Groups, groupName), names(ch.ShareGroups, groupName), names(ch.Versions, versionName), ch.Suites)})
	}
}
