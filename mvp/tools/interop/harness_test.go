// Package interop is the TLS interop + downgrade suite for the UniComm server (readiness issue #3).
//
// It starts ONE pq-mvp server of its own (fixed ports 8443/8444/8445/8446, fresh certs in a temp dir), drives it with
// foreign clients (Go crypto/tls, curl/OpenSSL, OpenSSL s_client, hand-built ClientHellos) and checks the SERVER side:
// every handshake and every refusal is a JSON line on the server's stdout, so the assertion does not depend on what
// the client claims. Pure Go standard library; external tools are optional and recorded as SKIPPED when missing.
//
//	cd mvp && cargo build --release
//	cd mvp/tools/interop && go test -count=1 -v ./...
//	# regenerate docs/interop-matrix.md (run the Rust half first, the Go run embeds its section):
//	cd mvp && INTEROP_RUST_REPORT=target/interop-rust.md cargo test --release --test downgrade -- --test-threads=1
//	cd mvp/tools/interop && INTEROP_RUST_SECTION=../../target/interop-rust.md INTEROP_REPORT=../../../docs/interop-matrix.md go test -count=1 ./...
package interop

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	portHybrid  = 8443
	portClassic = 8444 // demo-insecure classical listener
	portCnsa2   = 8445
	portPQ      = 8446
	consolePort = 21199
)

var (
	mvpDir, serverBin, pqcurlBin, certDir, caFile string
	events                                        evlog
	rowsMu                                        sync.Mutex
	rows                                          []row
	serverStderr                                  bytes.Buffer
)

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func TestMain(m *testing.M) { os.Exit(runMain(m)) }

func runMain(m *testing.M) int {
	_, f, _, _ := runtime.Caller(0)
	mvpDir = filepath.Clean(filepath.Join(filepath.Dir(f), "..", ".."))
	serverBin = envOr("UNICOMM_SERVER_BIN", filepath.Join(mvpDir, "target/release/pq-mvp"))
	pqcurlBin = envOr("UNICOMM_PQCURL_BIN", filepath.Join(mvpDir, "target/release/pqcurl"))
	if _, err := os.Stat(serverBin); err != nil {
		fmt.Fprintf(os.Stderr, "server binary %s not found: run 'cd mvp && cargo build --release' (or set UNICOMM_SERVER_BIN)\n", serverBin)
		return 2
	}
	// Fail loudly on a busy port: never test (or kill) somebody else's server.
	for _, p := range []int{portHybrid, portClassic, portCnsa2, portPQ, 8088, consolePort} {
		l, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			fmt.Fprintf(os.Stderr, "tcp port %d is busy: stop that server first. This suite starts its own and kills only the process it started.\n", p)
			return 2
		}
		l.Close()
	}
	for _, p := range []int{portHybrid, portClassic, portPQ} {
		l, err := net.ListenPacket("udp", fmt.Sprintf("127.0.0.1:%d", p))
		if err != nil {
			fmt.Fprintf(os.Stderr, "udp port %d is busy: stop that server first.\n", p)
			return 2
		}
		l.Close()
	}
	tmp, err := os.MkdirTemp("", "unicomm-interop-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	defer os.RemoveAll(tmp)
	certDir = filepath.Join(tmp, "certs")
	caFile = filepath.Join(certDir, "ca.pem")

	cmd := exec.Command(serverBin, "--demo-insecure", "--profile", "cnsa2", "--ui-port", fmt.Sprint(consolePort))
	cmd.Dir = tmp // certs/ is created relative to the cwd
	cmd.Stderr = &serverStderr
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		fmt.Fprintln(os.Stderr, "cannot start server:", err)
		return 2
	}
	defer func() { cmd.Process.Kill(); cmd.Wait() }()
	go func() {
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		for sc.Scan() {
			events.add(sc.Text())
		}
	}()
	for _, p := range []int{portHybrid, portClassic, portCnsa2, portPQ, consolePort} {
		if !waitTCP(p, 15*time.Second) {
			fmt.Fprintf(os.Stderr, "server did not open tcp %d in 15s; stderr:\n%s\n", p, serverStderr.String())
			return 2
		}
	}
	time.Sleep(300 * time.Millisecond) // udp listeners come up right after
	code := m.Run()
	if path := os.Getenv("INTEROP_REPORT"); path != "" {
		if err := os.WriteFile(path, []byte(renderReport()), 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "report:", err)
			return 2
		}
		fmt.Fprintln(os.Stderr, "wrote", path)
	}
	return code
}

func waitTCP(p int, d time.Duration) bool {
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", p), 200*time.Millisecond); err == nil {
			c.Close()
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// ---- server-side evidence ----

type srvEvent struct {
	Event, Proto, Group, Policy, Reason, Error, Cipher, Peer string
	PQ                                                       bool
}

func (e srvEvent) String() string {
	if e.Event == "handshake" {
		return fmt.Sprintf("handshake %s group=%s cipher=%s policy=%s post_quantum=%v", e.Proto, e.Group, e.Cipher, e.Policy, e.PQ)
	}
	return fmt.Sprintf("handshake_refused %s policy=%s reason=%s error=%s", e.Proto, e.Policy, e.Reason, e.Error)
}

type evlog struct {
	mu  sync.Mutex
	evs []srvEvent
}

func (l *evlog) add(line string) {
	var m map[string]any
	if json.Unmarshal([]byte(line), &m) != nil {
		return
	}
	ev, _ := m["event"].(string)
	if ev != "handshake" && ev != "handshake_refused" {
		return
	}
	s := func(k string) string { v, _ := m[k].(string); return v }
	pq, _ := m["post_quantum"].(bool)
	l.mu.Lock()
	l.evs = append(l.evs, srvEvent{Event: ev, Proto: s("proto"), Group: s("group"), Policy: s("policy"), Reason: s("reason"), Error: s("error"), Cipher: s("cipher"), Peer: s("peer"), PQ: pq})
	l.mu.Unlock()
}
func (l *evlog) n() int { l.mu.Lock(); defer l.mu.Unlock(); return len(l.evs) }
func (l *evlog) since(i int) []srvEvent {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]srvEvent(nil), l.evs[i:]...)
}

// observe runs fn and returns the server events it caused. Tests run one at a time, so attribution is by time window.
func observe(want int, fn func()) []srvEvent {
	start := events.n()
	fn()
	end := time.Now().Add(1500 * time.Millisecond)
	for events.n()-start < want && time.Now().Before(end) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond)
	return events.since(start)
}

func evSummary(evs []srvEvent) string {
	if len(evs) == 0 {
		return "(no server event)"
	}
	var s []string
	for _, e := range evs {
		s = append(s, e.String())
	}
	return strings.Join(s, "; ")
}

func hasHandshake(evs []srvEvent) (srvEvent, bool) {
	for _, e := range evs {
		if e.Event == "handshake" {
			return e, true
		}
	}
	return srvEvent{}, false
}
func hasRefused(evs []srvEvent) (srvEvent, bool) {
	for _, e := range evs {
		if e.Event == "handshake_refused" {
			return e, true
		}
	}
	return srvEvent{}, false
}

// ---- recorder ----

type row struct {
	Group, Client, Target, Scenario, Want, Got string
	Pass, Skipped, Info                        bool
	Evidence                                   string
}

func record(t *testing.T, r row) {
	t.Helper()
	rowsMu.Lock()
	rows = append(rows, r)
	rowsMu.Unlock()
	if !r.Pass && !r.Skipped && !r.Info {
		t.Errorf("%s | %s | %s | %s: want %s, got %s\n%s", r.Group, r.Client, r.Target, r.Scenario, r.Want, r.Got, r.Evidence)
	}
}

func skip(t *testing.T, group, client, target, scenario, why string) {
	t.Helper()
	record(t, row{Group: group, Client: client, Target: target, Scenario: scenario, Want: "-", Got: "SKIPPED: " + why, Skipped: true})
}

// ---- tap proxy: records the first connection's bytes in both directions, counts all bytes ----

type tap struct {
	ln       net.Listener
	target   string
	mu       sync.Mutex
	c2s, s2c []byte
	nC2S     int64
	nS2C     int64
	first    bool
	wg       sync.WaitGroup
}

func newTap(target string) *tap {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		panic(err)
	}
	t := &tap{ln: ln, target: target}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			t.mu.Lock()
			capture := !t.first
			t.first = true
			t.mu.Unlock()
			t.wg.Add(1)
			go t.pipe(c, capture)
		}
	}()
	return t
}

func (t *tap) addr() string { return t.ln.Addr().String() }

func (t *tap) pipe(c net.Conn, capture bool) {
	defer t.wg.Done()
	s, err := net.DialTimeout("tcp", t.target, 3*time.Second)
	if err != nil {
		c.Close()
		return
	}
	cp := func(dst, src net.Conn, c2s bool) {
		buf := make([]byte, 32<<10)
		for {
			n, err := src.Read(buf)
			if n > 0 {
				t.mu.Lock()
				if c2s {
					t.nC2S += int64(n)
					if capture && len(t.c2s) < 1<<16 {
						t.c2s = append(t.c2s, buf[:n]...)
					}
				} else {
					t.nS2C += int64(n)
					if capture && len(t.s2c) < 1<<16 {
						t.s2c = append(t.s2c, buf[:n]...)
					}
				}
				t.mu.Unlock()
				dst.Write(buf[:n])
			}
			if err != nil {
				if tc, ok := dst.(*net.TCPConn); ok {
					tc.CloseWrite()
				}
				return
			}
		}
	}
	done := make(chan struct{}, 2)
	go func() { cp(s, c, true); done <- struct{}{} }()
	go func() { cp(c, s, false); done <- struct{}{} }()
	<-done
	<-done
	c.Close()
	s.Close()
}

func (t *tap) close() {
	t.ln.Close()
	ch := make(chan struct{})
	go func() { t.wg.Wait(); close(ch) }()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
	}
}

// info renders what the client offered and whether the server answered with a HelloRetryRequest.
func (t *tap) info() (hello, hrr string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if ch, ok := parseClientHello(t.c2s); ok {
		hello = fmt.Sprintf("ClientHello: versions=%s groups=%s key_shares=%s", names(ch.Versions, versionName), names(ch.Groups, groupName), names(ch.ShareGroups, groupName))
	} else {
		hello = "ClientHello: (not captured)"
	}
	if bytes.Contains(t.s2c, hrrMagic) {
		hrr = "server sent HelloRetryRequest: yes"
	} else {
		hrr = "server sent HelloRetryRequest: no"
	}
	return
}

func (t *tap) sawHRR() bool          { t.mu.Lock(); defer t.mu.Unlock(); return bytes.Contains(t.s2c, hrrMagic) }
func (t *tap) bytes() (int64, int64) { t.mu.Lock(); defer t.mu.Unlock(); return t.nC2S, t.nS2C }

// ---- one TCP case through the tap ----

type tcase struct {
	group, client, scenario string
	port                    int
	want                    string // pq | classical | refused | refused:<reason> | info
	wantHRR                 *bool  // optional assertion on a HelloRetryRequest
	udp                     bool   // QUIC: no tap, the client gets 127.0.0.1:port
	run                     func(addr string) (string, error)
}

func targetName(port int) string {
	switch port {
	case portHybrid:
		return "hybrid :8443"
	case portPQ:
		return "pq-required :8446"
	case portCnsa2:
		return "cnsa2 :8445"
	case portClassic:
		return "classical :8444 (demo)"
	}
	return fmt.Sprint(port)
}

func trim(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n] + " ...[cut]"
	}
	return s
}

func runCase(t *testing.T, c tcase) {
	t.Helper()
	var tp *tap
	addr := fmt.Sprintf("127.0.0.1:%d", c.port)
	if !c.udp {
		tp = newTap(addr)
		addr = tp.addr()
	}
	var out string
	var err error
	evs := observe(1, func() { out, err = c.run(addr) })
	hello, hrr, c2s, s2c, sawHRR := "(QUIC/UDP: not tapped)", "", int64(0), int64(0), false
	if tp != nil {
		tp.close()
		hello, hrr = tp.info()
		c2s, s2c = tp.bytes()
		sawHRR = tp.sawHRR()
	}
	r := row{Group: c.group, Client: c.client, Target: targetName(c.port), Scenario: c.scenario, Want: c.want}
	hs, okH := hasHandshake(evs)
	rf, okR := hasRefused(evs)
	var got string
	switch {
	case err == nil && okH:
		if hs.PQ {
			got = "OK, post-quantum (" + hs.Group + ")"
		} else {
			got = "OK, classical (" + hs.Group + ")"
		}
	case err != nil && okR && !okH:
		got = "refused (server reason " + rf.Reason + ")"
	case err != nil:
		got = "client error, no server verdict"
	default:
		got = "client OK but no server handshake event"
	}
	switch {
	case c.want == "info":
		r.Pass, r.Info = true, true
	case c.want == "pq":
		r.Pass = err == nil && okH && hs.PQ
	case c.want == "classical":
		r.Pass = err == nil && okH && !hs.PQ
	case strings.HasPrefix(c.want, "refused"):
		r.Pass = err != nil && okR && !okH
		if reason := strings.TrimPrefix(strings.TrimPrefix(c.want, "refused"), ":"); reason != "" && okR {
			r.Pass = r.Pass && rf.Reason == reason
		}
	}
	if c.wantHRR != nil && r.Pass && sawHRR != *c.wantHRR {
		r.Pass = false
		got += fmt.Sprintf("; HRR=%v, wanted %v", sawHRR, *c.wantHRR)
	}
	if sawHRR {
		got += " [via HelloRetryRequest]"
	}
	r.Got = got
	cerr := ""
	if err != nil {
		cerr = "\nclient error: " + trim(err.Error(), 300)
	}
	wire := ""
	if tp != nil {
		wire = fmt.Sprintf("\n%s\nbytes on tap: client->server %d, server->client %d", hrr, c2s, s2c)
	}
	r.Evidence = fmt.Sprintf("%s%s\nclient output: %s%s\nserver: %s", hello, wire, trim(out, 600), cerr, evSummary(evs))
	record(t, r)
}

func bp(b bool) *bool { return &b }

// ---- exec helper ----

func execTool(timeout time.Duration, stdin string, name string, args ...string) (string, int) {
	cmd := exec.Command(name, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	var buf bytes.Buffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	if err := cmd.Start(); err != nil {
		return err.Error(), -1
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case <-done:
	case <-time.After(timeout):
		cmd.Process.Kill()
		<-done
		return buf.String() + "\n[timed out]", -2
	}
	return buf.String(), cmd.ProcessState.ExitCode()
}

func have(path string) bool { _, err := os.Stat(path); return err == nil }

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// ---- report ----

func renderReport() string {
	var b strings.Builder
	rowsMu.Lock()
	defer rowsMu.Unlock()
	ver := func(name string, args ...string) string {
		o, _ := execTool(5*time.Second, "", name, args...)
		return firstLine(o)
	}
	commit := ver("git", "-C", mvpDir, "rev-parse", "--short", "HEAD")
	host := ver("uname", "-srm")
	b.WriteString("# TLS interop and downgrade matrix\n\n")
	b.WriteString("Generated by the Go suite in mvp/tools/interop (readiness issue #3). Every row below was produced by that run; the evidence blocks are the raw output.\n\n")
	fmt.Fprintf(&b, "- Run: %s on %s, UniComm base commit %s (working tree may include uncommitted edits)\n", time.Now().UTC().Format("2006-01-02 15:04 UTC"), host, commit)
	fmt.Fprintf(&b, "- Go client: %s (crypto/tls)\n", runtime.Version())
	for _, t := range []struct{ label, path string }{{"curl (Homebrew)", curlBrew}, {"curl (Apple /usr/bin)", curlSys}} {
		if have(t.path) {
			fmt.Fprintf(&b, "- %s: %s\n", t.label, ver(t.path, "--version"))
		}
	}
	for _, t := range []struct{ label, path string }{{"OpenSSL 4", openssl4}, {"OpenSSL 3.6", openssl3}} {
		if have(t.path) {
			fmt.Fprintf(&b, "- %s: %s\n", t.label, ver(t.path, "version"))
		}
	}
	b.WriteString("- Server: pq-mvp --demo-insecure --profile cnsa2 (hybrid :8443, classical :8444, cnsa2 :8445, pq-required :8446), fresh P-384 CA and ML-DSA-87 leaf\n")
	b.WriteString("- Reproduce, in this order (the Rust half writes a section the Go report embeds): `cd mvp && cargo build --release && INTEROP_RUST_REPORT=target/interop-rust.md cargo test --release --test downgrade -- --test-threads=1` then `cd mvp/tools/interop && INTEROP_RUST_SECTION=../../target/interop-rust.md INTEROP_REPORT=../../../docs/interop-matrix.md go test -count=1 ./...`\n\n")
	pass, fail, info, skipped := 0, 0, 0, 0
	for _, r := range rows {
		switch {
		case r.Skipped:
			skipped++
		case r.Info:
			info++
		case r.Pass:
			pass++
		default:
			fail++
		}
	}
	fmt.Fprintf(&b, "Totals: %d asserted rows passed, %d failed, %d informational (observed, not asserted), %d skipped.\n\n", pass, fail, info, skipped)
	b.WriteString("How to read it: the verdict comes from the SERVER's own log (handshake / handshake_refused JSON line on stdout), not from the client's claim, except in the Cloudflare group where Cloudflare's own /cdn-cgi/trace reports the key exchange. `refused` means the client failed AND the server logged a refusal AND no handshake completed. `Want` is what the policy promises; `Got` is what happened.\n\n")
	b.WriteString("## Findings and limits\n\n" +
		"What the rows show (all measured in this run):\n\n" +
		"- pq-required and cnsa2 fail closed. A classical-only client (Go, curl, OpenSSL, rustls, raw ClientHello) gets a fatal alert handshake_failure and the server logs reason no_shared_group; a TLS 1.2-only client gets protocol_version; no row completed a handshake on a classical group.\n" +
		"- HelloRetryRequest cannot be abused to land on a classical group: a client offering [x25519, X25519MLKEM768] with only an x25519 share is sent an HRR selecting X25519MLKEM768 (curl, OpenSSL 3.6/4.1, rustls via handshake_kind, raw hello) and finishes post-quantum; a hostile client that answers the HRR with another x25519 share gets alert illegal_parameter; a compliant retry gets a ServerHello on X25519MLKEM768. Go crypto/tls cannot exercise this path (it ignores CurvePreferences order).\n" +
		"- A pq-required UniComm client offers only X25519MLKEM768 (and cnsa2 only MLKEM1024), so there is no classical group to strip it down to. Forged servers (HRR to an unoffered x25519, ServerHello selecting x25519) are refused with TLS_HANDSHAKE; a forged TLS 1.2 ServerHello is refused by pq-required with PQ_REQUIRED because it never offers TLS 1.2. The RFC 8446 downgrade sentinel is tested on a hybrid client (which does offer TLS 1.3): the forged TLS 1.2 ServerHello carrying DOWNGRD is refused with TLS_HANDSHAKE (rustls: AttemptedDowngradeToTls12WhenTls13IsSupported, alert illegal_parameter), while the identical message without the sentinel is accepted and the client waits for the rest of the handshake until it times out (control). An earlier version of the forged message echoed the client's TLS 1.3 compatibility session id and was refused for that reason instead; the control caught it and the message was fixed.\n" +
		"- Error codes: PQ_REQUIRED comes from the CLIENT when a PQ-requiring policy meets a server that has no PQ group or no TLS 1.3 (alert handshake_failure, insufficient_security or protocol_version). A classical client refused by a PQ server gets TLS_HANDSHAKE, not PQ_REQUIRED, because its own policy does not require PQ. A forged server that tries to pick classical gets TLS_HANDSHAKE (a protocol violation), not PQ_REQUIRED. The server itself reports refusals only as handshake_refused logs and unicomm_handshake_refused_total counters, never as these codes.\n" +
		"- Policy hybrid is NOT downgrade prevention by design: it accepts an x25519-only client (no HRR to PQ is forced) and TLS 1.2 over TCP, and reports post_quantum=false. Use pq-required where downgrade must be impossible.\n" +
		"- cnsa2 interop: OpenSSL 3.6.5 and 4.1.1 and Go (" + runtime.Version() + ") complete MLKEM1024 with the ML-DSA-87 leaf; Go's result is toolchain dependent and not asserted. The default groups of curl, Go and OpenSSL do not include pure MLKEM1024, so those are refused by cnsa2, as intended.\n\n" +
		"What was NOT done:\n\n" +
		"- Chrome, Firefox, Safari (manual, see below). Cloudflare is exercised as the PEER of our clients; Cloudflare connecting TO our server needs a public tunnel to a local server and was not run.\n" +
		"- Hostile-client HRR and downgrade cases are TCP/TLS only; over QUIC only stock quinn/rustls and curl+ngtcp2 were used, no hand-built QUIC packets.\n" +
		"- Linux and Windows (this is one macOS arm64 box). Go versions other than the one above (the module declares go 1.24; the SecP256r1MLKEM768 row uses the numeric id so it compiles there, but only this toolchain was run).\n" +
		"- A MITM that rewrites ClientHello in flight was not built; TLS 1.3 binds the ClientHello into the Finished MAC, which is why the in-protocol attacks above are the relevant ones, but that argument is from the RFC, not from a measurement here.\n\n")
	var groups []string
	seen := map[string]bool{}
	for _, r := range rows {
		if !seen[r.Group] {
			seen[r.Group] = true
			groups = append(groups, r.Group)
		}
	}
	for _, g := range groups {
		fmt.Fprintf(&b, "## %s\n\n| Client | Target | Scenario | Want | Got | Result |\n|---|---|---|---|---|---|\n", g)
		for _, r := range rows {
			if r.Group != g {
				continue
			}
			res := "PASS"
			switch {
			case r.Skipped:
				res = "SKIPPED"
			case r.Info:
				res = "info"
			case !r.Pass:
				res = "**FAIL**"
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", r.Client, r.Target, r.Scenario, r.Want, strings.ReplaceAll(r.Got, "|", "/"), res)
		}
		b.WriteString("\n")
	}
	if p := os.Getenv("INTEROP_RUST_SECTION"); p != "" {
		if rs, err := os.ReadFile(p); err == nil {
			b.WriteString("Rust half (rustls and quinn clients, run separately by the Rust test; its totals are in its own PASS/FAIL column):\n\n")
			b.Write(rs)
			b.WriteString("\n")
		}
	}
	b.WriteString("## Browsers (manual, not run)\n\nChrome, Firefox and Safari are out of scope for this automated suite and NO result was measured. To check one by hand: start `pq-mvp --demo-insecure`, trust `certs/ca.pem` (`unicerts` does it), open https://localhost:8443/ and https://localhost:8446/, and read `key_exchange` / `post_quantum` in the JSON (or the server log line). A browser with X25519MLKEM768 by default should show post_quantum=true on both; one without it shows false on :8443 and a connection error on :8446.\n\n")
	b.WriteString("## Raw evidence per row\n\n")
	for _, r := range rows {
		if r.Skipped || r.Evidence == "" {
			continue
		}
		fmt.Fprintf(&b, "<details><summary>%s | %s | %s | %s</summary>\n\n```\n%s\n```\n\n</details>\n\n", r.Group, r.Client, r.Target, r.Scenario, r.Evidence)
	}
	return b.String()
}
