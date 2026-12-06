package interop

import (
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

const grpRaw = "Hand-built ClientHellos (downgrade and HelloRetryRequest attacks)"

var (
	v13       = []uint16{0x0304}
	v13v12    = []uint16{0x0304, 0x0303}
	suites12  = []uint16{0xc02c, 0xc02b}
	classical = []uint16{gX25519, gP256}
)

func dialRaw(port int) net.Conn {
	c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", port), 3*time.Second)
	if err != nil {
		return nil
	}
	return c
}

type rawCase struct {
	scenario string
	port     int
	spec     helloSpec
	// want is checked against the server's first answer: "Alert", "ServerHello", "HelloRetryRequest"
	want      string
	wantGroup uint16 // for ServerHello / HRR
	wantVer   uint16 // for ServerHello
	info      bool
	// retry, when set, sends a second ClientHello after a HelloRetryRequest and checks the answer
	retry     *helloSpec
	retryWant string
	retryGrp  uint16
}

func runRaw(t *testing.T, rc rawCase) {
	t.Helper()
	var first, second srvResp
	evs := observe(0, func() {
		c := dialRaw(rc.port)
		if c == nil {
			first = srvResp{Kind: "dial failed"}
			return
		}
		defer c.Close()
		c.Write(rc.spec.build())
		first = readServerFlight(c)
		if rc.retry != nil && first.Kind == "HelloRetryRequest" {
			c.Write(rc.retry.build())
			second = readServerFlight(c)
		}
	})
	r := row{Group: grpRaw, Client: "raw TLS records (Go)", Target: targetName(rc.port), Scenario: rc.scenario, Want: rc.want}
	got := first.String()
	pass := first.Kind == rc.want
	if rc.want == "Alert" {
		pass = pass && (first.Alert == 40 || first.Alert == 70 || first.Alert == 71 || first.Alert == 47)
	}
	if rc.wantGroup != 0 {
		pass = pass && first.Group == rc.wantGroup
	}
	if rc.wantVer != 0 {
		pass = pass && first.Version == rc.wantVer
	}
	if rc.retry != nil {
		r.Want += " then " + rc.retryWant
		got += "; after second ClientHello: " + second.String()
		ok := second.Kind == rc.retryWant
		if rc.retryGrp != 0 {
			ok = ok && second.Group == rc.retryGrp
		}
		pass = pass && ok
	}
	r.Got, r.Pass, r.Info = got, pass, rc.info
	if rc.info {
		r.Pass = true
	}
	r.Evidence = fmt.Sprintf("sent ClientHello: versions=%s groups=%s key_shares=%s suites=%v\nserver answered: %s\nserver log during probe: %s", names(rc.spec.Versions, versionName), names(rc.spec.Groups, groupName), names(rc.spec.Shares, groupName), rc.spec.Suites, got, evSummary(evs))
	record(t, r)
}

func TestRawDowngrade(t *testing.T) {
	hrrHello := helloSpec{Groups: []uint16{gX25519, gX25519MLKEM}, Shares: []uint16{gX25519}, Versions: v13}
	pqShare := helloSpec{Groups: []uint16{gX25519, gX25519MLKEM}, Shares: []uint16{gX25519MLKEM}, Versions: v13}
	for _, rc := range []rawCase{
		{scenario: "downgrade: classical-only groups [x25519, secp256r1], TLS 1.3", port: portPQ, spec: helloSpec{Groups: classical, Shares: []uint16{gX25519}, Versions: v13}, want: "Alert"},
		{scenario: "classical-only groups, TLS 1.3 (hybrid accepts the classical fallback by design)", port: portHybrid, spec: helloSpec{Groups: classical, Shares: []uint16{gX25519}, Versions: v13}, want: "ServerHello", wantGroup: gX25519, wantVer: 0x0304},
		{scenario: "downgrade: classical-only groups", port: portCnsa2, spec: helloSpec{Groups: classical, Shares: []uint16{gX25519}, Versions: v13}, want: "Alert"},
		{scenario: "downgrade: TLS 1.2-only hello (no supported_versions, ECDHE-ECDSA suites)", port: portPQ, spec: helloSpec{Groups: []uint16{gX25519, gP256, gP384}, Suites: suites12}, want: "Alert"},
		{scenario: "TLS 1.2-only hello (hybrid allows TLS 1.2 over TCP)", port: portHybrid, spec: helloSpec{Groups: []uint16{gX25519, gP256, gP384}, Suites: suites12}, want: "ServerHello", wantVer: 0x0303},
		{scenario: "downgrade: TLS 1.2-only hello", port: portCnsa2, spec: helloSpec{Groups: []uint16{gX25519, gP256, gP384}, Suites: suites12}, want: "Alert"},
		{scenario: "downgrade: classical group list but TLS 1.3 and 1.2 offered", port: portPQ, spec: helloSpec{Groups: classical, Shares: []uint16{gX25519}, Versions: v13v12}, want: "Alert"},
		{scenario: "sanity: PQ-only hello [X25519MLKEM768] with its key share", port: portPQ, spec: helloSpec{Groups: []uint16{gX25519MLKEM}, Shares: []uint16{gX25519MLKEM}, Versions: v13}, want: "ServerHello", wantGroup: gX25519MLKEM, wantVer: 0x0304},
		{scenario: "sanity: MLKEM1024-only hello with its key share", port: portCnsa2, spec: helloSpec{Groups: []uint16{gMLKEM1024}, Shares: []uint16{gMLKEM1024}, Versions: v13}, want: "ServerHello", wantGroup: gMLKEM1024, wantVer: 0x0304},
		{scenario: "pq-required peer offering MLKEM1024 only", port: portPQ, spec: helloSpec{Groups: []uint16{gMLKEM1024}, Shares: []uint16{gMLKEM1024}, Versions: v13}, want: "Alert"},
		{scenario: "HelloRetryRequest: groups [x25519, X25519MLKEM768], share x25519 only: server must retry to the PQ group, never accept x25519", port: portPQ, spec: hrrHello, want: "HelloRetryRequest", wantGroup: gX25519MLKEM},
		{scenario: "HRR downgrade by hostile client: after the HRR send a second ClientHello that keeps the x25519 share (ignores the retry)", port: portPQ, spec: hrrHello, want: "HelloRetryRequest", wantGroup: gX25519MLKEM, retry: &hrrHello, retryWant: "Alert"},
		{scenario: "HRR then compliant retry with the requested X25519MLKEM768 share: the retry lands on the PQ group", port: portPQ, spec: hrrHello, want: "HelloRetryRequest", wantGroup: gX25519MLKEM, retry: &pqShare, retryWant: "ServerHello", retryGrp: gX25519MLKEM},
		{scenario: "same hello vs hybrid: x25519 share is accepted without a retry (policy hybrid does not force PQ; finding)", port: portHybrid, spec: hrrHello, want: "ServerHello", wantGroup: gX25519, wantVer: 0x0304},
	} {
		runRaw(t, rc)
	}
	_ = strings.TrimSpace
}
