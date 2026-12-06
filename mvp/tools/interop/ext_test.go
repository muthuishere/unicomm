package interop

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	grpExt   = "curl and OpenSSL clients vs UniComm server"
	curlBrew = "/opt/homebrew/opt/curl/bin/curl"
	curlSys  = "/usr/bin/curl"
	openssl4 = "/opt/homebrew/opt/openssl@4/bin/openssl"
	openssl3 = "/opt/homebrew/opt/openssl@3/bin/openssl"
)

// keepLines keeps only the lines of s matching re, so evidence stays short but real.
func keepLines(s, re string) string {
	r := regexp.MustCompile(re)
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if r.MatchString(l) {
			out = append(out, strings.TrimSpace(l))
		}
	}
	return strings.Join(out, "\n")
}

func curlClient(bin string, insecure bool, path string, extra ...string) func(addr string) (string, error) {
	return func(addr string) (string, error) {
		args := []string{"-sv", "--max-time", "8"}
		if insecure {
			args = append(args, "-k") // Apple's curl is LibreSSL-based; trust is not what this row tests
		} else {
			args = append(args, "--cacert", caFile)
		}
		args = append(args, extra...)
		args = append(args, "https://"+addr+path)
		out, code := execTool(12*time.Second, "", bin, args...)
		ev := keepLines(out, "SSL connection using|TLS connect error|alert|< HTTP/[123]|key_exchange|error:|Failed|SSL_ERROR|curl: \\(")
		if code != 0 {
			return ev, fmt.Errorf("curl exit %d", code)
		}
		return ev, nil
	}
}

func opensslClient(bin string, extra ...string) func(addr string) (string, error) {
	return func(addr string) (string, error) {
		args := append([]string{"s_client", "-connect", addr, "-servername", "localhost", "-CAfile", caFile, "-verify_return_error", "-verify_ip", "127.0.0.1"}, extra...)
		out, code := execTool(12*time.Second, "Q\n", bin, args...)
		ev := keepLines(out, "Negotiated TLS1.3 group|^Protocol|Cipher is|Verification|Peer signature|Server Temp Key|alert|error")
		if code != 0 || strings.Contains(out, "Verification error") {
			return ev, fmt.Errorf("s_client exit %d", code)
		}
		return ev, nil
	}
}

type xcase struct {
	scenario string
	port     int
	want     string
	args     []string
}

func TestExternalClients(t *testing.T) {
	runX := func(client, bin string, udp bool, mk func(args ...string) func(string) (string, error), cases []xcase) {
		if !have(bin) {
			skip(t, grpExt, client, "-", "all", bin+" not installed")
			return
		}
		for _, x := range cases {
			var hrr *bool
			if strings.HasPrefix(x.scenario, "HelloRetryRequest path") {
				hrr = bp(true) // the client leads with an X25519 key share only: the server must retry
			}
			runCase(t, tcase{group: grpExt, client: client, scenario: x.scenario, port: x.port, want: x.want, wantHRR: hrr, udp: udp, run: mk(x.args...)})
		}
	}
	cv, _ := execTool(5*time.Second, "", curlBrew, "--version")
	curlName := "curl " + strings.Fields(firstLine(cv) + " ? ?")[1] + " (OpenSSL)"
	mkCurl := func(args ...string) func(string) (string, error) { return curlClient(curlBrew, false, "/", args...) }
	runX(curlName, curlBrew, false, mkCurl, []xcase{
		{"default", portHybrid, "pq", nil},
		{"default", portPQ, "pq", nil},
		{"default (no pure MLKEM1024 group offered: observed, not asserted)", portCnsa2, "info", nil},
		{"--curves MLKEM1024 (cnsa2: ML-DSA-87 leaf, AES-256)", portCnsa2, "pq", []string{"--curves", "MLKEM1024"}},
		{"downgrade: --curves X25519 (classical-only)", portHybrid, "classical", []string{"--curves", "X25519"}},
		{"downgrade: --curves X25519 (classical-only)", portPQ, "refused:no_shared_group", []string{"--curves", "X25519"}},
		{"--curves X25519", portClassic, "classical", []string{"--curves", "X25519"}},
		{"downgrade: --tls-max 1.2", portHybrid, "classical", []string{"--tls-max", "1.2"}},
		{"downgrade: --tls-max 1.2", portPQ, "refused:protocol_version", []string{"--tls-max", "1.2"}},
		{"HelloRetryRequest path: --curves X25519:X25519MLKEM768 (key share for X25519 first)", portPQ, "pq", []string{"--curves", "X25519:X25519MLKEM768"}},
		{"--curves X25519:X25519MLKEM768 (hybrid server: observed, not asserted)", portHybrid, "info", []string{"--curves", "X25519:X25519MLKEM768"}},
	})
	// HTTP/3 over QUIC (ngtcp2 + OpenSSL QUIC TLS), UDP so no tap
	runX(curlName+" HTTP/3", curlBrew, true, mkCurl, []xcase{
		{"--http3-only default", portHybrid, "pq", []string{"--http3-only"}},
		{"--http3-only default", portPQ, "pq", []string{"--http3-only"}},
		{"downgrade: --http3-only --curves X25519", portHybrid, "classical", []string{"--http3-only", "--curves", "X25519"}},
		{"downgrade: --http3-only --curves X25519", portPQ, "refused", []string{"--http3-only", "--curves", "X25519"}},
	})
	for _, o := range []struct{ name, bin string }{{"OpenSSL 4.1.1 s_client", openssl4}, {"OpenSSL 3.6.5 s_client", openssl3}} {
		bin := o.bin
		runX(o.name, bin, false, func(a ...string) func(string) (string, error) { return opensslClient(bin, a...) }, []xcase{
			{"default groups", portHybrid, "pq", nil},
			{"-groups X25519MLKEM768", portPQ, "pq", []string{"-groups", "X25519MLKEM768"}},
			{"downgrade: -groups X25519", portPQ, "refused:no_shared_group", []string{"-groups", "X25519"}},
			{"downgrade: -groups X25519", portHybrid, "classical", []string{"-groups", "X25519"}},
			{"downgrade: -tls1_2", portPQ, "refused:protocol_version", []string{"-tls1_2"}},
			{"-tls1_2", portHybrid, "classical", []string{"-tls1_2"}},
			{"HelloRetryRequest path: -groups X25519:X25519MLKEM768", portPQ, "pq", []string{"-groups", "X25519:X25519MLKEM768"}},
			{"-groups MLKEM1024 (cnsa2: ML-DSA-87 leaf)", portCnsa2, "pq", []string{"-groups", "MLKEM1024"}},
			{"-groups X25519MLKEM768 (cnsa2 wants MLKEM1024 only)", portCnsa2, "refused:no_shared_group", []string{"-groups", "X25519MLKEM768"}},
		})
	}
	// Apple's curl: LibreSSL, no post-quantum group. A real classical-only client.
	runX("curl (Apple /usr/bin, LibreSSL)", curlSys, false, func(a ...string) func(string) (string, error) { return curlClient(curlSys, true, "/", a...) }, []xcase{
		{"default (classical-only library, no PQ support)", portHybrid, "classical", nil},
		{"downgrade: default", portPQ, "refused:no_shared_group", nil},
		{"downgrade: default", portCnsa2, "refused:no_shared_group", nil},
	})
}
