package interop

// Cloudflare as the PEER: our clients (Go, curl/OpenSSL, UniComm pqcurl) connect to Cloudflare's edge, which reports
// the key exchange it negotiated in /cdn-cgi/trace ("kex=..."). That is third-party, server-side evidence.
// The reverse (Cloudflare connecting to our server) needs a public tunnel to a local server and is NOT run here.
// Skipped, not failed, when the network is unreachable.

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"
)

const (
	grpCF   = "Our clients vs Cloudflare edge (cloudflare.com, key exchange read from Cloudflare's /cdn-cgi/trace)"
	cfHost  = "cloudflare.com"
	cfPath  = "/cdn-cgi/trace"
	cfTrace = "GET " + cfPath + " HTTP/1.1\r\nHost: " + cfHost + "\r\nConnection: close\r\n\r\n"
)

var kexRe = regexp.MustCompile("(?m)^kex=(.*)$")
var tlsRe = regexp.MustCompile("(?m)^tls=(.*)$")
var httpRe = regexp.MustCompile("(?m)^http=(.*)$")

func traceSummary(body string) (kex, tlsv, proto string) {
	g := func(r *regexp.Regexp) string {
		if m := r.FindStringSubmatch(body); m != nil {
			return strings.TrimSpace(m[1])
		}
		return ""
	}
	return g(kexRe), g(tlsRe), g(httpRe)
}

func cfGo(mod func(*tls.Config)) func() (string, error) {
	return func() (string, error) {
		cfg := &tls.Config{ServerName: cfHost}
		mod(cfg)
		raw, err := net.DialTimeout("tcp", cfHost+":443", 5*time.Second)
		if err != nil {
			return "", err
		}
		defer raw.Close()
		raw.SetDeadline(time.Now().Add(10 * time.Second))
		c := tls.Client(raw, cfg)
		if err := c.Handshake(); err != nil {
			return "", err
		}
		io.WriteString(c, cfTrace)
		b, _ := io.ReadAll(c)
		return string(b), nil
	}
}

func cfExec(bin string, stdin string, args ...string) func() (string, error) {
	return func() (string, error) {
		out, code := execTool(20*time.Second, stdin, bin, args...)
		if code != 0 {
			return out, fmt.Errorf("%s exit %d", bin, code)
		}
		return out, nil
	}
}

func TestCloudflare(t *testing.T) {
	if _, err := net.LookupHost(cfHost); err != nil {
		skip(t, grpCF, "all", cfHost, "all", "no network / DNS: "+err.Error())
		return
	}
	type c struct {
		client, scenario, want string // want: pq | classical | tls12 | refused | info
		run                    func() (string, error)
	}
	url := "https://" + cfHost + cfPath
	opensslReq := cfTrace
	cases := []c{
		{"Go " + goVersion(), "default config", "pq", cfGo(func(*tls.Config) {})},
		{"Go " + goVersion(), "downgrade: classical-only (X25519, P-256)", "classical", cfGo(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256} })},
		{"Go " + goVersion(), "PQ-only [X25519MLKEM768]", "pq", cfGo(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768} })},
		{"Go " + goVersion(), "downgrade: TLS 1.2 only", "tls12", cfGo(func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })},
		{"Go " + goVersion(), "[MLKEM1024] only (the cnsa2 group; Cloudflare support observed, not asserted)", "info", cfGo(func(c *tls.Config) { c.CurvePreferences = []tls.CurveID{tls.CurveID(gMLKEM1024)} })},
		{"curl 8 Homebrew (OpenSSL)", "default", "pq", cfExec(curlBrew, "", "-s", "--max-time", "15", url)},
		{"curl 8 Homebrew (OpenSSL)", "downgrade: --curves X25519", "classical", cfExec(curlBrew, "", "-s", "--max-time", "15", "--curves", "X25519", url)},
		{"curl 8 Homebrew (OpenSSL)", "HTTP/3: --http3-only", "pq", cfExec(curlBrew, "", "-s", "--max-time", "15", "--http3-only", url)},
		{"OpenSSL 4.1.1 s_client", "-groups X25519MLKEM768", "pq", cfExec(openssl4, opensslReq, "s_client", "-connect", cfHost+":443", "-servername", cfHost, "-groups", "X25519MLKEM768", "-quiet")},
		{"OpenSSL 3.6.5 s_client", "-groups X25519MLKEM768", "pq", cfExec(openssl3, opensslReq, "s_client", "-connect", cfHost+":443", "-servername", cfHost, "-groups", "X25519MLKEM768", "-quiet")},
		{"curl (Apple /usr/bin, LibreSSL)", "default (no PQ support)", "classical", cfExec(curlSys, "", "-s", "--max-time", "15", url)},
		{"UniComm pqcurl", "policy hybrid (default)", "pq", cfExec(pqcurlBin, "", url)},
		{"UniComm pqcurl", "policy pq-required", "pq", cfExec(pqcurlBin, "", "--policy", "pq-required", url)},
		{"UniComm pqcurl", "policy pq-required, --http3", "pq", cfExec(pqcurlBin, "", "--policy", "pq-required", "--http3", url)},
		{"UniComm pqcurl", "policy classical (explicit opt-in)", "classical", cfExec(pqcurlBin, "", "--policy", "classical", url)},
		{"UniComm pqcurl", "policy cnsa2 (MLKEM1024 only; Cloudflare does not offer it: must fail closed)", "refused", cfExec(pqcurlBin, "", "--policy", "cnsa2", url)},
	}
	for _, x := range cases {
		if strings.HasPrefix(x.client, "UniComm") && !have(pqcurlBin) {
			skip(t, grpCF, x.client, cfHost, x.scenario, pqcurlBin+" not built")
			continue
		}
		bin := map[string]string{"curl 8 Homebrew (OpenSSL)": curlBrew, "OpenSSL 4.1.1 s_client": openssl4, "OpenSSL 3.6.5 s_client": openssl3, "curl (Apple /usr/bin, LibreSSL)": curlSys}[x.client]
		if bin != "" && !have(bin) {
			skip(t, grpCF, x.client, cfHost, x.scenario, bin+" not installed")
			continue
		}
		body, err := x.run()
		kex, tlsv, proto := traceSummary(body)
		isPQ := strings.Contains(strings.ToUpper(kex), "MLKEM")
		var got string
		if err != nil {
			got = "refused / failed"
		} else {
			got = fmt.Sprintf("kex=%s tls=%s http=%s", kex, tlsv, proto)
		}
		pass := false
		switch x.want {
		case "pq":
			pass = err == nil && isPQ
		case "classical":
			pass = err == nil && kex != "" && !isPQ
		case "tls12":
			pass = err == nil && tlsv == "TLSv1.2" && !isPQ
		case "refused":
			pass = err != nil
		case "info":
			pass = true
		}
		record(t, row{Group: grpCF, Client: x.client, Target: cfHost + " edge", Scenario: x.scenario, Want: x.want, Got: got, Pass: pass, Info: x.want == "info",
			Evidence: fmt.Sprintf("error: %v\n%s", err, trim(keepLines(body, "^(kex|tls|http|colo|h|uag)=|alert|error|Failed|failed|refused"), 800))})
	}
}
