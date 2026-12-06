// unitunnel: expose a local port through a unicomm-relay in tunnel mode, with post-quantum TLS on the client leg.
//
//	unitunnel http 3000 --name myapp --server wss://tunnel.example.com --token-file ~/.config/unitunnel/token
//
// Pure Go, CGO off: it cross-compiles to darwin, linux, windows and android/arm64. See docs/adr/0022-unitunnel.md.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/muthuishere/unicomm/mvp/tools/unitunnel/internal/goclient"
)

const version = "0.1.0"

var nameRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func usage(w io.Writer) {
	fmt.Fprint(w, `unitunnel `+version+`

Usage:
  unitunnel http <port> --name <name> --server wss://HOST[:PORT] (--token-file FILE | $UNITUNNEL_TOKEN) [flags]
  unitunnel version

Flags for http:
  --name            tunnel name: https://<name>.<server host> (lowercase letters, digits, hyphen)
  --server          the relay's client leg, wss://host[:port] (ws:// only for loopback)
  --token-file      file holding the token (re-read on every dial; never put the token on the command line)
  --policy          TLS policy: hybrid (default, X25519MLKEM768 preferred) or pq-required (refuse classical)
  --host            local host to forward to (default 127.0.0.1)
  --host-header     send this Host to the local app (default: keep the public one)
  --public-url      URL pattern to print, with {name} (default https://{name}.<server host>[:--public-port])
  --public-port     visitor port to print when it is not 443
  --ca              extra root CA PEM to trust for the relay (private CA, tests)
  --dns             resolver host:port to use instead of /etc/resolv.conf (Android has none for pure-Go builds)
  --heartbeat       idle heartbeat interval (default 5s; 1s for 2 minutes after a request)
  --max-backoff     longest wait between reconnects (default 30s)
  --quiet           no live request log
`)
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		usage(stderr)
		return 2
	}
	switch args[0] {
	case "http":
		return runHTTP(args[1:], stdout, stderr)
	case "version", "--version", "-v":
		fmt.Fprintln(stdout, "unitunnel", version)
		return 0
	case "help", "--help", "-h":
		usage(stdout)
		return 0
	}
	fmt.Fprintf(stderr, "unitunnel: unknown command %q\n\n", args[0])
	usage(stderr)
	return 2
}

func readToken(file string) func() string {
	return func() string {
		if file != "" {
			b, err := os.ReadFile(file)
			if err != nil {
				return ""
			}
			return strings.TrimSpace(string(b))
		}
		return strings.TrimSpace(os.Getenv("UNITUNNEL_TOKEN"))
	}
}

func runHTTP(args []string, stdout, stderr io.Writer) int {
	// flags may come before or after the port
	var port string
	var rest []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if !strings.HasPrefix(a, "-") && port == "" {
			port = a
			continue
		}
		rest = append(rest, a)
		if strings.HasPrefix(a, "--") && !strings.Contains(a, "=") && a != "--quiet" && i+1 < len(args) {
			i++
			rest = append(rest, args[i])
		}
	}
	fs := flag.NewFlagSet("http", flag.ContinueOnError)
	fs.SetOutput(stderr)
	name := fs.String("name", "", "")
	server := fs.String("server", "", "")
	tokenFile := fs.String("token-file", "", "")
	policy := fs.String("policy", "hybrid", "")
	host := fs.String("host", "127.0.0.1", "")
	hostHeader := fs.String("host-header", "", "")
	publicURL := fs.String("public-url", "", "")
	publicPort := fs.Int("public-port", 0, "")
	caFile := fs.String("ca", "", "")
	dns := fs.String("dns", "", "")
	heartbeat := fs.Duration("heartbeat", 5*time.Second, "")
	maxBackoff := fs.Duration("max-backoff", 30*time.Second, "")
	quiet := fs.Bool("quiet", false, "")
	if err := fs.Parse(rest); err != nil {
		return 2
	}
	fail := func(f string, a ...any) int { fmt.Fprintf(stderr, "unitunnel: "+f+"\n", a...); return 2 }
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return fail("a local port (1-65535) is required: unitunnel http <port> --name <name> --server wss://...")
	}
	if !nameRe.MatchString(*name) {
		return fail("--name must be a DNS label: lowercase letters, digits and hyphen, 1 to 63 characters")
	}
	pol := goclient.Policy(*policy)
	if pol != goclient.Hybrid && pol != goclient.PQRequired {
		return fail("--policy must be hybrid or pq-required (classical is not offered by this tool)")
	}
	su, err := url.Parse(*server)
	if err != nil || su.Host == "" {
		return fail("--server wss://HOST[:PORT] is required")
	}
	switch su.Scheme {
	case "https":
		su.Scheme = "wss"
	case "http":
		su.Scheme = "ws"
	case "wss", "ws":
	default:
		return fail("--server must start with wss://")
	}
	if su.Scheme == "ws" && !isLoopback(su.Hostname()) {
		return fail("ws:// has no TLS and is only allowed for a loopback relay; use wss://")
	}
	su.Path, su.RawQuery = "/v1/relay", ""
	if (*tokenFile == "") && os.Getenv("UNITUNNEL_TOKEN") == "" {
		return fail("no token: pass --token-file FILE or set UNITUNNEL_TOKEN (create one with: unicomm-relay tokens add %s --out FILE)", *name)
	}
	tokenFn := readToken(*tokenFile)
	if tokenFn() == "" {
		return fail("the token is empty or unreadable (--token-file %q)", *tokenFile)
	}

	var base *tls.Config
	if *caFile != "" {
		pem, err := os.ReadFile(*caFile)
		if err != nil {
			return fail("--ca: %v", err)
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return fail("--ca %s holds no certificate", *caFile)
		}
		base = &tls.Config{RootCAs: pool}
	}
	if *dns != "" {
		if _, _, err := net.SplitHostPort(*dns); err != nil {
			return fail("--dns wants host:port, e.g. 1.1.1.1:53")
		}
		d := *dns
		net.DefaultResolver = &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 5 * time.Second}).DialContext(ctx, network, d)
		}}
	}

	pub := *publicURL
	if pub == "" {
		pub = "https://{name}." + su.Hostname()
		if *publicPort != 0 && *publicPort != 443 {
			pub += ":" + strconv.Itoa(*publicPort)
		}
	}
	pub = strings.ReplaceAll(pub, "{name}", *name)
	target := &url.URL{Scheme: "http", Host: net.JoinHostPort(*host, port)}

	var logw io.Writer
	if !*quiet {
		logw = stdout
	}
	rl := &reqLog{out: logw}
	status := &reqLog{out: stdout}
	fmt.Fprintf(stdout, "unitunnel %s   TLS policy: %s\n", version, pol)
	fmt.Fprintf(stdout, "Forwarding   %s  ->  %s\n\n", pub, target)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var lastState string
	cfg := goclient.Config{
		URL:        su.String(),
		Name:       *name,
		AppKey:     tokenFn,
		Handler:    newProxy(target, *hostHeader, rl),
		Policy:     pol,
		TLS:        base,
		MaxBackoff: *maxBackoff,
		Heartbeat:  true, HeartbeatIdle: *heartbeat, HeartbeatBusy: time.Second,
		OnConnect: func(kx string, pq bool) {
			tag := "classical key exchange"
			if pq {
				tag = "post-quantum"
			}
			status.printf("%s  tls         %s (%s)\n", time.Now().Format("15:04:05"), kx, tag)
		},
		OnState: func(s string, err error) {
			line := s
			if err != nil {
				line += ": " + err.Error()
			}
			if line == lastState {
				return
			}
			lastState = line
			status.printf("%s  tunnel      %s\n", time.Now().Format("15:04:05"), line)
		},
	}
	err = goclient.Run(ctx, cfg)
	var ref *goclient.Refused
	switch {
	case errors.As(err, &ref):
		fmt.Fprintf(stderr, "unitunnel: refused by the relay (HTTP %d): %s\n", ref.Status, strings.TrimSpace(ref.Body))
		fmt.Fprintf(stderr, "  The name or token is not valid on this server (revoked, rotated, or never added). Not retrying.\n")
		return 1
	case err != nil:
		fmt.Fprintf(stderr, "unitunnel: %v\n", err)
		return 1
	}
	fmt.Fprintln(stdout, "\nstopped")
	return 0
}

func isLoopback(h string) bool {
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
