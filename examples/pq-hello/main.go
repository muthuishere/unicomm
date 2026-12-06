// pq-hello: ask one or more HTTPS URLs with three TLS policies and print what was actually negotiated.
//
//	go run . [--ca path/to/ca.pem] [URL ...]
//
// With no URL it asks the two demo-server ports: :8443 (hybrid server) and :8444 (classical-only server).
// Pure Go (crypto/tls, Go 1.24+ has X25519MLKEM768), no CGO, no shared library. The policy table comes from
// mvp/relay/goclient so this sample and the relay shop client agree on what "hybrid" and "pq-required" mean.
package main

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/muthuishere/unicomm/mvp/relay/goclient"
)

func main() {
	ca := flag.String("ca", firstSet(os.Getenv("UNICOMM_CA"), existing("../../mvp/certs/ca.pem", "mvp/certs/ca.pem", "certs/ca.pem")), "CA PEM that signed the demo server (pq-mvp writes mvp/certs/ca.pem)")
	flag.Parse()
	urls := flag.Args()
	if len(urls) == 0 {
		urls = []string{"https://localhost:8443/", "https://localhost:8444/"}
	}
	roots, err := x509.SystemCertPool()
	if err != nil {
		roots = x509.NewCertPool()
	}
	if *ca != "" {
		pem, err := os.ReadFile(*ca)
		if err != nil || !roots.AppendCertsFromPEM(pem) {
			fatal("cannot use CA file %q (start the demo server first: cd mvp && cargo run --release --bin pq-mvp -- --demo-insecure)", *ca)
		}
	}
	for _, u := range urls {
		fmt.Printf("%s\n", u)
		for _, p := range []goclient.Policy{goclient.Hybrid, goclient.PQRequired, goclient.Classical} {
			fmt.Printf("  %-12s %s\n", p, ask(u, p, roots))
		}
		fmt.Println()
	}
}

func ask(target string, p goclient.Policy, roots *x509.CertPool) string {
	cfg, err := goclient.TLSConfig(p)
	if err != nil {
		return err.Error()
	}
	cfg.RootCAs = roots
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, DisableKeepAlives: true}}
	res, err := hc.Get(target)
	if err != nil {
		return refusal(p, err)
	}
	defer res.Body.Close()
	io.Copy(io.Discard, io.LimitReader(res.Body, 1<<20))
	kx, pq := goclient.KeyExchange(*res.TLS)
	if p == goclient.PQRequired && !pq { // defence in depth: crypto/tls already refuses this
		return "REFUSED PQ_REQUIRED: " + goclient.ErrPQRequired.Error()
	}
	return fmt.Sprintf("status=%d protocol=%s keyExchange=%s postQuantum=%t", res.StatusCode, res.Proto, kx, pq)
}

func refusal(p goclient.Policy, err error) string {
	var rerr tls.RecordHeaderError
	var ua x509.UnknownAuthorityError
	switch {
	case errors.As(err, &ua):
		return "CERT_UNTRUSTED (pass --ca mvp/certs/ca.pem): " + short(err)
	case p == goclient.PQRequired && !errors.As(err, &rerr) && strings.Contains(err.Error(), "tls:"):
		return "REFUSED PQ_REQUIRED: peer did not negotiate X25519MLKEM768 (" + short(err) + ")"
	}
	return "ERROR: " + short(err)
}

func short(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err
	}
	s := err.Error()
	if i := strings.LastIndex(s, ": "); i >= 0 && len(s) > 90 {
		s = s[strings.LastIndex(s[:i], ": ")+2:]
	}
	return s
}

func existing(paths ...string) string {
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func firstSet(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func fatal(f string, a ...any) { fmt.Fprintf(os.Stderr, f+"\n", a...); os.Exit(2) }
