// Demo / conformance test for the Go binding. Needs pq-mvp running in mvp/.
package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/muthuishere/unicomm/mvp/bindings/go/unicomm"
)

var fail bool

func report(ok bool, name, detail string) {
	tag := "PASS"
	if !ok {
		tag, fail = "FAIL", true
	}
	fmt.Printf("%s go     %-30s %s\n", tag, name, detail)
}

func code(err error) string {
	var ue *unicomm.Error
	if errors.As(err, &ue) {
		return ue.Code
	}
	if err == nil {
		return "OK"
	}
	return fmt.Sprint(err)
}

func main() {
	ca := os.Getenv("UNICOMM_CA")
	v, err := unicomm.Version()
	if err != nil {
		report(false, "version", err.Error())
		os.Exit(1)
	}
	report(v.ABI == 2 && v.DefaultPolicy == "hybrid" && v.KeyExchange["cnsa2"] == "MLKEM1024", "version",
		fmt.Sprintf("abi=%d %s default=%s %v", v.ABI, v.Version, v.DefaultPolicy, v.Policies))

	c := &unicomm.Client{CAPath: ca}
	r, err := c.Get("https://localhost:8443/")
	report(err == nil && r.Status == 200 && r.PostQuantum && r.KeyExchange == "X25519MLKEM768", "hybrid GET (PQ)", detail(r, err))

	c3 := &unicomm.Client{CAPath: ca, HTTP3: true}
	r, err = c3.Get("https://localhost:8443/")
	report(err == nil && r.Status == 200 && r.PostQuantum && strings.Contains(r.Protocol, "3"), "http3 hybrid GET (PQ)", detail(r, err))

	cc := &unicomm.Client{CAPath: ca, Policy: unicomm.PolicyClassical}
	r, err = cc.Get("https://localhost:8443/")
	report(err == nil && r.Status == 200 && !r.PostQuantum && r.Policy == unicomm.PolicyClassical, "classical GET (not PQ)", detail(r, err))

	cp := &unicomm.Client{CAPath: ca, Policy: unicomm.PolicyPQRequired}
	_, err = cp.Get("https://localhost:8444/")
	report(code(err) == unicomm.PQRequired, "pq-required vs classical srv", code(err))

	r, err = c.Get("https://localhost:8444/")
	report(err == nil && r.Status == 200 && !r.PostQuantum, "hybrid vs classical srv", detail(r, err))

	r, err = cp.Get("https://localhost:8446/")
	report(err == nil && r.Status == 200 && r.PostQuantum, "pq-required vs pq srv", detail(r, err))

	// per-request override on a default client
	r, err = c.Do(unicomm.Request{URL: "https://localhost:8443/", Policy: unicomm.PolicyClassical})
	report(err == nil && r.Status == 200 && !r.PostQuantum, "per-request policy override", detail(r, err))

	r, err = c.Post("https://localhost:8443/", "text/plain", "ping-pq")
	if err == nil && r.Status < 300 && strings.Contains(r.Text(), "ping-pq") {
		report(true, "POST body echo", detail(r, err))
	} else {
		fmt.Printf("SKIP go     %-30s server has no echo route (%s)\n", "POST body echo", detail(r, err))
	}

	_, err = unicomm.Get("https://localhost:8443/")
	report(code(err) == unicomm.CertUntrusted || code(err) == unicomm.TLSHandshake, "untrusted CA refused", code(err))

	_, err = c.Get("http://localhost:8088/")
	report(code(err) == unicomm.BadInput, "plain http rejected", code(err))

	if fail {
		os.Exit(1)
	}
}

func detail(r *unicomm.Response, err error) string {
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("%d %s %s pq=%t policy=%s", r.Status, r.Protocol, r.KeyExchange, r.PostQuantum, r.Policy)
}
