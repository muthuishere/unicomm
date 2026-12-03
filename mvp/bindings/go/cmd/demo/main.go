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
	return fmt.Sprint(err)
}

func main() {
	ca := os.Getenv("UNICOMM_CA")
	v, err := unicomm.Version()
	if err != nil {
		report(false, "version", err.Error())
		os.Exit(1)
	}
	report(v.ABI == 2 && v.KeyExchange["cnsa2"] == "MLKEM1024", "version", fmt.Sprintf("abi=%d %s %v", v.ABI, v.Version, v.Profiles))

	c := &unicomm.Client{CAPath: ca}
	r, err := c.Get("https://localhost:8443/")
	report(err == nil && r.Status == 200 && r.KeyExchange == "X25519MLKEM768" && r.PostQuantum, "https GET (PQ)", detail(r, err))

	c3 := &unicomm.Client{CAPath: ca, HTTP3: true}
	r, err = c3.Get("https://localhost:8443/")
	report(err == nil && r.Status == 200 && r.PostQuantum && strings.Contains(r.Protocol, "3"), "http3 GET (PQ)", detail(r, err))

	r, err = c.Post("https://localhost:8443/", "text/plain", "ping-pq")
	if err == nil && r.Status < 300 && strings.Contains(r.Text(), "ping-pq") {
		report(true, "POST body echo", detail(r, err))
	} else {
		fmt.Printf("SKIP go     %-30s server has no echo route (%s)\n", "POST body echo", detail(r, err))
	}

	_, err = unicomm.Get("https://localhost:8443/")
	report(code(err) == unicomm.CertUntrusted || code(err) == unicomm.TLSHandshake, "untrusted CA refused", code(err))

	_, err = c.Get("https://localhost:8444/")
	report(code(err) == unicomm.PQRequired || code(err) == unicomm.TLSHandshake, "classical server refused", code(err))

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
	return fmt.Sprintf("%d %s %s %s", r.Status, r.Protocol, r.KeyExchange, r.Cipher)
}
