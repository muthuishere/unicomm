// shop: a tiny "web shop" that sits behind NAT and dials OUT to a UniComm relay.
//
// Nothing here listens on a port. mvp/relay/goclient opens one wss connection to the relay, and visitors'
// requests come back down that connection. The program is pure Go (CGO_ENABLED=0), so the same source
// cross-compiles to android/arm64.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/muthuishere/unicomm/mvp/relay/goclient"
)

const page = `<!doctype html><meta charset=utf-8><title>demo shop</title>
<h1>demo shop</h1><p>Served from behind NAT through a UniComm relay.</p>
<ul id=m></ul><form onsubmit="send(event)"><input id=t autofocus placeholder="say hi to the shop"><button>send</button></form>
<script>
async function load(){const r=await fetch('/api/messages');const j=await r.json();m.innerHTML=j.map(x=>'<li>'+x.At+' '+x.Text.replace(/</g,'&lt;')+'</li>').join('')}
async function send(e){e.preventDefault();await fetch('/api/send',{method:'POST',body:JSON.stringify({text:t.value})});t.value='';load()}
load();setInterval(load,3000)
</script>`

type msg struct{ At, Text string }

func main() {
	url := flag.String("relay", "wss://127.0.0.1:8443/v1/relay", "relay shop-leg URL")
	name := flag.String("name", "demo-shop", "link name the shop claims")
	keyEnv := flag.String("key-env", "SHOP_APP_KEY", "environment variable holding the app key")
	ca := flag.String("ca", "", "CA PEM for the relay certificate (the dev relay creates one)")
	policy := flag.String("policy", "hybrid", "TLS policy: hybrid or pq-required")
	flag.Parse()

	var mu sync.Mutex
	msgs := []msg{{time.Now().Format("15:04:05"), "welcome, the shop is open"}}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		fmt.Fprint(w, page)
	})
	mux.HandleFunc("/api/messages", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		json.NewEncoder(w).Encode(msgs)
	})
	mux.HandleFunc("/api/send", func(w http.ResponseWriter, r *http.Request) {
		var in struct{ Text string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil || in.Text == "" {
			http.Error(w, "bad message", 400)
			return
		}
		mu.Lock()
		msgs = append(msgs, msg{time.Now().Format("15:04:05"), in.Text})
		mu.Unlock()
		w.WriteHeader(204)
	})
	// The relay only forwards the public chat routes (mvp/src/relay/allow.rs), so a visitor never reaches this one.
	mux.HandleFunc("/api/time", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]string{"time": time.Now().UTC().Format(time.RFC3339)})
	})

	cfg := goclient.Config{
		URL: *url, Name: *name, Policy: goclient.Policy(*policy), Handler: mux,
		AppKey: func() string { return os.Getenv(*keyEnv) },
		OnConnect: func(kx string, pq bool) {
			fmt.Printf("shop: connected to relay, keyExchange=%s postQuantum=%t\n", kx, pq)
		},
		OnState: func(s string, err error) {
			if err != nil {
				fmt.Printf("shop: %s (%v)\n", s, err)
				return
			}
			fmt.Printf("shop: %s\n", s)
		},
	}
	if *ca != "" {
		pem, err := os.ReadFile(*ca)
		pool := x509.NewCertPool()
		if err != nil || !pool.AppendCertsFromPEM(pem) {
			fmt.Fprintln(os.Stderr, "shop: cannot read CA", *ca)
			os.Exit(2)
		}
		cfg.TLS = &tls.Config{RootCAs: pool}
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := goclient.Run(ctx, cfg); err != nil {
		fmt.Fprintln(os.Stderr, "shop:", err)
		os.Exit(1)
	}
}
