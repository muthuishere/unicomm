// demohelper: small pieces scripts/demo.sh needs that curl cannot do.
//
//	demohelper pki DIR ZONE                    test CA + certificate for ZONE and *.ZONE
//	demohelper app PORT                        a local app: /, /echo, /sse, WebSocket echo on /ws
//	demohelper ws URL CA RESOLVE_ADDR [N]      WebSocket echo client over the tunnel (URL wss://name.zone:port/ws)
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"time"

	"github.com/coder/websocket"
	"github.com/muthuishere/unicomm/mvp/tools/unitunnel/internal/goclient"
	"github.com/muthuishere/unicomm/mvp/tools/unitunnel/internal/pki"
)

func main() {
	if len(os.Args) < 3 {
		fmt.Fprintln(os.Stderr, "usage: demohelper pki|app|ws ...")
		os.Exit(2)
	}
	switch os.Args[1] {
	case "pki":
		if _, err := pki.Make(os.Args[2], os.Args[3]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "app":
		mux := http.NewServeMux()
		mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
			fmt.Fprintf(w, "hello from the local app on %s\nHost: %s\nX-Forwarded-For: %s\nX-Forwarded-Proto: %s\n", os.Args[2], r.Host, r.Header.Get("X-Forwarded-For"), r.Header.Get("X-Forwarded-Proto"))
		})
		mux.HandleFunc("/sse", func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			for i := 0; i < 4; i++ {
				fmt.Fprintf(w, "data: tick %d at %s\n\n", i, time.Now().Format("15:04:05.000"))
				w.(http.Flusher).Flush()
				time.Sleep(300 * time.Millisecond)
			}
		})
		mux.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
			c, err := websocket.Accept(w, r, nil)
			if err != nil {
				return
			}
			defer c.CloseNow()
			for {
				typ, b, err := c.Read(r.Context())
				if err != nil {
					return
				}
				if c.Write(r.Context(), typ, b) != nil {
					return
				}
			}
		})
		fmt.Fprintln(os.Stderr, "demo app on 127.0.0.1:"+os.Args[2])
		if err := http.ListenAndServe("127.0.0.1:"+os.Args[2], mux); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
	case "ws":
		url, ca, addr := os.Args[2], os.Args[3], os.Args[4]
		n := 5
		if len(os.Args) > 5 {
			n, _ = strconv.Atoi(os.Args[5])
		}
		pem, err := os.ReadFile(ca)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		tc, _ := goclient.TLSConfig(goclient.Hybrid)
		tc.RootCAs = pool
		hc := &http.Client{Transport: &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: false, TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}}}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		ws, _, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPClient: hc})
		if err != nil {
			fmt.Fprintln(os.Stderr, "dial:", err)
			os.Exit(1)
		}
		for i := 0; i < n; i++ {
			msg := fmt.Sprintf("hello %d", i)
			ws.Write(ctx, websocket.MessageText, []byte(msg))
			_, b, err := ws.Read(ctx)
			if err != nil {
				fmt.Fprintln(os.Stderr, "read:", err)
				os.Exit(1)
			}
			fmt.Printf("sent %q  got %q\n", msg, b)
		}
		ws.Close(websocket.StatusNormalClosure, "")
	default:
		os.Exit(2)
	}
}
