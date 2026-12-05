package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	relay "github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/shopclient"
)

var payload = func() []byte {
	b := make([]byte, 1<<20)
	for i := range b {
		b[i] = byte('a' + i%26)
	}
	return b
}()

// benchHandler is the shop echo handler: GET /chat?size=N answers N bytes (fixed length); POST /api/send answers
// the byte count it read. It is deliberately trivial so the numbers are the relay's, not the handler's.
func benchHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			n, _ := io.Copy(io.Discard, r.Body)
			fmt.Fprintf(w, "%d", n)
			return
		}
		n, _ := strconv.Atoi(r.URL.Query().Get("size"))
		if n < 0 || n > len(payload) {
			n = len(payload)
		}
		w.Header().Set("Content-Length", strconv.Itoa(n))
		w.Write(payload[:n])
	})
}

var shopPrefix = "s"

func shopName(i int) string { return fmt.Sprintf("%s%05d", shopPrefix, i) }

// shopsMain is the child process: N real shop clients dialing the relay, plus a direct listener with the same
// handler (the baseline). It prints "READY <online>/<n> <seconds>" when connected, then runs until stdin closes.
func shopsMain(args []string) {
	fs := flag.NewFlagSet("shops", flag.ExitOnError)
	url := fs.String("url", "", "relay shop-leg URL (ws://host/v1/relay)")
	n := fs.Int("n", 1, "number of shops")
	key := fs.String("key", "bench-key", "app key")
	direct := fs.String("direct", "", "direct baseline listen address")
	ramp := fs.Int("ramp", 1000, "connections started per second")
	prefix := fs.String("prefix", "s", "shop name prefix (names are <prefix>NNNNN)")
	keysFile := fs.String("keys-file", "", "JSON {name: key} when every shop has its own key")
	fs.Parse(args)
	shopPrefix = *prefix
	var keys map[string]string
	if *keysFile != "" {
		b, err := os.ReadFile(*keysFile)
		if err == nil {
			err = json.Unmarshal(b, &keys)
		}
		if err != nil {
			fmt.Println("ERROR", err)
			os.Exit(1)
		}
	}
	h := benchHandler()
	if *direct != "" {
		l, err := net.Listen("tcp", *direct)
		if err != nil {
			fmt.Println("ERROR", err)
			os.Exit(1)
		}
		go (&http.Server{Handler: h}).Serve(l)
	}
	clients := make([]*relay.Client, *n)
	t0 := time.Now()
	for i := range clients {
		nm := shopName(i)
		k := *key
		if keys != nil {
			k = keys[nm]
		}
		clients[i] = relay.New(relay.Config{URL: *url, Name: nm, AppKey: func() string { return k }, Handler: h,
			MaxBackoff: 2 * time.Second})
		clients[i].Start(context.Background())
		if (i+1)%(*ramp/20+1) == 0 {
			time.Sleep(50 * time.Millisecond)
		}
	}
	deadline := time.Now().Add(60*time.Second + time.Duration(*n/50)*time.Second)
	online := 0
	for time.Now().Before(deadline) {
		online = 0
		for _, c := range clients {
			if c.Status().State == relay.Online {
				online++
			}
		}
		if online == *n {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if online < *n {
		for _, c := range clients {
			if s := c.Status(); s.State != relay.Online {
				fmt.Fprintf(os.Stderr, "shop not online: state %s: %s\n", s.State, s.LastErr)
				break
			}
		}
	}
	fmt.Printf("READY %d/%d %.3f\n", online, *n, time.Since(t0).Seconds())
	done := make(chan struct{})
	go func() { io.Copy(io.Discard, bufio.NewReader(os.Stdin)); close(done) }()
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGTERM, syscall.SIGINT)
	select {
	case <-done:
	case <-sig:
	}
	os.Exit(0)
}
