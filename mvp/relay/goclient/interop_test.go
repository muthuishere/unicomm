package goclient

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"testing"
	"time"
)

// RELAY_BIN=path/to/unicomm-relay RELAY_KEYS=keys.json({"shop":"k1"}) go test -run RustRelay
func TestRustRelay(t *testing.T) {
	bin, keys := os.Getenv("RELAY_BIN"), os.Getenv("RELAY_KEYS")
	if bin == "" || keys == "" {
		t.Skip("RELAY_BIN/RELAY_KEYS not set")
	}
	cmd := exec.Command(bin, "--plain", "--listen", "127.0.0.1:0", "--forward-listen", "127.0.0.1:0", "--keys-file", keys)
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	var ready struct{ Event, Shop, Forward string }
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		if json.Unmarshal(sc.Bytes(), &ready) == nil && ready.Event == "ready" {
			break
		}
	}
	go io.Copy(io.Discard, out)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	on := make(chan struct{}, 1)
	go Run(ctx, Config{URL: "ws://" + ready.Shop + "/v1/relay", Name: "shop", AppKey: func() string { return "k1" },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "from-android-client ", r.URL.Path) }),
		OnState: func(s string, _ error) {
			if s == "online" {
				select {
				case on <- struct{}{}:
				default:
				}
			}
		}})
	select {
	case <-on:
	case <-time.After(5 * time.Second):
		t.Fatal("never online")
	}
	req, _ := http.NewRequest("GET", "http://"+ready.Forward+"/chat", nil)
	req.Header.Set("X-Relay-Name", "shop")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != 200 || string(b) != "from-android-client /chat" {
		t.Fatalf("status %d body %q", res.StatusCode, b)
	}
}
