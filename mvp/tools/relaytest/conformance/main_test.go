// Package conformance drives a relay binary (the Rust unicomm-relay via RELAY_BIN, or the Go reference relay when
// RELAY_BIN is unset) with the REAL shop client (internal/shopclient) and a raw yamux shop, against RELAY-CONTRACT.md.
//
//	RELAY_BIN=/path/to/unicomm-relay go test ./conformance -v          # the Rust relay
//	go test ./conformance -v                                           # the Go reference relay (proves the suite)
//	go test -short ./conformance                                       # skips the 15 s / 35 s / 50 s cases
//
// Env: RELAY_WAIT=<duration> polls for RELAY_BIN to appear (relay-core builds it in another worktree);
// RELAY_SHOP_LISTEN_FLAG (default --listen) names the flag for the shop-leg address; RELAY_EXTRA_ARGS adds flags.
package conformance

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

var (
	relayBin  string // the binary under test
	relayName string
)

func TestMain(m *testing.M) {
	code := func() int {
		if p := os.Getenv("RELAY_BIN"); p != "" {
			wait, _ := time.ParseDuration(os.Getenv("RELAY_WAIT"))
			deadline := time.Now().Add(wait)
			for {
				if st, err := os.Stat(p); err == nil && !st.IsDir() {
					break
				}
				if time.Now().After(deadline) {
					fmt.Fprintf(os.Stderr, "RELAY_BIN %s does not exist (RELAY_WAIT=%s)\n", p, wait)
					return 2
				}
				time.Sleep(time.Second)
			}
			relayBin, relayName = p, "unicomm-relay (RELAY_BIN)"
		} else {
			dir, err := os.MkdirTemp("", "refrelay")
			if err != nil {
				fmt.Fprintln(os.Stderr, err)
				return 2
			}
			defer os.RemoveAll(dir)
			out := filepath.Join(dir, "refrelay")
			cmd := exec.Command("go", "build", "-o", out, "./cmd/refrelay")
			cmd.Dir = ".."
			cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
			if b, err := cmd.CombinedOutput(); err != nil {
				fmt.Fprintf(os.Stderr, "build refrelay: %v\n%s", err, b)
				return 2
			}
			relayBin, relayName = out, "refrelay (Go reference)"
		}
		fmt.Fprintf(os.Stderr, "relay under test: %s [%s]\n", relayName, relayBin)
		return m.Run()
	}()
	os.Exit(code)
}
