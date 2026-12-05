// relaybench: load and latency tool for a relay. N real shop clients (child process) dial the relay; M visitors
// drive it through the forward leg; the same handler is also served directly (baseline) so the relay-added latency is
// the difference of the two paths at the same rate. Reports p50/p99/p99.9, throughput, RSS and CPU per request.
package main

import (
	"flag"
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"time"
)

type config struct {
	scales   []int
	rate     float64
	workers  int
	round    time.Duration
	tputDur  time.Duration
	tputAt   int // the scale that also runs the throughput scenarios
	respSize int
	seqN     int
	lsRev    string // linkservice source revision, when it ran
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "shops" {
		shopsMain(os.Args[2:])
		return
	}
	var (
		out      = flag.String("out", "docs/relay-bench.md", "markdown results file")
		rustBin  = flag.String("relay-bin", os.Getenv("RELAY_BIN"), "the Rust unicomm-relay binary (RELAY_BIN); skipped when missing")
		noRef    = flag.Bool("no-ref", false, "skip the Go reference relay")
		lsDir    = flag.String("linkservice-dir", "", "the Go linkservice source dir to build and run locally (needs docker for Postgres)")
		scales   = flag.String("scales", "100,1000,10000", "shop counts")
		rate     = flag.Float64("rate", 2000, "visitor requests per second for the latency runs")
		workers  = flag.Int("visitors", 256, "concurrent visitors")
		round    = flag.Duration("round", 8*time.Second, "length of each latency round (2 rounds per path)")
		tput     = flag.Duration("tput", 8*time.Second, "length of each throughput run")
		tputAt   = flag.Int("tput-at", 1000, "shop count for the throughput runs")
		size     = flag.Int("size", 1024, "response bytes for the latency runs")
		seqN     = flag.Int("seq", 10000, "requests per round per path in the unloaded (1 visitor) scenario")
		waitRust = flag.Duration("wait-rust", 0, "poll this long for -relay-bin to appear")
	)
	flag.Parse()
	cfg := config{seqN: *seqN, rate: *rate, workers: *workers, round: *round, tputDur: *tput, tputAt: *tputAt, respSize: *size}
	for _, s := range strings.Split(*scales, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil {
			fatal("bad -scales: %v", err)
		}
		cfg.scales = append(cfg.scales, n)
	}
	var targets []*target
	if !*noRef {
		bin := buildRef()
		targets = append(targets, &target{Label: "Go reference relay (refrelay)", Short: "refrelay", start: startRelayProc(bin, false)})
	}
	if *rustBin != "" {
		deadline := time.Now().Add(*waitRust)
		for {
			if st, err := os.Stat(*rustBin); err == nil && !st.IsDir() {
				targets = append(targets, &target{Label: "Rust unicomm-relay", Short: "unicomm-relay", start: startRelayProc(*rustBin, true), bin: *rustBin})
				break
			}
			if time.Now().After(deadline) {
				fmt.Fprintf(os.Stderr, "note: %s not found; Rust relay skipped\n", *rustBin)
				break
			}
			time.Sleep(2 * time.Second)
		}
	}
	if *lsDir != "" {
		if out, err := exec.Command("git", "-C", *lsDir, "log", "-1", "--format=%h %s").Output(); err == nil {
			cfg.lsRev = strings.TrimSpace(string(out))
			if st, _ := exec.Command("git", "-C", *lsDir, "status", "--short", "--", ".").Output(); len(strings.TrimSpace(string(st))) > 0 {
				cfg.lsRev += " (working tree had uncommitted changes)"
			}
		}
		ls, err := newLinkservice(*lsDir)
		if err != nil {
			fmt.Fprintf(os.Stderr, "note: linkservice target skipped: %v\n", err)
		} else {
			defer ls.close()
			targets = append(targets,
				&target{Label: "Go linkservice relay path (real service + Postgres, pool 200)", Short: "linkservice", start: ls.startPool(200)},
				&target{Label: "Go linkservice, default DB pool (finding)", Short: "linkservice-default-pool", start: ls.startPool(0), only: []int{100}})
		}
	}
	if len(targets) == 0 {
		fatal("nothing to benchmark")
	}
	var results []*scaleResult
	load0 := loadAvg()
	for _, t := range targets {
		for _, n := range cfg.scales {
			if len(t.only) > 0 && !slices.Contains(t.only, n) {
				continue
			}
			fmt.Fprintf(os.Stderr, "\n=== %s, %d shops ===\n", t.Label, n)
			r, err := runScale(t, n, cfg)
			if err != nil {
				fmt.Fprintf(os.Stderr, "FAILED %s %d shops: %v\n", t.Short, n, err)
				results = append(results, &scaleResult{Target: t, Shops: n, Err: err.Error()})
				continue
			}
			results = append(results, r)
		}
	}
	md := report(results, cfg, targets, "load average before the run: "+load0+"; after: "+loadAvg())
	if err := os.MkdirAll(filepath.Dir(*out), 0o755); err != nil {
		fatal("%v", err)
	}
	if err := os.WriteFile(*out, []byte(md), 0o644); err != nil {
		fatal("%v", err)
	}
	fmt.Println(md)
	fmt.Fprintf(os.Stderr, "wrote %s\n", *out)
}

func fatal(f string, a ...any) {
	fmt.Fprintf(os.Stderr, f+"\n", a...)
	os.Exit(1)
}

func buildRef() string {
	dir, err := os.MkdirTemp("", "refrelay-bench")
	if err != nil {
		fatal("%v", err)
	}
	bin := filepath.Join(dir, "refrelay")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/refrelay")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if b, err := cmd.CombinedOutput(); err != nil {
		fatal("build refrelay (run from mvp/tools/relaytest): %v\n%s", err, b)
	}
	return bin
}

func visitorClient(workers int) *http.Client {
	return &http.Client{Transport: &http.Transport{MaxIdleConns: workers * 2, MaxIdleConnsPerHost: workers * 2,
		IdleConnTimeout: 2 * time.Minute, DisableCompression: true}}
}

func loadAvg() string {
	out, err := exec.Command("sysctl", "-n", "vm.loadavg").Output()
	if err != nil {
		return "n/a"
	}
	return strings.Trim(strings.TrimSpace(string(out)), "{} ")
}

func machine() string {
	cpu, _ := exec.Command("sysctl", "-n", "machdep.cpu.brand_string").Output()
	return fmt.Sprintf("%s, %d logical CPUs, %s/%s, %s", strings.TrimSpace(string(cpu)), runtime.NumCPU(), runtime.GOOS, runtime.GOARCH, runtime.Version())
}
