package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/muthuishere/unicomm/mvp/tools/relaytest/internal/harness"
)

// instance is one running relay (or service) ready for n shops.
type instance struct {
	ShopURL  string
	Metrics  string // GET url of the relay's own Prometheus text with a pre-shop added-latency histogram ("" = none)
	PID      int
	KeysFile string // "" = every shop uses the shared key bench-key
	Prefix   string
	Req      func(shop int, ip, method, path string, body io.Reader) *http.Request
	Stop     func()
}

type target struct {
	Label string
	Short string
	bin   string
	start func(n int) (*instance, error)
	only  []int // run only at these shop counts (nil: all)
}

// benchTB lets the harness (written for tests) start relay processes from a plain program.
type benchTB struct {
	testing.TB
	cleanups []func()
}

func (b *benchTB) Helper()                   {}
func (b *benchTB) Logf(string, ...any)       {}
func (b *benchTB) Fatalf(f string, a ...any) { panic(fmt.Sprintf(f, a...)) }
func (b *benchTB) Cleanup(f func())          { b.cleanups = append(b.cleanups, f) }
func (b *benchTB) close() {
	for i := len(b.cleanups) - 1; i >= 0; i-- {
		b.cleanups[i]()
	}
}

func startRelayProc(bin string, selfMetrics bool) func(n int) (*instance, error) {
	return func(n int) (inst *instance, err error) {
		tb := &benchTB{}
		defer func() {
			if r := recover(); r != nil {
				tb.close()
				inst, err = nil, fmt.Errorf("%v", r)
			}
		}()
		keys := make(map[string]string, n)
		for i := range n {
			keys[shopName(i)] = "bench-key"
		}
		dir, derr := os.MkdirTemp("", "relaybench")
		if derr != nil {
			return nil, derr
		}
		tb.Cleanup(func() { os.RemoveAll(dir) })
		kf := harness.WriteKeys(dir, keys)
		r := harness.StartRelay(tb, bin, harness.RelayOpts{KeysFile: kf})
		metrics := ""
		if selfMetrics {
			metrics = r.FwdURL() + "/metrics"
		}
		return &instance{ShopURL: r.ShopURL(), Metrics: metrics, PID: r.PID(), KeysFile: "", Prefix: "s", Stop: tb.close,
			Req: func(shop int, ip, method, path string, body io.Reader) *http.Request {
				req, _ := http.NewRequest(method, r.FwdURL()+path, body)
				req.Header.Set("X-Relay-Name", shopName(shop))
				req.Header.Set("CF-Connecting-IP", ip)
				return req
			}}, nil
	}
}

type scaleResult struct {
	Target                  *target
	Shops                   int
	Err                     string
	ConnectSecs             float64
	Online                  int
	RSS0, RSSIdle, RSSAfter int // relay RSS, KiB
	ShopsRSS                int
	Direct, Via             *sample
	UDirect, UVia           *sample // unloaded: one visitor, one request at a time
	SelfReported            string  // the relay's own added-latency histogram (pre-shop leg), when it has one
	TDirect, TVia           *sample
	BigDirect, BigVia       *sample
	CPUPerReq               time.Duration
	Rate                    float64
}

func rssKB(pid int) int {
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(out)))
	return n
}

// cpuSeconds parses ps cputime ("1:02.34" or "1:02:03.45" ...).
func cpuSeconds(pid int) float64 {
	out, err := exec.Command("ps", "-o", "cputime=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		return 0
	}
	var sec float64
	for _, p := range strings.Split(strings.TrimSpace(string(out)), ":") {
		v, _ := strconv.ParseFloat(p, 64)
		sec = sec*60 + v
	}
	return sec
}

type shopsProc struct {
	cmd   *exec.Cmd
	stdin io.WriteCloser
}

func spawnShops(inst *instance, n int, direct string) (*shopsProc, int, float64, error) {
	self, _ := os.Executable()
	args := []string{"shops", "-url", inst.ShopURL, "-n", strconv.Itoa(n), "-direct", direct, "-prefix", inst.Prefix}
	if inst.KeysFile != "" {
		args = append(args, "-keys-file", inst.KeysFile)
	}
	cmd := exec.Command(self, args...)
	cmd.Stderr = os.Stderr
	in, _ := cmd.StdinPipe()
	out, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		return nil, 0, 0, err
	}
	sp := &shopsProc{cmd: cmd, stdin: in}
	sc := bufio.NewScanner(out)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "READY ") {
			var online, total int
			var secs float64
			fmt.Sscanf(line, "READY %d/%d %f", &online, &total, &secs)
			go io.Copy(io.Discard, out)
			return sp, online, secs, nil
		}
		if strings.HasPrefix(line, "ERROR") {
			sp.stop()
			return nil, 0, 0, fmt.Errorf("shops: %s", line)
		}
	}
	sp.stop()
	return nil, 0, 0, fmt.Errorf("shops process ended before READY")
}

func (s *shopsProc) stop() {
	s.stdin.Close()
	done := make(chan struct{})
	go func() { s.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		s.cmd.Process.Kill()
		<-done
	}
}

func runScale(t *target, n int, cfg config) (*scaleResult, error) {
	inst, err := t.start(n)
	if err != nil {
		return nil, err
	}
	defer inst.Stop()
	res := &scaleResult{Target: t, Shops: n, Rate: cfg.rate}
	res.RSS0 = rssKB(inst.PID)
	direct := harness.FreeAddr()
	sp, online, secs, err := spawnShops(inst, n, direct)
	if err != nil {
		return nil, err
	}
	defer sp.stop()
	res.Online, res.ConnectSecs = online, secs
	if online < n {
		fmt.Fprintf(os.Stderr, "warning: only %d/%d shops online\n", online, n)
	}
	time.Sleep(3 * time.Second)
	res.RSSIdle = rssKB(inst.PID)
	if online < n {
		res.RSSAfter = res.RSSIdle
		res.ShopsRSS = rssKB(sp.cmd.Process.Pid)
		res.Err = fmt.Sprintf("stalled: only %d of %d shops online after %.0fs, no load run (connect time %.0fs)", online, n, secs, secs)
		return res, nil
	}
	res.ShopsRSS = rssKB(sp.cmd.Process.Pid)

	cl := visitorClient(cfg.workers)
	defer cl.CloseIdleConnections()
	path := "/chat?size=" + strconv.Itoa(cfg.respSize)
	pick := func() int { return rand.IntN(max(online, 1)) }
	via := func(p string) func() *http.Request {
		return func() *http.Request { return inst.Req(pick(), ipFor(), "GET", p, nil) }
	}
	dir := func(p string) func() *http.Request {
		return func() *http.Request {
			req, _ := http.NewRequest("GET", "http://"+direct+p, nil)
			req.Header.Set("X-Relay-Name", shopName(0))
			req.Header.Set("CF-Connecting-IP", ipFor())
			return req
		}
	}
	// warm up both paths (connections, caches), results discarded
	openLoop(cl, cfg.rate, cfg.workers, 2*time.Second, via(path))
	openLoop(cl, cfg.rate, cfg.workers, 2*time.Second, dir(path))
	// unloaded first, on a quiet machine: one visitor, one request in flight, paths interleaved
	fmt.Fprintf(os.Stderr, "  unloaded (1 visitor), %d x %d requests per path\n", 3, cfg.seqN)
	sequential(cl, 2000, via(path))
	sequential(cl, 2000, dir(path))
	for range 3 {
		res.UDirect = merge(res.UDirect, sequential(cl, cfg.seqN, dir(path)))
		res.UVia = merge(res.UVia, sequential(cl, cfg.seqN, via(path)))
	}
	for round := range 2 {
		fmt.Fprintf(os.Stderr, "  latency round %d: direct, then via relay @ %.0f rps\n", round+1, cfg.rate)
		res.Direct = merge(res.Direct, openLoop(cl, cfg.rate, cfg.workers, cfg.round, dir(path)))
		res.Via = merge(res.Via, openLoop(cl, cfg.rate, cfg.workers, cfg.round, via(path)))
	}
	if n >= cfg.tputAt && n < cfg.tputAt*5 {
		fmt.Fprintf(os.Stderr, "  throughput, closed loop, %d visitors\n", cfg.workers)
		res.TDirect = closedLoop(cl, cfg.workers, cfg.tputDur, dir(path))
		cpu0 := cpuSeconds(inst.PID)
		res.TVia = closedLoop(cl, cfg.workers, cfg.tputDur, via(path))
		if res.TVia.N > 0 {
			res.CPUPerReq = time.Duration((cpuSeconds(inst.PID) - cpu0) / float64(res.TVia.N+res.TVia.Non200) * 1e9)
		}
		big := "/chat?size=" + strconv.Itoa(1<<20)
		res.BigDirect = closedLoop(cl, 32, cfg.tputDur, dir(big))
		res.BigVia = closedLoop(cl, 32, cfg.tputDur, via(big))
	}
	res.RSSAfter = rssKB(inst.PID)
	if inst.Metrics != "" {
		res.SelfReported = scrapeAdded(inst.Metrics)
	}
	return res, nil
}

func ipFor() string {
	i := rand.IntN(40000)
	return fmt.Sprintf("10.%d.%d.%d", 1+(i>>16)&254, (i>>8)&255, 1+i%250)
}

// ---- report ----

func fd(d time.Duration) string {
	switch {
	case d == 0:
		return "-"
	case d < time.Millisecond:
		return fmt.Sprintf("%dµs", d.Microseconds())
	case d < 100*time.Millisecond:
		return fmt.Sprintf("%.2fms", float64(d)/1e6)
	default:
		return fmt.Sprintf("%.0fms", float64(d)/1e6)
	}
}

func delta(a, b time.Duration) string {
	d := a - b
	if d < 0 {
		return "<0 (noise)"
	}
	return "+" + fd(d)
}

func mb(x int) string { return fmt.Sprintf("%.0f MiB", float64(x)/1024) }

func errs(s *sample) string {
	if s == nil {
		return "-"
	}
	if s.Errs+s.Non200 == 0 {
		return "0"
	}
	return fmt.Sprintf("%d err, %d non-200 %v", s.Errs, s.Non200, s.Codes)
}

func report(rs []*scaleResult, cfg config, targets []*target, loadNote string) string {
	var b strings.Builder
	w := func(f string, a ...any) { fmt.Fprintf(&b, f+"\n", a...) }
	w("# Relay benchmark results")
	w("")
	w("Generated by `relaybench` (`task relay-bench`, source `mvp/tools/relaytest/cmd/relaybench`) on %s.", time.Now().Format("2006-01-02 15:04 MST"))
	w("")
	w("- Machine: %s (%s)", machine(), loadNote)
	w("- Everything runs on this one host over loopback (relay, shop clients, visitor load generator): absolute numbers are a lower bound for a dedicated relay host, and the three processes compete for the same cores. The comparison between relays on the same run is the useful part.")
	w("- Shops: N REAL shop clients (`internal/shopclient`, the client the shops ship) in one child process, each with its own websocket + yamux session. Visitors: `%d` concurrent keep-alive HTTP/1.1 connections to the relay forward leg, one request per yamux stream, `GET /chat?size=%d`, a random shop and a random visitor address per request (so the 300/min per-address and 3000/min per-shop limits stay out of the way).", cfg.workers, cfg.respSize)
	w("- Relay-added latency is measured two ways, always as the same handler served directly versus through the relay: (1) unloaded, one visitor with one request in flight, 3 rounds of %d requests per path interleaved (the clean number); (2) under load, open loop at %.0f req/s with latency taken from the scheduled send time so a stalled path is charged for its queueing (%s rounds x 2 per path, interleaved, 2 s warm-up discarded). In both, percentiles of the two paths are subtracted; they are not per-request differences.", cfg.seqN, cfg.rate, cfg.round)
	w("- RSS is `ps -o rss` of the relay process only. \"Relay RSS after load\" is a high-water figure after everything that ran at that scale: at the throughput scale (%d shops) it includes the 256-visitor closed-loop run and the 1 MiB payload run, at the other scales only the latency runs, so it is not comparable across scales. CPU is the relay's cputime delta over the 1 KiB throughput run divided by requests.", cfg.tputAt)
	w("")
	w("## Relay-added latency, unloaded (1 visitor, 1 request in flight, %s response)", fmtBytes(cfg.respSize))
	w("")
	w("The cleanest measure of what one more hop costs: nothing queues and nothing competes, the two paths are interleaved (3 rounds of %d requests per path) so machine drift hits both alike. Added = percentile via relay minus the same percentile direct (distributions, not per-request differences); a negative difference is shown as noise.", cfg.seqN)
	w("")
	w("| Relay | Shops | Direct p50 / p99 / p99.9 | Via relay p50 / p99 / p99.9 | **Added** p50 / p99 / p99.9 | Samples per path | Errors direct / via |")
	w("|---|---:|---|---|---|---:|---|")
	for _, r := range rs {
		if r.Err != "" || r.UVia == nil {
			if r.Err != "" {
				w("| %s | %d | failed: %s | | | | |", r.Target.Label, r.Shops, r.Err)
			}
			continue
		}
		d, v := r.UDirect, r.UVia
		w("| %s | %d | %s / %s / %s | %s / %s / %s | **%s / %s / %s** | %d | %s / %s |", r.Target.Label, r.Shops,
			fd(d.pct(.5)), fd(d.pct(.99)), fd(d.pct(.999)), fd(v.pct(.5)), fd(v.pct(.99)), fd(v.pct(.999)),
			delta(v.pct(.5), d.pct(.5)), delta(v.pct(.99), d.pct(.99)), delta(v.pct(.999), d.pct(.999)), v.N, errs(d), errs(v))
	}
	w("")
	w("## Relay-added latency under load (%.0f req/s offered, %d visitors, %s response)", cfg.rate, cfg.workers, fmtBytes(cfg.respSize))
	w("")
	w("Open loop, so queueing is charged. Treat the tail columns with care: at this rate the load generator, the shop clients and the relay share one machine, and the DIRECT path's own p99.9 is several milliseconds from scheduler and GC jitter, which is larger than any relay hop. A tail difference that is negative or smaller than that jitter is noise, not a result; p50 is the stable number here.")
	w("")
	w("| Relay | Shops | Direct p50 / p99 / p99.9 | Via relay p50 / p99 / p99.9 | **Added** p50 / p99 / p99.9 | Samples via | Errors direct / via |")
	w("|---|---:|---|---|---|---:|---|")
	for _, r := range rs {
		if r.Err != "" || r.Via == nil {
			continue
		}
		d, v := r.Direct, r.Via
		w("| %s | %d | %s / %s / %s | %s / %s / %s | **%s / %s / %s** | %d | %s / %s |", r.Target.Label, r.Shops,
			fd(d.pct(.5)), fd(d.pct(.99)), fd(d.pct(.999)), fd(v.pct(.5)), fd(v.pct(.99)), fd(v.pct(.999)),
			delta(v.pct(.5), d.pct(.5)), delta(v.pct(.99), d.pct(.99)), delta(v.pct(.999), d.pct(.999)), v.N, errs(d), errs(v))
	}
	w("")
	haveSelf := false
	for _, r := range rs {
		if r.SelfReported != "" {
			haveSelf = true
		}
	}
	if haveSelf {
		w("## Relay's own added-latency histogram (pre-shop leg)")
		w("")
		w("What the Rust relay reports about itself (`unicomm_relay_added_latency_seconds`: lookup, limits, stream open, rewrite and write, up to the moment the shop can see the request; the response leg is not included). Bucket upper bounds, over every request the relay served in that run (warm-up and load included).")
		w("")
		w("| Relay | Shops | p50 / p99 / p99.9 |")
		w("|---|---:|---|")
		for _, r := range rs {
			if r.SelfReported != "" {
				w("| %s | %d | %s |", r.Target.Label, r.Shops, r.SelfReported)
			}
		}
		w("")
	}
	w("## Idle shop sessions: connect time and memory")
	w("")
	w("| Relay | Shops | Online | Connect time | Relay RSS empty | Relay RSS with N idle shops | Per shop | Relay RSS after load | Shop clients process RSS |")
	w("|---|---:|---:|---:|---:|---:|---:|---:|---:|")
	for _, r := range rs {
		if r.Online == 0 && r.Err != "" {
			continue
		}
		per := "-"
		if r.Shops > 0 && r.RSSIdle > r.RSS0 {
			per = fmt.Sprintf("%.1f KiB", float64(r.RSSIdle-r.RSS0)/float64(r.Shops))
		}
		w("| %s | %d | %d | %.1fs | %s | %s | %s | %s | %s |", r.Target.Label, r.Shops, r.Online, r.ConnectSecs, mb(r.RSS0), mb(r.RSSIdle), per, mb(r.RSSAfter), mb(r.ShopsRSS))
	}
	w("")
	w("## Throughput (closed loop)")
	w("")
	w("| Relay | Shops | Payload | Visitors | Direct req/s | Via relay req/s | Via / direct | Via MiB/s | Relay CPU per request | Errors via |")
	w("|---|---:|---|---:|---:|---:|---:|---:|---|---|")
	for _, r := range rs {
		if r.Err != "" || r.TVia == nil {
			continue
		}
		row := func(label string, d, v *sample, vis int, cpu string) {
			w("| %s | %d | %s | %d | %.0f | %.0f | %.0f%% | %.1f | %s | %s |", r.Target.Label, r.Shops, label, vis, d.rps(), v.rps(),
				100*v.rps()/max(d.rps(), 1), float64(v.Bytes)/v.Dur.Seconds()/(1<<20), cpu, errs(v))
		}
		row(fmtBytes(cfg.respSize), r.TDirect, r.TVia, cfg.workers, fmt.Sprintf("%dµs", r.CPUPerReq.Microseconds()))
		row("1 MiB", r.BigDirect, r.BigVia, 32, "-")
	}
	w("")
	if cfg.lsRev != "" {
		w("## Findings and notes")
		w("")
		w("**Go linkservice, connecting many shops at once.** Built from the read-only source at `%s`; Postgres 17 in a throwaway container, links seeded by SQL, `LINKS_TURNSTILE=off`, loopback trusted for `CF-Connecting-IP`. The service is a moving target (its relay code changed while this tool was being written); numbers describe that revision only.", cfg.lsRev)
		w("")
		w("- With the library-default Postgres pool (pgxpool default max(4, NumCPU), 18 here), 100 shops connecting within about two seconds left only 51 online, the rest stuck in the websocket handshake (reproduced in every run, always 51 of 100; one earlier run was left 8 minutes with no recovery). A goroutine dump of the stuck service showed 0%% CPU, 18 idle Postgres connections held, 24 goroutines waiting in `pgxpool.Acquire` at `api/offline.go:443` (`drain`) and 15 in `Store.Queued` (`store/offline.go:94`). Reading the code: `drain` acquires a pool connection for its advisory lock and, while holding it, calls `Store.Queued`, which needs a second pool connection (background context, no timeout); a drain is started on every shop connect. When as many drains run at once as the pool has connections, none can proceed. The bench therefore runs the main linkservice rows with `pool_max_conns=200` and Postgres `max_connections=1000`; the default-pool row above is the evidence.")
		w("- With the larger pool the outcome at 10,000 shops depends on the revision: an earlier run, before the linkservice source changed, connected only 7,943 of 10,000 in 283 s (not diagnosed); the 10,000-shop row above is the run on the revision named here.")
		w("- By reading `drainLoop`: every connected shop runs `HasQueued` against Postgres every 30 s (`DrainEvery`), about 333 queries/s of idle load at 10,000 shops. Not measured here.")
		w("- The linkservice also does a Postgres lookup per visitor request (`LinkByName`), part of its relay path by design, so its rows are not a pure data-plane comparison. The Go reference relay row is the like-for-like Go data plane (same ReverseProxy-over-yamux forwarding, no database).")
		w("")
	}
	return b.String()
}

func fmtBytes(n int) string {
	if n >= 1<<20 {
		return fmt.Sprintf("%d MiB", n>>20)
	}
	if n >= 1024 {
		return fmt.Sprintf("%d KiB", n>>10)
	}
	return fmt.Sprintf("%d B", n)
}

var _ = json.Marshal
var _ = filepath.Join
