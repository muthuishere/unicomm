package main

import (
	"io"
	"net/http"
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

type sample struct {
	N      int // successful requests
	Errs   int // transport errors
	Non200 int
	Codes  map[int]int
	Bytes  int64
	Dur    time.Duration
	Lat    []time.Duration // sorted
}

func (s *sample) pct(p float64) time.Duration {
	if len(s.Lat) == 0 {
		return 0
	}
	i := int(float64(len(s.Lat))*p+0.999999) - 1
	if i < 0 {
		i = 0
	}
	if i >= len(s.Lat) {
		i = len(s.Lat) - 1
	}
	return s.Lat[i]
}

func (s *sample) rps() float64 { return float64(s.N) / s.Dur.Seconds() }

func merge(a, b *sample) *sample {
	if a == nil {
		return b
	}
	out := &sample{N: a.N + b.N, Errs: a.Errs + b.Errs, Non200: a.Non200 + b.Non200, Bytes: a.Bytes + b.Bytes,
		Dur: a.Dur + b.Dur, Codes: map[int]int{}}
	for k, v := range a.Codes {
		out.Codes[k] += v
	}
	for k, v := range b.Codes {
		out.Codes[k] += v
	}
	out.Lat = append(append([]time.Duration(nil), a.Lat...), b.Lat...)
	sort.Slice(out.Lat, func(i, j int) bool { return out.Lat[i] < out.Lat[j] })
	return out
}

type collector struct {
	mu sync.Mutex
	s  sample
}

func newCollector(capHint int) *collector {
	return &collector{s: sample{Codes: map[int]int{}, Lat: make([]time.Duration, 0, capHint)}}
}

func (c *collector) add(d time.Duration, code int, n int64, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	switch {
	case err != nil:
		c.s.Errs++
	case code != 200:
		c.s.Non200++
		c.s.Codes[code]++
	default:
		c.s.N++
		c.s.Bytes += n
		c.s.Lat = append(c.s.Lat, d)
	}
}

func (c *collector) done(dur time.Duration) *sample {
	sort.Slice(c.s.Lat, func(i, j int) bool { return c.s.Lat[i] < c.s.Lat[j] })
	c.s.Dur = dur
	return &c.s
}

func do(cl *http.Client, req *http.Request) (int, int64, error) {
	resp, err := cl.Do(req)
	if err != nil {
		return 0, 0, err
	}
	n, err := io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	return resp.StatusCode, n, err
}

// openLoop sends at a fixed rate; latency runs from the SCHEDULED send time, so a stalled path is charged for the
// queueing it causes (no coordinated omission).
func openLoop(cl *http.Client, rate float64, workers int, dur time.Duration, mk func() *http.Request) *sample {
	jobs := make(chan time.Time, 1<<16)
	col := newCollector(int(rate*dur.Seconds()) + 1024)
	var wg sync.WaitGroup
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for sched := range jobs {
				code, n, err := do(cl, mk())
				col.add(time.Since(sched), code, n, err)
			}
		}()
	}
	interval := time.Duration(float64(time.Second) / rate)
	start := time.Now()
	next, end := start, start.Add(dur)
	for next.Before(end) {
		now := time.Now()
		for !next.After(now) && next.Before(end) {
			jobs <- next
			next = next.Add(interval)
		}
		if sl := time.Until(next); sl > 0 {
			time.Sleep(min(sl, time.Millisecond))
		}
	}
	close(jobs)
	wg.Wait()
	return col.done(time.Since(start))
}

// closedLoop keeps workers busy for dur: throughput.
func closedLoop(cl *http.Client, workers int, dur time.Duration, mk func() *http.Request) *sample {
	col := newCollector(1 << 20)
	var stop atomic.Bool
	var wg sync.WaitGroup
	start := time.Now()
	for range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				t0 := time.Now()
				code, n, err := do(cl, mk())
				col.add(time.Since(t0), code, n, err)
			}
		}()
	}
	time.Sleep(dur)
	stop.Store(true)
	wg.Wait()
	return col.done(time.Since(start))
}

// sequential sends n requests one after another from one visitor (nothing queues, nothing competes): the cleanest view
// of what one more hop costs.
func sequential(cl *http.Client, n int, mk func() *http.Request) *sample {
	col := newCollector(n)
	start := time.Now()
	for range n {
		t0 := time.Now()
		code, b, err := do(cl, mk())
		col.add(time.Since(t0), code, b, err)
	}
	return col.done(time.Since(start))
}
