package main

import (
	"bufio"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// scrapeAdded reads a Prometheus histogram whose name contains "added_latency" and returns bucket upper bounds
// for p50, p99 and p99.9 (histogram resolution, not exact values).
func scrapeAdded(url string) string {
	cl := &http.Client{Timeout: 5 * time.Second}
	res, err := cl.Get(url)
	if err != nil {
		return ""
	}
	defer res.Body.Close()
	type bk struct {
		le  float64
		cum float64
	}
	var bs []bk
	sc := bufio.NewScanner(res.Body)
	for sc.Scan() {
		l := sc.Text()
		if !strings.Contains(l, "added_latency") || !strings.Contains(l, "_bucket{") {
			continue
		}
		i := strings.Index(l, "le=\"")
		j := strings.Index(l[i+4:], "\"")
		if i < 0 || j < 0 {
			continue
		}
		les := l[i+4 : i+4+j]
		v, _ := strconv.ParseFloat(strings.TrimSpace(l[strings.LastIndex(l, " "):]), 64)
		le := 1e18
		if les != "+Inf" {
			le, _ = strconv.ParseFloat(les, 64)
		}
		bs = append(bs, bk{le, v})
	}
	if len(bs) == 0 || bs[len(bs)-1].cum == 0 {
		return ""
	}
	total := bs[len(bs)-1].cum
	q := func(p float64) string {
		for _, b := range bs {
			if b.cum >= p*total {
				if b.le >= 1e17 {
					return ">" + fd(time.Duration(bs[len(bs)-2].le*1e9))
				}
				return "≤" + fd(time.Duration(b.le*1e9))
			}
		}
		return "-"
	}
	return fmt.Sprintf("%s / %s / %s (n=%.0f)", q(.5), q(.99), q(.999), total)
}
