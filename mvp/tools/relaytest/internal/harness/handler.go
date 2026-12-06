// Package harness holds what the conformance suite and the bench share: a relay process manager, an auth stub,
// a raw yamux shop (protocol-level), and the shop-side test handler.
package harness

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
)

// Echo describes one request as the shop saw it.
type Echo struct {
	Method  string      `json:"method"`
	Path    string      `json:"path"`
	Query   string      `json:"query"`
	Host    string      `json:"host"`
	Header  http.Header `json:"header"`
	BodyLen int         `json:"body_len"`
	BodySum string      `json:"body_sha256"`
	Close   bool        `json:"close"`
}

// Shop is the test handler. Query knobs: sleep=<ms>, size=<bytes> (fixed length body), stream=<bytes> (chunked,
// no Content-Length), hold=1 (block until Release), status=<code>.
type Shop struct {
	Seen     atomic.Int64 // requests that reached the handler
	Active   atomic.Int64
	MaxSeen  atomic.Int64 // peak concurrent
	mu       sync.Mutex
	gate     chan struct{}
	LastBody atomic.Int64
}

func NewShop() *Shop { return &Shop{gate: make(chan struct{})} }

// Release unblocks every hold=1 request now and later ones too.
func (s *Shop) Release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.gate:
	default:
		close(s.gate)
	}
}

// Rearm makes hold=1 block again.
func (s *Shop) Rearm() {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.gate:
		s.gate = make(chan struct{})
	default:
	}
}

func (s *Shop) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.Seen.Add(1)
		n := s.Active.Add(1)
		for {
			m := s.MaxSeen.Load()
			if n <= m || s.MaxSeen.CompareAndSwap(m, n) {
				break
			}
		}
		defer s.Active.Add(-1)
		q := r.URL.Query()
		h := sha256.New()
		blen, _ := io.Copy(h, r.Body)
		s.LastBody.Store(blen)
		if v := q.Get("hold"); v != "" {
			s.mu.Lock()
			g := s.gate
			s.mu.Unlock()
			select {
			case <-g:
			case <-r.Context().Done():
				return
			}
		}
		if v, _ := strconv.Atoi(q.Get("sleep")); v > 0 {
			time.Sleep(time.Duration(v) * time.Millisecond)
		}
		if v, _ := strconv.Atoi(q.Get("status")); v > 0 {
			w.WriteHeader(v)
		}
		if v, _ := strconv.ParseInt(q.Get("size"), 10, 64); v > 0 {
			w.Header().Set("Content-Length", strconv.FormatInt(v, 10))
			writeN(w, v, false)
			return
		}
		if v, _ := strconv.ParseInt(q.Get("stream"), 10, 64); v > 0 {
			writeN(w, v, true)
			return
		}
		hd := r.Header.Clone()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(Echo{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Host: r.Host,
			Header: hd, BodyLen: int(blen), BodySum: hex.EncodeToString(h.Sum(nil)), Close: r.Close})
	})
}

var chunk = func() []byte {
	b := make([]byte, 32<<10)
	for i := range b {
		b[i] = byte('a' + i%26)
	}
	return b
}()

func writeN(w http.ResponseWriter, n int64, flush bool) {
	fl, _ := w.(http.Flusher)
	for n > 0 {
		k := int64(len(chunk))
		if n < k {
			k = n
		}
		if _, err := w.Write(chunk[:k]); err != nil {
			return
		}
		n -= k
		if flush && fl != nil {
			fl.Flush()
		}
	}
}
