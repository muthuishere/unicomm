package harness

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/hashicorp/yamux"
)

// yamux frame types (hashicorp/yamux spec)
const (
	FrameData         = 0
	FrameWindowUpdate = 1
	FramePing         = 2
	FrameGoAway       = 3
)

// frameCounter parses the yamux frame headers of the byte stream read from the relay, without altering it.
type frameCounter struct {
	net.Conn
	mu     sync.Mutex
	hdr    [12]byte
	hn     int
	skip   uint32
	counts map[byte]int
	pingAt []time.Time
	goAway bool
	freeze bool // when set, Read blocks (the shop stops answering the relay's keepalive pings)
}

func (f *frameCounter) Read(p []byte) (int, error) {
	for {
		f.mu.Lock()
		fr := f.freeze
		f.mu.Unlock()
		if !fr {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	n, err := f.Conn.Read(p)
	f.feed(p[:n])
	return n, err
}

func (f *frameCounter) feed(b []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for len(b) > 0 {
		if f.skip > 0 {
			k := uint32(len(b))
			if k > f.skip {
				k = f.skip
			}
			f.skip -= k
			b = b[k:]
			continue
		}
		k := copy(f.hdr[f.hn:], b)
		f.hn += k
		b = b[k:]
		if f.hn < 12 {
			continue
		}
		f.hn = 0
		typ := f.hdr[1]
		length := binary.BigEndian.Uint32(f.hdr[8:12])
		f.counts[typ]++
		switch typ {
		case FrameData:
			f.skip = length
		case FramePing:
			f.pingAt = append(f.pingAt, time.Now())
		case FrameGoAway:
			f.goAway = true
		}
	}
}

// RawShopOpts tunes a RawShop.
type RawShopOpts struct {
	Subprotocols []string // default: ownshop-relay.v1
	Key          string
	Name         string
	KeepAlive    bool // our (shop) side keepalive pings; the relay's pings are counted either way
	Handler      http.Handler
}

// RawShop is a protocol-level shop: websocket + yamux SERVER, with a frame counter on what the relay sends.
type RawShop struct {
	Sess *yamux.Session
	WS   *websocket.Conn
	Resp *http.Response
	fc   *frameCounter
}

// DialRawShop dials url (ws://host/v1/relay) as a shop and serves o.Handler on the yamux session.
func DialRawShop(ctx context.Context, url string, o RawShopOpts) (*RawShop, error) {
	sub := o.Subprotocols
	if sub == nil {
		sub = []string{"ownshop-relay.v1"}
	}
	ws, res, err := websocket.Dial(ctx, url+"?name="+o.Name, &websocket.DialOptions{
		HTTPHeader:   http.Header{"Authorization": {"Bearer " + o.Key}},
		Subprotocols: sub,
	})
	if err != nil {
		return &RawShop{Resp: res}, err
	}
	ws.SetReadLimit(-1)
	nc := websocket.NetConn(context.Background(), ws, websocket.MessageBinary)
	fc := &frameCounter{Conn: nc, counts: map[byte]int{}}
	cfg := yamux.DefaultConfig()
	cfg.EnableKeepAlive = o.KeepAlive
	cfg.LogOutput = io.Discard
	sess, err := yamux.Server(fc, cfg)
	if err != nil {
		nc.Close()
		return nil, err
	}
	rs := &RawShop{Sess: sess, WS: ws, Resp: res, fc: fc}
	if o.Handler != nil {
		go http.Serve(sess, o.Handler)
	}
	return rs, nil
}

// Frames returns how many yamux frames of each type the relay sent.
func (r *RawShop) Frames() map[byte]int {
	r.fc.mu.Lock()
	defer r.fc.mu.Unlock()
	out := map[byte]int{}
	for k, v := range r.fc.counts {
		out[k] = v
	}
	return out
}

// PingTimes are the arrival times of the relay's keepalive pings.
func (r *RawShop) PingTimes() []time.Time {
	r.fc.mu.Lock()
	defer r.fc.mu.Unlock()
	return append([]time.Time(nil), r.fc.pingAt...)
}

// SawGoAway says whether the relay sent a yamux GoAway.
func (r *RawShop) SawGoAway() bool {
	r.fc.mu.Lock()
	defer r.fc.mu.Unlock()
	return r.fc.goAway
}

// Freeze stops reading from the relay (so keepalive pings go unanswered); Thaw resumes.
func (r *RawShop) Freeze() { r.fc.mu.Lock(); r.fc.freeze = true; r.fc.mu.Unlock() }
func (r *RawShop) Thaw()   { r.fc.mu.Lock(); r.fc.freeze = false; r.fc.mu.Unlock() }

func (r *RawShop) Close() {
	if r.Sess != nil {
		r.Sess.Close()
	}
}
