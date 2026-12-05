package interop

// Minimal TLS 1.3 / 1.2 record + handshake helpers: enough to parse what a client offered, and to build
// ClientHello / ServerHello / HelloRetryRequest messages that no real library would ever send (downgrade attempts).

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"strings"
	"time"
)

// RFC 8446 s4.1.3: a ServerHello whose random equals this value is a HelloRetryRequest.
var hrrMagic = []byte{0xCF, 0x21, 0xAD, 0x74, 0xE5, 0x9A, 0x61, 0x11, 0xBE, 0x1D, 0x8C, 0x02, 0x1E, 0x65, 0xB8, 0x91, 0xC2, 0xA2, 0x11, 0x16, 0x7A, 0xBB, 0x8C, 0x5E, 0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C}

const (
	gX25519       = 0x001d
	gP256         = 0x0017
	gP384         = 0x0018
	gX25519MLKEM  = 0x11ec
	gMLKEM1024    = 0x0202
	gSecP256MLKEM = 0x11eb
	gSecP384MLKEM = 0x11ed
)

func groupName(g uint16) string {
	switch g {
	case gX25519:
		return "x25519"
	case gP256:
		return "secp256r1"
	case gP384:
		return "secp384r1"
	case 0x0019:
		return "secp521r1"
	case 0x001e:
		return "x448"
	case gX25519MLKEM:
		return "X25519MLKEM768"
	case gMLKEM1024:
		return "MLKEM1024"
	case gSecP256MLKEM:
		return "SecP256r1MLKEM768"
	case gSecP384MLKEM:
		return "SecP384r1MLKEM1024"
	case 0x0200:
		return "MLKEM512"
	case 0x0201:
		return "MLKEM768"
	}
	return fmt.Sprintf("0x%04x", g)
}

func versionName(v uint16) string {
	switch v {
	case 0x0304:
		return "TLS1.3"
	case 0x0303:
		return "TLS1.2"
	case 0x0302:
		return "TLS1.1"
	case 0x0301:
		return "TLS1.0"
	}
	return fmt.Sprintf("0x%04x", v)
}

func names(v []uint16, f func(uint16) string) string {
	var s []string
	for _, x := range v {
		s = append(s, f(x))
	}
	return "[" + strings.Join(s, ",") + "]"
}

func alertName(a byte) string {
	switch a {
	case 10:
		return "unexpected_message"
	case 40:
		return "handshake_failure"
	case 47:
		return "illegal_parameter"
	case 50:
		return "decode_error"
	case 70:
		return "protocol_version"
	case 71:
		return "insufficient_security"
	case 80:
		return "internal_error"
	case 109:
		return "missing_extension"
	}
	return fmt.Sprintf("alert(%d)", a)
}

type clientHello struct {
	SessionID                             []byte
	Suites, Groups, ShareGroups, Versions []uint16
}

// parseClientHello reads the first TLS record of b as a ClientHello.
func parseClientHello(b []byte) (ch clientHello, ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	if len(b) < 9 || b[0] != 22 || b[5] != 1 {
		return ch, false
	}
	p := b[9:] // after record header (5) and handshake header (4)
	p = p[2+32:]
	sl := int(p[0])
	ch.SessionID = append([]byte(nil), p[1:1+sl]...)
	p = p[1+sl:]
	cl := int(binary.BigEndian.Uint16(p))
	for i := 0; i < cl; i += 2 {
		ch.Suites = append(ch.Suites, binary.BigEndian.Uint16(p[2+i:]))
	}
	p = p[2+cl:]
	p = p[1+int(p[0]):]
	el := int(binary.BigEndian.Uint16(p))
	p = p[2 : 2+el]
	for len(p) >= 4 {
		typ, l := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
		data := p[4 : 4+l]
		p = p[4+l:]
		switch typ {
		case 0x000a:
			n := int(binary.BigEndian.Uint16(data))
			for i := 0; i < n; i += 2 {
				ch.Groups = append(ch.Groups, binary.BigEndian.Uint16(data[2+i:]))
			}
		case 0x002b:
			n := int(data[0])
			for i := 0; i < n; i += 2 {
				ch.Versions = append(ch.Versions, binary.BigEndian.Uint16(data[1+i:]))
			}
		case 0x0033:
			q := data[2:]
			for len(q) >= 4 {
				g, kl := binary.BigEndian.Uint16(q), int(binary.BigEndian.Uint16(q[2:]))
				ch.ShareGroups = append(ch.ShareGroups, g)
				q = q[4+kl:]
			}
		}
	}
	return ch, true
}

type helloSpec struct {
	Groups    []uint16 // supported_groups
	Shares    []uint16 // groups to send a key_share for
	Versions  []uint16 // supported_versions; nil = extension omitted (a TLS 1.2-only client)
	Suites    []uint16
	SessionID []byte
}

func u16(v ...uint16) []byte {
	b := make([]byte, 0, 2*len(v))
	for _, x := range v {
		b = binary.BigEndian.AppendUint16(b, x)
	}
	return b
}
func ext(typ uint16, data []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(data)))
	return append(b, data...)
}
func vec16(b []byte) []byte { return append(binary.BigEndian.AppendUint16(nil, uint16(len(b))), b...) }
func vec8(b []byte) []byte  { return append([]byte{byte(len(b))}, b...) }

func keyShare(g uint16) []byte {
	x, _ := ecdh.X25519().GenerateKey(rand.Reader)
	switch g {
	case gX25519:
		return x.PublicKey().Bytes()
	case gP256:
		k, _ := ecdh.P256().GenerateKey(rand.Reader)
		return k.PublicKey().Bytes()
	case gX25519MLKEM:
		k, _ := mlkem.GenerateKey768()
		return append(k.EncapsulationKey().Bytes(), x.PublicKey().Bytes()...) // ML-KEM share first, X25519 second
	case gMLKEM1024:
		k, _ := mlkem.GenerateKey1024()
		return k.EncapsulationKey().Bytes()
	}
	return make([]byte, 32)
}

// build returns one complete TLS handshake record holding a ClientHello.
func (s helloSpec) build() []byte {
	rnd := make([]byte, 32)
	rand.Read(rnd)
	sid := s.SessionID
	if sid == nil {
		sid = make([]byte, 32)
		rand.Read(sid)
	}
	suites := s.Suites
	if suites == nil {
		suites = []uint16{0x1302, 0x1301, 0x1303}
	}
	body := append([]byte{0x03, 0x03}, rnd...)
	body = append(body, vec8(sid)...)
	body = append(body, vec16(u16(suites...))...)
	body = append(body, 1, 0) // compression: null
	sni := []byte("localhost")
	sniExt := vec16(append([]byte{0}, vec16(sni)...))
	var exts []byte
	exts = append(exts, ext(0x0000, sniExt)...)
	exts = append(exts, ext(0x000a, vec16(u16(s.Groups...)))...)
	exts = append(exts, ext(0x000b, vec8([]byte{0}))...)
	exts = append(exts, ext(0x000d, vec16(u16(0x0503, 0x0403, 0x0804, 0x0805, 0x0806, 0x0401, 0x0501, 0x0905)))...)
	exts = append(exts, ext(0x0017, nil)...) // extended_master_secret (TLS 1.2)
	if s.Versions != nil {
		exts = append(exts, ext(0x002b, vec8(u16(s.Versions...)))...)
		var ks []byte
		for _, g := range s.Shares {
			ks = append(ks, u16(g)...)
			ks = append(ks, vec16(keyShare(g))...)
		}
		exts = append(exts, ext(0x0033, vec16(ks))...)
		exts = append(exts, ext(0x002d, vec8([]byte{1}))...) // psk_key_exchange_modes: psk_dhe_ke
	}
	body = append(body, vec16(exts)...)
	hs := append([]byte{1, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{22, 3, 1, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}

type srvResp struct {
	Kind    string // ServerHello | HelloRetryRequest | Alert | Closed | Other
	Version uint16
	Group   uint16
	Alert   byte
	Suite   uint16
}

func (r srvResp) String() string {
	switch r.Kind {
	case "ServerHello":
		if r.Group == 0 {
			return fmt.Sprintf("ServerHello %s (no key_share extension: static/ECDHE negotiated later)", versionName(r.Version))
		}
		return fmt.Sprintf("ServerHello %s group=%s", versionName(r.Version), groupName(r.Group))
	case "HelloRetryRequest":
		return fmt.Sprintf("HelloRetryRequest selected_group=%s", groupName(r.Group))
	case "Alert":
		return fmt.Sprintf("fatal alert %s(%d)", alertName(r.Alert), r.Alert)
	}
	return r.Kind
}

// readServerFlight reads TLS records until the first handshake message or alert (ChangeCipherSpec is skipped).
func readServerFlight(c net.Conn) srvResp {
	c.SetReadDeadline(time.Now().Add(4 * time.Second))
	for {
		h := make([]byte, 5)
		if _, err := readFull(c, h); err != nil {
			return srvResp{Kind: "Closed"}
		}
		n := int(binary.BigEndian.Uint16(h[3:]))
		body := make([]byte, n)
		if _, err := readFull(c, body); err != nil {
			return srvResp{Kind: "Closed"}
		}
		switch h[0] {
		case 20:
			continue
		case 21:
			if len(body) >= 2 {
				return srvResp{Kind: "Alert", Alert: body[1]}
			}
			return srvResp{Kind: "Other"}
		case 22:
			return parseServerHello(body)
		default:
			return srvResp{Kind: "Other"}
		}
	}
}

func readFull(c net.Conn, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		m, err := c.Read(b[n:])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func parseServerHello(b []byte) (r srvResp) {
	defer func() {
		if recover() != nil {
			r = srvResp{Kind: "Other"}
		}
	}()
	if len(b) < 4 || b[0] != 2 {
		return srvResp{Kind: "Other"}
	}
	p := b[4:]
	legacy := binary.BigEndian.Uint16(p)
	rnd := p[2:34]
	p = p[34:]
	p = p[1+int(p[0]):]
	r.Suite = binary.BigEndian.Uint16(p)
	p = p[3:] // suite + compression
	r.Version = legacy
	r.Kind = "ServerHello"
	if string(rnd) == string(hrrMagic) {
		r.Kind = "HelloRetryRequest"
	}
	if len(p) >= 2 {
		el := int(binary.BigEndian.Uint16(p))
		p = p[2 : 2+el]
		for len(p) >= 4 {
			typ, l := binary.BigEndian.Uint16(p), int(binary.BigEndian.Uint16(p[2:]))
			data := p[4 : 4+l]
			p = p[4+l:]
			switch typ {
			case 0x002b:
				r.Version = binary.BigEndian.Uint16(data)
			case 0x0033:
				r.Group = binary.BigEndian.Uint16(data)
			}
		}
	}
	return r
}

// hostileServerHello builds what a malicious server would send to a pq-required client.
//
//	kind "hrr-x25519": HelloRetryRequest selecting x25519 (a group the client never offered)
//	kind "sh-x25519":  ServerHello selecting x25519 (classical) although the client offered ML-KEM only
//	kind "sh-tls12":   ServerHello for TLS 1.2 (no supported_versions) with the RFC 8446 downgrade sentinel
//	kind "sh-tls12-plain": the same without the sentinel (control: proves the sentinel is what triggers the refusal)
func hostileServerHello(kind string, sessionID []byte) []byte {
	rnd := make([]byte, 32)
	rand.Read(rnd)
	ver := []byte{0x03, 0x03}
	var exts []byte
	suite := uint16(0x1302)
	switch kind {
	case "hrr-x25519":
		rnd = hrrMagic
		exts = append(ext(0x002b, u16(0x0304)), ext(0x0033, u16(gX25519))...)
	case "sh-x25519":
		exts = append(ext(0x002b, u16(0x0304)), ext(0x0033, append(u16(gX25519, 32), keyShare(gX25519)...))...)
	case "sh-tls12":
		suite = 0xc02c
		copy(rnd[24:], []byte("DOWNGRD\x01"))
	case "sh-tls12-plain": // same TLS 1.2 ServerHello WITHOUT the sentinel: a control
		suite = 0xc02c
	}
	if strings.HasPrefix(kind, "sh-tls12") {
		// a real TLS 1.2 server answers with its own session id; echoing the client's TLS 1.3 compatibility id is itself
		// a protocol violation in rustls and would make this row pass for the wrong reason
		sessionID = make([]byte, 32)
		rand.Read(sessionID)
	}
	body := append(ver, rnd...)
	body = append(body, vec8(sessionID)...)
	body = append(body, u16(suite)...)
	body = append(body, 0)
	if exts != nil {
		body = append(body, vec16(exts)...)
	}
	hs := append([]byte{2, byte(len(body) >> 16), byte(len(body) >> 8), byte(len(body))}, body...)
	return append([]byte{22, 3, 3, byte(len(hs) >> 8), byte(len(hs))}, hs...)
}
