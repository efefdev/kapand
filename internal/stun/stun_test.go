package stun

import (
	"context"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"net"
	"net/netip"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// RFC 5769 sections 2.2 and 2.3.
var (
	rfcTxID = TxID{0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae}

	rfcIPv4 = []byte{
		0x01, 0x01, 0x00, 0x3c, 0x21, 0x12, 0xa4, 0x42, 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
		0x80, 0x22, 0x00, 0x0b, 0x74, 0x65, 0x73, 0x74, 0x20, 0x76, 0x65, 0x63, 0x74, 0x6f, 0x72, 0x20,
		0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xa1, 0x47, 0xe1, 0x12, 0xa6, 0x43,
		0x00, 0x08, 0x00, 0x14, 0x2b, 0x91, 0xf5, 0x99, 0xfd, 0x9e, 0x90, 0xc3, 0x8c, 0x74, 0x89, 0xf9, 0x2a, 0xf9, 0xba, 0x53, 0xf0, 0x6b, 0xe7, 0xd7,
		0x80, 0x28, 0x00, 0x04, 0xc0, 0x7d, 0x4c, 0x96,
	}
	rfcIPv6 = []byte{
		0x01, 0x01, 0x00, 0x48, 0x21, 0x12, 0xa4, 0x42, 0xb7, 0xe7, 0xa7, 0x01, 0xbc, 0x34, 0xd6, 0x86, 0xfa, 0x87, 0xdf, 0xae,
		0x80, 0x22, 0x00, 0x0b, 0x74, 0x65, 0x73, 0x74, 0x20, 0x76, 0x65, 0x63, 0x74, 0x6f, 0x72, 0x20,
		0x00, 0x20, 0x00, 0x14, 0x00, 0x02, 0xa1, 0x47, 0x01, 0x13, 0xa9, 0xfa, 0xa5, 0xd3, 0xf1, 0x79, 0xbc, 0x25, 0xf4, 0xb5, 0xbe, 0xd2, 0xb9, 0xd9,
		0x00, 0x08, 0x00, 0x14, 0xa3, 0x82, 0x95, 0x4e, 0x4b, 0xe6, 0x7b, 0xf1, 0x17, 0x84, 0xc9, 0x7c, 0x82, 0x92, 0xc2, 0x75, 0xbf, 0xe3, 0xed, 0x41,
		0x80, 0x28, 0x00, 0x04, 0xc8, 0xfb, 0x0b, 0x4c,
	}
)

// fingerprintOK checks the FINGERPRINT attribute that ends the vectors.
func fingerprintOK(msg []byte) bool {
	n := len(msg) - 8
	head := append([]byte(nil), msg[:n]...)
	binary.BigEndian.PutUint16(head[2:], uint16(n-headerLen+8))
	return crc32.ChecksumIEEE(head)^0x5354554e == binary.BigEndian.Uint32(msg[n+4:])
}

// success builds a Binding success response with the given attributes.
func success(id TxID, attrs ...[]byte) []byte {
	var body []byte
	for _, a := range attrs {
		body = append(body, a...)
	}
	b := make([]byte, headerLen, headerLen+len(body))
	binary.BigEndian.PutUint16(b[0:], typeBindingSuccess)
	binary.BigEndian.PutUint16(b[2:], uint16(len(body)))
	binary.BigEndian.PutUint32(b[4:], magicCookie)
	copy(b[8:], id[:])
	return append(b, body...)
}

func attr(typ uint16, val []byte) []byte {
	b := binary.BigEndian.AppendUint16(nil, typ)
	b = binary.BigEndian.AppendUint16(b, uint16(len(val)))
	b = append(b, val...)
	for len(b)%4 != 0 {
		b = append(b, 0)
	}
	return b
}

func plainV4(typ uint16, ip [4]byte, port uint16) []byte {
	v := []byte{0, 1, byte(port >> 8), byte(port)}
	return attr(typ, append(v, ip[:]...))
}

func TestVectorsAreIntact(t *testing.T) {
	for name, v := range map[string][]byte{"v4": rfcIPv4, "v6": rfcIPv6} {
		if !fingerprintOK(v) {
			t.Errorf("%s: fingerprint mismatch, vector was mistyped", name)
		}
	}
}

func TestParseRFC5769(t *testing.T) {
	for _, tc := range []struct {
		name string
		msg  []byte
		want string
	}{
		{"ipv4", rfcIPv4, "192.0.2.1:32853"},
		{"ipv6", rfcIPv6, "[2001:db8:1234:5678:11:2233:4455:6677]:32853"},
	} {
		got, err := Parse(tc.msg, rfcTxID)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got != netip.MustParseAddrPort(tc.want) {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
}

func TestParseRejects(t *testing.T) {
	mod := func(f func(b []byte) []byte) []byte { return f(append([]byte(nil), rfcIPv4...)) }
	other := TxID{1}
	cases := []struct {
		name string
		msg  []byte
		id   TxID
		want error
	}{
		{"wrong txid", rfcIPv4, other, ErrWrongTxID},
		{"wrong cookie", mod(func(b []byte) []byte { b[5] ^= 1; return b }), rfcTxID, ErrMalformed},
		{"short header", rfcIPv4[:19], rfcTxID, ErrMalformed},
		{"truncated body", rfcIPv4[:len(rfcIPv4)-4], rfcTxID, ErrMalformed},
		{"trailing bytes", append(append([]byte(nil), rfcIPv4...), 0, 0, 0, 0), rfcTxID, ErrMalformed},
		{"length not multiple of 4", mod(func(b []byte) []byte { b[3] = 0x3d; return b }), rfcTxID, ErrMalformed},
		{"top bits set", mod(func(b []byte) []byte { b[0] |= 0x80; return b }), rfcTxID, ErrMalformed},
		{"oversized attribute", mod(func(b []byte) []byte { b[22], b[23] = 0xff, 0xf0; return b }), rfcTxID, ErrMalformed},
		{"truncated attribute header", success(rfcTxID, []byte{0x80, 0x22}), rfcTxID, ErrMalformed},
		{"xor address too short", success(rfcTxID, attr(attrXORMappedAddress, []byte{0, 1, 0, 0, 1, 2})), rfcTxID, ErrMalformed},
		{"xor address too long", success(rfcTxID, attr(attrXORMappedAddress, make([]byte, 24))), rfcTxID, ErrMalformed},
		{"bad family", success(rfcTxID, attr(attrXORMappedAddress, []byte{0, 3, 0, 1, 1, 2, 3, 4})), rfcTxID, ErrMalformed},
		{"v6 family with v4 length", success(rfcTxID, attr(attrXORMappedAddress, []byte{0, 2, 0, 1, 1, 2, 3, 4})), rfcTxID, ErrMalformed},
		{"unspecified mapped", success(rfcTxID, plainV4(attrMappedAddress, [4]byte{}, 1000)), rfcTxID, ErrMalformed},
		{"no address", success(rfcTxID, attr(0x8022, []byte("x"))), rfcTxID, ErrNoAddress},
		{"unknown comprehension-required", success(rfcTxID, attr(0x7fff, []byte{1, 2, 3, 4}), plainV4(attrMappedAddress, [4]byte{1, 2, 3, 4}, 1000)), rfcTxID, ErrUnknownAttr},
		{"request type", mod(func(b []byte) []byte { b[0], b[1] = 0x00, 0x01; return b }), rfcTxID, ErrMalformed},
	}
	for _, tc := range cases {
		if _, err := Parse(tc.msg, tc.id); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, err, tc.want)
		}
	}
}

func TestParseErrorResponse(t *testing.T) {
	msg := success(rfcTxID, attr(attrErrorCode, []byte{0, 0, 4, 20, 'x'}))
	binary.BigEndian.PutUint16(msg[0:], typeBindingError)
	if _, err := Parse(msg, rfcTxID); err == nil || errors.Is(err, ErrMalformed) {
		t.Fatalf("got %v, want a server error", err)
	}
}

func TestParseSkipsUnknownAttributes(t *testing.T) {
	msg := success(rfcTxID,
		attr(0x8099, []byte{1, 2, 3}),
		attr(0x0008, make([]byte, 20)),
		attr(0x0005, []byte{0, 1, 0, 1, 9, 9, 9, 9}),
		plainV4(attrMappedAddress, [4]byte{198, 51, 100, 7}, 4000),
	)
	got, err := Parse(msg, rfcTxID)
	if err != nil {
		t.Fatal(err)
	}
	if got != netip.MustParseAddrPort("198.51.100.7:4000") {
		t.Errorf("got %s", got)
	}
}

func TestParseXORPreferredOverMapped(t *testing.T) {
	msg := success(rfcTxID, plainV4(attrMappedAddress, [4]byte{198, 51, 100, 7}, 4000), rfcIPv4[36:48])
	got, err := Parse(msg, rfcTxID)
	if err != nil {
		t.Fatal(err)
	}
	if got != netip.MustParseAddrPort("192.0.2.1:32853") {
		t.Errorf("got %s", got)
	}
}

func TestBindingRequest(t *testing.T) {
	b := BindingRequest(rfcTxID)
	if len(b) != headerLen || binary.BigEndian.Uint16(b) != typeBindingRequest || binary.BigEndian.Uint16(b[2:]) != 0 ||
		binary.BigEndian.Uint32(b[4:]) != magicCookie || TxID(b[8:]) != rfcTxID {
		t.Errorf("bad request % x", b)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(rfcIPv4)
	f.Add(rfcIPv6)
	f.Add(BindingRequest(rfcTxID))
	f.Fuzz(func(t *testing.T, b []byte) {
		ap, err := Parse(b, rfcTxID)
		if err == nil && (!ap.IsValid() || ap.Addr().IsUnspecified() || ap.Port() == 0) {
			t.Fatalf("accepted invalid address %v", ap)
		}
	})
}

// fakeServer answers Binding requests on loopback; reply builds the response for a request.
func fakeServer(t *testing.T, reply func(req []byte, from *net.UDPAddr) [][]byte) string {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			for _, r := range reply(buf[:n], from.(*net.UDPAddr)) {
				pc.WriteTo(r, from)
			}
		}
	}()
	return pc.LocalAddr().String()
}

func xorResponse(req []byte, from *net.UDPAddr) []byte {
	id := TxID(req[8:20])
	ip := from.IP.To4()
	port := uint16(from.Port) ^ (magicCookie >> 16)
	val := []byte{0, 1, byte(port >> 8), byte(port)}
	cookie := binary.BigEndian.AppendUint32(nil, magicCookie)
	for i := range ip {
		val = append(val, ip[i]^cookie[i])
	}
	return success(id, attr(attrXORMappedAddress, val))
}

func TestDiscoverLoopback(t *testing.T) {
	srv := fakeServer(t, func(req []byte, from *net.UDPAddr) [][]byte {
		return [][]byte{xorResponse(req, from)}
	})
	got, err := Discover(context.Background(), "udp4", srv)
	if err != nil {
		t.Fatal(err)
	}
	if got != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("got %s", got)
	}
}

func TestDiscoverIgnoresWrongTxIDThenAnswers(t *testing.T) {
	srv := fakeServer(t, func(req []byte, from *net.UDPAddr) [][]byte {
		bad := xorResponse(req, from)
		bad[10] ^= 0xff
		return [][]byte{bad, xorResponse(req, from)}
	})
	if got, err := Discover(context.Background(), "udp4", srv); err != nil || got != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("got %v, %v", got, err)
	}
}

func TestDiscoverRetries(t *testing.T) {
	var seen atomic.Int32
	srv := fakeServer(t, func(req []byte, from *net.UDPAddr) [][]byte {
		if seen.Add(1) < 3 {
			return nil
		}
		return [][]byte{xorResponse(req, from)}
	})
	if _, err := Discover(context.Background(), "udp4", srv); err != nil {
		t.Fatal(err)
	}
	if seen.Load() != 3 {
		t.Errorf("server saw %d requests, want 3", seen.Load())
	}
}

func TestDiscoverTimesOut(t *testing.T) {
	srv := fakeServer(t, func([]byte, *net.UDPAddr) [][]byte { return nil })
	start := time.Now()
	_, err := Discover(context.Background(), "udp4", srv)
	if err == nil {
		t.Fatal("want an error")
	}
	if d := time.Since(start); d < 1400*time.Millisecond || d > 3*time.Second {
		t.Errorf("took %s", d)
	}
}

func TestDiscoverContextCancel(t *testing.T) {
	srv := fakeServer(t, func([]byte, *net.UDPAddr) [][]byte { return nil })
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := Discover(ctx, "udp4", srv); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("got %v", err)
	}
}

func TestDiscoverFamilyMismatch(t *testing.T) {
	_, err := Discover(context.Background(), "udp6", "127.0.0.1:3478")
	if err == nil {
		t.Fatal("want an error for an IPv4-only server queried over IPv6")
	}
	t.Log(err)
}

// TestDiscoverReal needs the network: STUN_REAL_SERVER=host:port STUN_REAL_NETWORK=udp4|udp6.
func TestDiscoverReal(t *testing.T) {
	server := os.Getenv("STUN_REAL_SERVER")
	if server == "" {
		t.Skip("STUN_REAL_SERVER not set")
	}
	network := os.Getenv("STUN_REAL_NETWORK")
	if network == "" {
		network = "udp4"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	addr, err := Discover(ctx, network, server)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%s answered with an IPv4=%v address (global unicast=%v)", network, addr.Is4(), addr.IsGlobalUnicast())
}
