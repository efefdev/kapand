package nflog

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
)

type v4opts struct {
	options  []byte
	flagsOff uint16
	proto    uint8
	totalAdj int
	udpAdj   int
	trailing []byte
}

func buildV4(src, dst string, sp, dp uint16, payload []byte, o v4opts) []byte {
	if o.proto == 0 {
		o.proto = 17
	}
	ihl := 20 + len(o.options)
	udpLen := 8 + len(payload)
	b := make([]byte, ihl+udpLen)
	b[0] = 0x40 | byte(ihl/4)
	binary.BigEndian.PutUint16(b[2:], uint16(ihl+udpLen+o.totalAdj))
	binary.BigEndian.PutUint16(b[6:], o.flagsOff)
	b[8], b[9] = 64, o.proto
	s, d := netip.MustParseAddr(src).As4(), netip.MustParseAddr(dst).As4()
	copy(b[12:], s[:])
	copy(b[16:], d[:])
	copy(b[20:], o.options)
	u := b[ihl:]
	binary.BigEndian.PutUint16(u[0:], sp)
	binary.BigEndian.PutUint16(u[2:], dp)
	binary.BigEndian.PutUint16(u[4:], uint16(udpLen+o.udpAdj))
	copy(u[8:], payload)
	return append(b, o.trailing...)
}

type v6opts struct {
	next     uint8
	plenAdj  int
	udpAdj   int
	trailing []byte
}

func buildV6(src, dst string, sp, dp uint16, payload []byte, o v6opts) []byte {
	if o.next == 0 {
		o.next = 17
	}
	udpLen := 8 + len(payload)
	b := make([]byte, 40+udpLen)
	b[0] = 0x60
	binary.BigEndian.PutUint16(b[4:], uint16(udpLen+o.plenAdj))
	b[6], b[7] = o.next, 64
	s, d := netip.MustParseAddr(src).As16(), netip.MustParseAddr(dst).As16()
	copy(b[8:], s[:])
	copy(b[24:], d[:])
	u := b[40:]
	binary.BigEndian.PutUint16(u[0:], sp)
	binary.BigEndian.PutUint16(u[2:], dp)
	binary.BigEndian.PutUint16(u[4:], uint16(udpLen+o.udpAdj))
	copy(u[8:], payload)
	return append(b, o.trailing...)
}

func TestParseDatagramOK(t *testing.T) {
	big4 := bytes.Repeat([]byte{0xab}, 65535-20-8)
	big6 := bytes.Repeat([]byte{0xcd}, 65535-8)
	tests := []struct {
		name    string
		raw     []byte
		src     string
		dst     string
		sp, dp  uint16
		payload []byte
	}{
		{"v4", buildV4("192.0.2.1", "198.51.100.2", 1234, 62201, []byte("hello"), v4opts{}), "192.0.2.1", "198.51.100.2", 1234, 62201, []byte("hello")},
		{"v4 DF set", buildV4("192.0.2.1", "198.51.100.2", 1, 2, []byte("x"), v4opts{flagsOff: 0x4000}), "192.0.2.1", "198.51.100.2", 1, 2, []byte("x")},
		{"v4 options", buildV4("192.0.2.1", "198.51.100.2", 1, 2, []byte("opt"), v4opts{options: bytes.Repeat([]byte{1}, 40)}), "192.0.2.1", "198.51.100.2", 1, 2, []byte("opt")},
		{"v4 trailing garbage trimmed", buildV4("192.0.2.1", "198.51.100.2", 1, 2, []byte("data"), v4opts{trailing: []byte("junk junk")}), "192.0.2.1", "198.51.100.2", 1, 2, []byte("data")},
		{"v4 empty payload", buildV4("192.0.2.1", "198.51.100.2", 1, 2, nil, v4opts{}), "192.0.2.1", "198.51.100.2", 1, 2, []byte{}},
		{"v4 max size", buildV4("192.0.2.1", "198.51.100.2", 1, 2, big4, v4opts{}), "192.0.2.1", "198.51.100.2", 1, 2, big4},
		{"v6", buildV6("2001:db8::1", "2001:db8::2", 5, 6, []byte("six"), v6opts{}), "2001:db8::1", "2001:db8::2", 5, 6, []byte("six")},
		{"v6 trailing garbage trimmed", buildV6("2001:db8::1", "2001:db8::2", 5, 6, []byte("six"), v6opts{trailing: []byte{0, 0, 0}}), "2001:db8::1", "2001:db8::2", 5, 6, []byte("six")},
		{"v6 empty payload", buildV6("2001:db8::1", "2001:db8::2", 5, 6, nil, v6opts{}), "2001:db8::1", "2001:db8::2", 5, 6, []byte{}},
		{"v6 max size", buildV6("2001:db8::1", "2001:db8::2", 5, 6, big6[:65535-8-8], v6opts{}), "2001:db8::1", "2001:db8::2", 5, 6, big6[:65535-8-8]},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			orig := bytes.Clone(tt.raw)
			p, err := ParseDatagram(tt.raw)
			if err != nil {
				t.Fatal(err)
			}
			if p.Src != netip.MustParseAddr(tt.src) || p.Dst != netip.MustParseAddr(tt.dst) {
				t.Errorf("addrs = %v -> %v", p.Src, p.Dst)
			}
			if p.SrcPort != tt.sp || p.DstPort != tt.dp {
				t.Errorf("ports = %d -> %d", p.SrcPort, p.DstPort)
			}
			if !bytes.Equal(p.Payload, tt.payload) || p.Payload == nil {
				t.Errorf("payload mismatch (len %d, want %d)", len(p.Payload), len(tt.payload))
			}
			for i := range tt.raw {
				tt.raw[i] ^= 0xff
			}
			if len(p.Payload) > 0 && !bytes.Equal(p.Payload, tt.payload) {
				t.Error("payload aliases the input")
			}
			copy(tt.raw, orig)
		})
	}
}

func TestParseDatagramReject(t *testing.T) {
	pl := []byte("payload")
	a, b := "192.0.2.1", "198.51.100.2"
	c, d := "2001:db8::1", "2001:db8::2"
	good4 := buildV4(a, b, 1, 2, pl, v4opts{})
	good6 := buildV6(c, d, 1, 2, pl, v6opts{})

	badIHL := bytes.Clone(good4)
	badIHL[0] = 0x44
	ihlBeyondTotal := buildV4(a, b, 1, 2, pl, v4opts{})
	ihlBeyondTotal[0] = 0x4f
	badVer := bytes.Clone(good4)
	badVer[0] = 0x50
	udpShort := bytes.Clone(good4)
	binary.BigEndian.PutUint16(udpShort[24:], 7)

	tests := []struct {
		name string
		raw  []byte
		want error
	}{
		{"empty", nil, ErrTruncated},
		{"one byte v4", []byte{0x45}, ErrTruncated},
		{"short v4 header", good4[:19], ErrTruncated},
		{"short v6 header", good6[:39], ErrTruncated},
		{"unknown version", badVer, ErrUnsupported},
		{"v4 ihl < 5", badIHL, ErrMalformed},
		{"v4 ihl beyond total", ihlBeyondTotal, ErrMalformed},
		{"v4 total shorter than header", buildV4(a, b, 1, 2, pl, v4opts{totalAdj: -len(pl) - 8 - 1}), ErrMalformed},
		{"v4 total > data", buildV4(a, b, 1, 2, pl, v4opts{totalAdj: 1}), ErrTruncated},
		{"v4 cut short", good4[:len(good4)-1], ErrTruncated},
		{"v4 tcp", buildV4(a, b, 1, 2, pl, v4opts{proto: 6}), ErrNotUDP},
		{"v4 udplite", buildV4(a, b, 1, 2, pl, v4opts{proto: 136}), ErrNotUDP},
		{"v4 MF", buildV4(a, b, 1, 2, pl, v4opts{flagsOff: 0x2000}), ErrFragment},
		{"v4 offset", buildV4(a, b, 1, 2, pl, v4opts{flagsOff: 0x0001}), ErrFragment},
		{"v4 MF+offset", buildV4(a, b, 1, 2, pl, v4opts{flagsOff: 0x2005}), ErrFragment},
		{"v4 total covers only IP header", buildV4(a, b, 1, 2, pl, v4opts{totalAdj: -len(pl) - 8}), ErrTruncated},
		{"v4 udp header cut by total", buildV4(a, b, 1, 2, pl, v4opts{totalAdj: -len(pl) - 4}), ErrTruncated},
		{"udp length < 8", udpShort, ErrMalformed},
		{"udp length > data", buildV4(a, b, 1, 2, pl, v4opts{udpAdj: 1}), ErrTruncated},
		{"udp length < data", buildV4(a, b, 1, 2, pl, v4opts{udpAdj: -1}), ErrMalformed},
		{"v6 payload len > data", buildV6(c, d, 1, 2, pl, v6opts{plenAdj: 1}), ErrTruncated},
		{"v6 cut short", good6[:len(good6)-1], ErrTruncated},
		{"v6 payload len 0", buildV6(c, d, 1, 2, pl, v6opts{plenAdj: -len(pl) - 8}), ErrUnsupported},
		{"v6 payload len < udp header", buildV6(c, d, 1, 2, pl, v6opts{plenAdj: -len(pl) - 1}), ErrTruncated},
		{"v6 mapped source", buildV6("::ffff:192.0.2.9", d, 1, 2, pl, v6opts{}), ErrUnsupported},
		{"v6 mapped destination", buildV6(c, "::ffff:198.51.100.1", 1, 2, pl, v6opts{}), ErrUnsupported},
		{"v6 mapped both", buildV6("::ffff:192.0.2.9", "::ffff:198.51.100.1", 1, 2, pl, v6opts{}), ErrUnsupported},
		{"v6 tcp", buildV6(c, d, 1, 2, pl, v6opts{next: 6}), ErrNotUDP},
		{"v6 icmp", buildV6(c, d, 1, 2, pl, v6opts{next: 58}), ErrNotUDP},
		{"v6 routing", buildV6(c, d, 1, 2, pl, v6opts{next: 43}), ErrUnsupported},
		{"v6 destination options", buildV6(c, d, 1, 2, pl, v6opts{next: 60}), ErrUnsupported},
		{"v6 AH", buildV6(c, d, 1, 2, pl, v6opts{next: 51}), ErrUnsupported},
		{"v6 fragment header", buildV6(c, d, 1, 2, pl, v6opts{next: 44}), ErrFragment},
		{"v6 udp length > data", buildV6(c, d, 1, 2, pl, v6opts{udpAdj: 1}), ErrTruncated},
		{"v6 udp length < data", buildV6(c, d, 1, 2, pl, v6opts{udpAdj: -1}), ErrMalformed},
	}
	for _, tt := range tests {
		if tt.want == nil {
			continue
		}
		t.Run(tt.name, func(t *testing.T) {
			p, err := ParseDatagram(tt.raw)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if p.Payload != nil || p.Src.IsValid() {
				t.Errorf("non-zero Packet returned with error: %+v", p)
			}
		})
	}

	t.Run("v6 hop-by-hop", func(t *testing.T) {
		raw := bytes.Clone(good6)
		raw[6] = 0
		if _, err := ParseDatagram(raw); !errors.Is(err, ErrUnsupported) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestParseDatagramTruncatedEverywhere(t *testing.T) {
	for _, full := range [][]byte{
		buildV4("192.0.2.1", "198.51.100.2", 1, 2, []byte("abc"), v4opts{options: make([]byte, 8)}),
		buildV6("2001:db8::1", "2001:db8::2", 1, 2, []byte("abc"), v6opts{}),
	} {
		for n := 0; n < len(full); n++ {
			if _, err := ParseDatagram(full[:n]); err == nil {
				t.Fatalf("prefix of %d/%d bytes accepted", n, len(full))
			}
		}
	}
}

func FuzzParseDatagram(f *testing.F) {
	f.Add(buildV4("192.0.2.1", "198.51.100.2", 1234, 62201, []byte("hello"), v4opts{}))
	f.Add(buildV4("192.0.2.1", "198.51.100.2", 1, 2, []byte("opt"), v4opts{options: make([]byte, 40)}))
	f.Add(buildV4("192.0.2.1", "198.51.100.2", 1, 2, nil, v4opts{flagsOff: 0x2000}))
	f.Add(buildV6("2001:db8::1", "2001:db8::2", 5, 6, []byte("six"), v6opts{}))
	f.Add(buildV6("2001:db8::1", "2001:db8::2", 5, 6, []byte("six"), v6opts{next: 44}))
	f.Add(buildV6("::ffff:192.0.2.9", "2001:db8::2", 5, 6, []byte("six"), v6opts{}))
	f.Add([]byte{})
	f.Add([]byte{0x45})
	f.Fuzz(func(t *testing.T, raw []byte) {
		orig := bytes.Clone(raw)
		p, err := ParseDatagram(raw)
		if !bytes.Equal(raw, orig) {
			t.Fatal("input modified")
		}
		if err != nil {
			if p.Payload != nil || p.Src.IsValid() {
				t.Fatal("data returned with error")
			}
			return
		}
		if len(p.Payload) > len(raw) {
			t.Fatalf("payload %d larger than input %d", len(p.Payload), len(raw))
		}
		if cap(p.Payload) != len(p.Payload) && cap(p.Payload) > len(raw) {
			t.Fatal("payload capacity beyond input")
		}
		if !p.Src.IsValid() || !p.Dst.IsValid() || p.Src.Is4In6() || p.Dst.Is4In6() {
			t.Fatalf("bad addresses %v %v", p.Src, p.Dst)
		}
		want := bytes.Clone(p.Payload)
		for i := range raw {
			raw[i] ^= 0xff
		}
		if !bytes.Equal(p.Payload, want) {
			t.Fatal("payload aliases input")
		}
	})
}
