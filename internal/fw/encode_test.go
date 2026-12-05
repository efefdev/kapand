//go:build linux

package fw

import (
	"bytes"
	"net/netip"
	"testing"

	"github.com/efefdev/kapand/internal/model"
)

func TestPortKey(t *testing.T) {
	got := portKey(model.PortSpec{Proto: model.TCP, Port: 0x1234})
	want := []byte{6, 0, 0, 0, 0x12, 0x34, 0, 0}
	if !bytes.Equal(got, want) {
		t.Fatalf("portKey = % x, want % x", got, want)
	}
	got = portKey(udp51820)
	want = []byte{17, 0, 0, 0, 0xca, 0x6c, 0, 0}
	if !bytes.Equal(got, want) {
		t.Fatalf("portKey = % x, want % x", got, want)
	}
}

func TestAllowKey(t *testing.T) {
	set, key := allowKey(netip.MustParseAddr("192.0.2.1"), tcp22)
	want := []byte{192, 0, 2, 1, 6, 0, 0, 0, 0, 22, 0, 0}
	if set != setAllow4 || !bytes.Equal(key, want) {
		t.Fatalf("allowKey v4 = %s % x, want allow4 % x", set, key, want)
	}

	set, key = allowKey(netip.MustParseAddr("2001:db8::1"), udp51820)
	want = append(netip.MustParseAddr("2001:db8::1").AsSlice(), 17, 0, 0, 0, 0xca, 0x6c, 0, 0)
	if set != setAllow6 || !bytes.Equal(key, want) {
		t.Fatalf("allowKey v6 = %s % x, want allow6 % x", set, key, want)
	}

	for _, tc := range []struct {
		addr string
		port model.PortSpec
	}{{"192.0.2.1", tcp22}, {"2001:db8::1", udp51820}, {"255.255.255.255", model.PortSpec{Proto: model.UDP, Port: 65535}}} {
		a := netip.MustParseAddr(tc.addr)
		_, k := allowKey(a, tc.port)
		ga, gp, err := decodeAllowKey(k)
		if err != nil || ga != a || gp != tc.port {
			t.Errorf("round trip %v %v: got %v %v %v", a, tc.port, ga, gp, err)
		}
	}
	if _, _, err := decodeAllowKey(make([]byte, 7)); err == nil {
		t.Error("decodeAllowKey accepted a short key")
	}
}

func TestIfNameKey(t *testing.T) {
	got := ifNameKey("lo")
	if len(got) != 16 || !bytes.Equal(got[:3], []byte{'l', 'o', 0}) || !bytes.Equal(got[2:], make([]byte, 14)) {
		t.Fatalf("ifNameKey = % x", got)
	}
}

func pfx(ss ...string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func TestIntervalElements(t *testing.T) {
	type el struct {
		addr string
		end  bool
	}
	tests := []struct {
		name string
		in   []netip.Prefix
		want []el
	}{
		{"empty", nil, nil},
		{"single host", pfx("192.0.2.7/32"), []el{{"192.0.2.7", false}, {"192.0.2.8", true}}},
		{"subnet", pfx("10.0.0.0/8"), []el{{"10.0.0.0", false}, {"11.0.0.0", true}}},
		{"overlap merged", pfx("10.0.0.0/8", "10.1.0.0/16"), []el{{"10.0.0.0", false}, {"11.0.0.0", true}}},
		{"adjacent merged", pfx("10.0.0.0/24", "10.0.1.0/24"), []el{{"10.0.0.0", false}, {"10.0.2.0", true}}},
		{"disjoint sorted", pfx("192.168.0.0/16", "10.0.0.0/8"), []el{{"10.0.0.0", false}, {"11.0.0.0", true}, {"192.168.0.0", false}, {"192.169.0.0", true}}},
		{"top of space has no end", pfx("255.255.255.0/24"), []el{{"255.255.255.0", false}}},
		{"v6", pfx("2001:db8::/32"), []el{{"2001:db8::", false}, {"2001:db9::", true}}},
		{"v6 top", pfx("ffff:ffff:ffff:ffff::/64"), []el{{"ffff:ffff:ffff:ffff::", false}}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := intervalElements(tt.in)
			if len(got) != len(tt.want) {
				t.Fatalf("got %d elements, want %d: %v", len(got), len(tt.want), got)
			}
			for i, w := range tt.want {
				wa := netip.MustParseAddr(w.addr).AsSlice()
				if !bytes.Equal(got[i].key, wa) || got[i].end != w.end {
					t.Errorf("element %d = % x end=%t, want %s end=%t", i, got[i].key, got[i].end, w.addr, w.end)
				}
			}
		})
	}
}
