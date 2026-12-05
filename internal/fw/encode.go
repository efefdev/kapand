//go:build linux

package fw

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"

	"github.com/efefdev/kapand/internal/model"
)

// Set element keys mirror the nftables register layout: each concatenated field is zero-padded to 4 bytes,
// as the kernel does when loading it, or lookups never match.
const (
	portKeyLen   = 8
	allow4KeyLen = 4 + portKeyLen
	allow6KeyLen = 16 + portKeyLen
)

func portKey(p model.PortSpec) []byte {
	k := make([]byte, portKeyLen)
	k[0] = byte(p.Proto)
	binary.BigEndian.PutUint16(k[4:6], p.Port)
	return k
}

// allowKey returns the set an address belongs to and its element key. The address must be unmapped and zone-free.
func allowKey(addr netip.Addr, p model.PortSpec) (set string, key []byte) {
	a := addr.AsSlice()
	key = make([]byte, 0, len(a)+portKeyLen)
	key = append(key, a...)
	key = append(key, portKey(p)...)
	if addr.Is4() {
		return setAllow4, key
	}
	return setAllow6, key
}

func decodeAllowKey(key []byte) (netip.Addr, model.PortSpec, error) {
	var addrLen int
	switch len(key) {
	case allow4KeyLen:
		addrLen = 4
	case allow6KeyLen:
		addrLen = 16
	default:
		return netip.Addr{}, model.PortSpec{}, fmt.Errorf("allow set key has unexpected length %d", len(key))
	}
	addr, _ := netip.AddrFromSlice(key[:addrLen])
	rest := key[addrLen:]
	p := model.PortSpec{Proto: model.Proto(rest[0]), Port: binary.BigEndian.Uint16(rest[4:6])}
	return addr, p, nil
}

func ifNameKey(name string) []byte {
	k := make([]byte, ifNameSize)
	copy(k, name)
	return k
}

type addrRange struct{ first, last netip.Addr }

func lastAddr(p netip.Prefix) netip.Addr {
	b := p.Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}

// mergeRanges sorts and merges prefixes into non-overlapping, non-adjacent ranges, which interval sets require.
func mergeRanges(prefixes []netip.Prefix) []addrRange {
	rs := make([]addrRange, 0, len(prefixes))
	for _, p := range prefixes {
		p = p.Masked()
		rs = append(rs, addrRange{p.Addr(), lastAddr(p)})
	}
	slices.SortFunc(rs, func(a, b addrRange) int { return a.first.Compare(b.first) })
	var out []addrRange
	for _, r := range rs {
		if n := len(out); n > 0 {
			prev := &out[n-1]
			if next := prev.last.Next(); r.first.Compare(prev.last) <= 0 || (next.IsValid() && next == r.first) {
				if r.last.Compare(prev.last) > 0 {
					prev.last = r.last
				}
				continue
			}
		}
		out = append(out, r)
	}
	return out
}

type intervalElement struct {
	key []byte
	end bool
}

// intervalElements encodes ranges as start/end pairs. A range to the last address has no end marker, which the kernel reads as open-ended.
func intervalElements(prefixes []netip.Prefix) []intervalElement {
	var out []intervalElement
	for _, r := range mergeRanges(prefixes) {
		out = append(out, intervalElement{key: r.first.AsSlice()})
		if next := r.last.Next(); next.IsValid() {
			out = append(out, intervalElement{key: next.AsSlice(), end: true})
		}
	}
	return out
}
