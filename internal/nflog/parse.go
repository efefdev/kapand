// Package nflog receives knock datagrams copied to an NFLOG group and parses them.
// The parser treats all input as attacker-controlled: it is strict and never panics.
package nflog

import (
	"bytes"
	"encoding/binary"
	"errors"
	"net/netip"
)

// Sentinel errors returned by ParseDatagram, distinct so callers can count rejections by class.
var (
	// ErrNotUDP means the packet is well-formed IP but carries another protocol.
	ErrNotUDP = errors.New("nflog: not a UDP packet")
	// ErrFragment means the packet is an IP fragment.
	ErrFragment = errors.New("nflog: fragmented packet")
	// ErrTruncated means a header or length field promises more bytes than the packet holds.
	ErrTruncated = errors.New("nflog: truncated packet")
	// ErrUnsupported means an unhandled IP version, IPv6 extension header or IPv4-mapped IPv6 address.
	ErrUnsupported = errors.New("nflog: unsupported packet")
	// ErrMalformed means header fields contradict each other.
	ErrMalformed = errors.New("nflog: malformed packet")
)

const (
	ipv4MinHeader = 20
	ipv6Header    = 40
	udpHeader     = 8
	protoUDP      = 17
	protoV6Frag   = 44
)

// Packet is one UDP datagram as seen on the wire.
type Packet struct {
	Src     netip.Addr // unmapped
	Dst     netip.Addr
	SrcPort uint16
	DstPort uint16
	Payload []byte // UDP payload, a private copy
}

// ParseDatagram parses a raw IPv4 or IPv6 packet (starting at the IP header)
// carrying UDP. The returned Payload is a private copy of raw.
//
// Checksums are deliberately not verified: they may be unset on local or offloaded packets, and the caller authenticates the payload cryptographically.
func ParseDatagram(raw []byte) (Packet, error) {
	p, err := parseDatagram(raw)
	if err != nil {
		return Packet{}, err
	}
	p.Payload = bytes.Clone(p.Payload)
	return p, nil
}

// parseDatagram is ParseDatagram without the copy: Payload aliases raw.
func parseDatagram(raw []byte) (Packet, error) {
	if len(raw) < 1 {
		return Packet{}, ErrTruncated
	}
	var (
		p   Packet
		udp []byte
	)
	switch raw[0] >> 4 {
	case 4:
		src, dst, body, err := parseIPv4(raw)
		if err != nil {
			return Packet{}, err
		}
		p.Src, p.Dst, udp = src, dst, body
	case 6:
		src, dst, body, err := parseIPv6(raw)
		if err != nil {
			return Packet{}, err
		}
		p.Src, p.Dst, udp = src, dst, body
	default:
		return Packet{}, ErrUnsupported
	}

	if len(udp) < udpHeader {
		return Packet{}, ErrTruncated
	}
	length := int(binary.BigEndian.Uint16(udp[4:6]))
	switch {
	case length < udpHeader:
		return Packet{}, ErrMalformed
	case length > len(udp):
		return Packet{}, ErrTruncated
	case length < len(udp):
		// The IP layer already trimmed link-layer padding, so extra bytes mean a lying length field.
		return Packet{}, ErrMalformed
	}
	p.SrcPort = binary.BigEndian.Uint16(udp[0:2])
	p.DstPort = binary.BigEndian.Uint16(udp[2:4])
	p.Payload = udp[udpHeader:length:length]
	return p, nil
}

func parseIPv4(raw []byte) (src, dst netip.Addr, body []byte, err error) {
	if len(raw) < ipv4MinHeader {
		return src, dst, nil, ErrTruncated
	}
	ihl := int(raw[0]&0x0f) * 4
	if ihl < ipv4MinHeader {
		return src, dst, nil, ErrMalformed
	}
	total := int(binary.BigEndian.Uint16(raw[2:4]))
	if total < ihl {
		return src, dst, nil, ErrMalformed
	}
	if total > len(raw) {
		return src, dst, nil, ErrTruncated
	}
	// The options are skipped, never interpreted.
	if raw[9] != protoUDP {
		return src, dst, nil, ErrNotUDP
	}
	// Only the first fragment would carry a UDP header, so every fragment is rejected.
	if binary.BigEndian.Uint16(raw[6:8])&0x3fff != 0 {
		return src, dst, nil, ErrFragment
	}
	src = netip.AddrFrom4([4]byte(raw[12:16]))
	dst = netip.AddrFrom4([4]byte(raw[16:20]))
	return src, dst, raw[ihl:total], nil
}

// parseIPv6 validates the fixed IPv6 header and rejects extension headers, which a knock never needs.
func parseIPv6(raw []byte) (src, dst netip.Addr, body []byte, err error) {
	if len(raw) < ipv6Header {
		return src, dst, nil, ErrTruncated
	}
	payloadLen := int(binary.BigEndian.Uint16(raw[4:6]))
	if payloadLen == 0 {
		// Zero means a jumbo payload or an empty packet; neither leaves a trustworthy UDP header.
		return src, dst, nil, ErrUnsupported
	}
	if ipv6Header+payloadLen > len(raw) {
		return src, dst, nil, ErrTruncated
	}
	switch next := raw[6]; next {
	case protoUDP:
	case protoV6Frag:
		return src, dst, nil, ErrFragment
	case 0, 43, 50, 51, 60, 135, 139, 140, 253, 254:
		return src, dst, nil, ErrUnsupported
	default:
		return src, dst, nil, ErrNotUDP
	}
	src = netip.AddrFrom16([16]byte(raw[8:24]))
	dst = netip.AddrFrom16([16]byte(raw[24:40]))
	// IPv4-mapped addresses are rejected, not unmapped: unmapping would let an IPv6 packet open an IPv4 grant,
	// bypassing IPv4 spoofing filters.
	if src.Is4In6() || dst.Is4In6() {
		return netip.Addr{}, netip.Addr{}, nil, ErrUnsupported
	}
	return src, dst, raw[ipv6Header : ipv6Header+payloadLen], nil
}
