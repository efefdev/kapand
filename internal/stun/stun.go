// Package stun is a minimal STUN (RFC 8489) client that learns this host's public address with a Binding request.
package stun

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"
)

const (
	headerLen   = 20
	magicCookie = 0x2112A442
	maxPacket   = 2048

	typeBindingRequest = 0x0001
	typeBindingSuccess = 0x0101
	typeBindingError   = 0x0111

	attrMappedAddress    = 0x0001
	attrXORMappedAddress = 0x0020
	attrErrorCode        = 0x0009
)

// TxID is a STUN transaction ID.
type TxID [12]byte

// Errors returned by Parse.
var (
	ErrMalformed   = errors.New("malformed STUN message")
	ErrWrongTxID   = errors.New("STUN response for a different transaction")
	ErrNoAddress   = errors.New("STUN response has no mapped address")
	ErrUnknownAttr = errors.New("STUN response has an unknown comprehension-required attribute")
)

// Attributes of RFC 3489/5389/8489 that a client may see and ignore.
var ignorable = map[uint16]bool{
	0x0004: true, // SOURCE-ADDRESS
	0x0005: true, // CHANGED-ADDRESS
	0x0008: true, // MESSAGE-INTEGRITY
	0x001C: true, // MESSAGE-INTEGRITY-SHA256
}

// NewTxID returns a random transaction ID.
func NewTxID() (TxID, error) {
	var id TxID
	_, err := rand.Read(id[:])
	return id, err
}

// BindingRequest encodes a Binding request with no attributes.
func BindingRequest(id TxID) []byte {
	b := make([]byte, headerLen)
	binary.BigEndian.PutUint16(b[0:], typeBindingRequest)
	binary.BigEndian.PutUint32(b[4:], magicCookie)
	copy(b[8:], id[:])
	return b
}

// Parse decodes a Binding success response and returns the mapped address, preferring XOR-MAPPED-ADDRESS.
func Parse(msg []byte, id TxID) (netip.AddrPort, error) {
	var zero netip.AddrPort
	if len(msg) < headerLen || len(msg) > maxPacket {
		return zero, fmt.Errorf("%w: length %d", ErrMalformed, len(msg))
	}
	typ := binary.BigEndian.Uint16(msg[0:])
	n := int(binary.BigEndian.Uint16(msg[2:]))
	if typ&0xC000 != 0 || n%4 != 0 || headerLen+n != len(msg) {
		return zero, fmt.Errorf("%w: bad header", ErrMalformed)
	}
	if binary.BigEndian.Uint32(msg[4:]) != magicCookie {
		return zero, fmt.Errorf("%w: bad magic cookie", ErrMalformed)
	}
	if TxID(msg[8:20]) != id {
		return zero, ErrWrongTxID
	}

	var xor, mapped netip.AddrPort
	var haveXOR, haveMapped bool
	var errCode int
	body := msg[headerLen:]
	for len(body) > 0 {
		if len(body) < 4 {
			return zero, fmt.Errorf("%w: truncated attribute header", ErrMalformed)
		}
		at := binary.BigEndian.Uint16(body[0:])
		al := int(binary.BigEndian.Uint16(body[2:]))
		padded := (al + 3) &^ 3
		if 4+padded > len(body) {
			return zero, fmt.Errorf("%w: attribute overruns message", ErrMalformed)
		}
		val := body[4 : 4+al]
		body = body[4+padded:]

		switch at {
		case attrXORMappedAddress:
			if haveXOR {
				continue
			}
			ap, err := parseAddress(val, true, id)
			if err != nil {
				return zero, err
			}
			xor, haveXOR = ap, true
		case attrMappedAddress:
			if haveMapped {
				continue
			}
			ap, err := parseAddress(val, false, id)
			if err != nil {
				return zero, err
			}
			mapped, haveMapped = ap, true
		case attrErrorCode:
			if al >= 4 {
				errCode = int(val[2]&7)*100 + int(val[3])
			}
		default:
			if at < 0x8000 && !ignorable[at] {
				return zero, fmt.Errorf("%w: 0x%04x", ErrUnknownAttr, at)
			}
		}
	}

	switch {
	case typ == typeBindingError:
		return zero, fmt.Errorf("STUN server returned error %d", errCode)
	case typ != typeBindingSuccess:
		return zero, fmt.Errorf("%w: type 0x%04x", ErrMalformed, typ)
	case haveXOR:
		return xor, nil
	case haveMapped:
		return mapped, nil
	}
	return zero, ErrNoAddress
}

func parseAddress(v []byte, xor bool, id TxID) (netip.AddrPort, error) {
	var zero netip.AddrPort
	if len(v) < 4 {
		return zero, fmt.Errorf("%w: short address attribute", ErrMalformed)
	}
	var size int
	switch v[1] {
	case 1:
		size = 4
	case 2:
		size = 16
	default:
		return zero, fmt.Errorf("%w: address family %d", ErrMalformed, v[1])
	}
	if len(v) != 4+size {
		return zero, fmt.Errorf("%w: address attribute length %d", ErrMalformed, len(v))
	}
	port := binary.BigEndian.Uint16(v[2:])
	raw := append([]byte(nil), v[4:]...)
	if xor {
		port ^= magicCookie >> 16
		var mask [16]byte
		binary.BigEndian.PutUint32(mask[:], magicCookie)
		copy(mask[4:], id[:])
		for i := range raw {
			raw[i] ^= mask[i]
		}
	}
	addr, _ := netip.AddrFromSlice(raw)
	if addr.IsUnspecified() || port == 0 {
		return zero, fmt.Errorf("%w: unspecified address or port", ErrMalformed)
	}
	return netip.AddrPortFrom(addr, port), nil
}

var (
	tries   = 3
	timeout = 500 * time.Millisecond
)

// Discover asks the STUN server (host:port) for this host's public address over network ("udp4" or "udp6").
func Discover(ctx context.Context, network, server string) (netip.Addr, error) {
	family := "ip4"
	if network == "udp6" {
		family = "ip6"
	} else if network != "udp4" {
		return netip.Addr{}, fmt.Errorf("stun: unsupported network %q", network)
	}
	host, port, err := net.SplitHostPort(server)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("stun: %w", err)
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, family, host)
	if err != nil || len(ips) == 0 {
		label := map[string]string{"ip4": "IPv4", "ip6": "IPv6"}[family]
		if ctx.Err() != nil {
			return netip.Addr{}, ctx.Err()
		}
		return netip.Addr{}, fmt.Errorf("STUN server %s has no %s address", host, label)
	}

	id, err := NewTxID()
	if err != nil {
		return netip.Addr{}, err
	}
	var lastErr error
	for _, ip := range ips {
		ap, err := query(ctx, network, net.JoinHostPort(ip.String(), port), id)
		if err == nil {
			return ap.Addr().Unmap(), nil
		}
		if ctx.Err() != nil {
			return netip.Addr{}, ctx.Err()
		}
		lastErr = err
	}
	return netip.Addr{}, lastErr
}

func query(ctx context.Context, network, addr string, id TxID) (netip.AddrPort, error) {
	var zero netip.AddrPort
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, addr)
	if err != nil {
		return zero, err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	req := BindingRequest(id)
	buf := make([]byte, maxPacket+1)
	for range tries {
		if _, err := conn.Write(req); err != nil {
			return zero, ctxOr(ctx, err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(timeout))
		for {
			n, err := conn.Read(buf)
			if err != nil {
				if ne, ok := err.(net.Error); ok && ne.Timeout() && ctx.Err() == nil {
					break
				}
				if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
					// ICMP port unreachable and similar: no point retrying.
					return zero, err
				}
				return zero, ctxOr(ctx, err)
			}
			ap, err := Parse(buf[:n], id)
			if err != nil {
				if errors.Is(err, ErrMalformed) || errors.Is(err, ErrWrongTxID) {
					continue
				}
				return zero, err
			}
			return ap, nil
		}
	}
	return zero, fmt.Errorf("no response from STUN server %s after %d tries", addr, tries)
}

func ctxOr(ctx context.Context, err error) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return err
}
