// Package model holds the value types shared by kapand packages; it depends only on the standard library.
package model

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Proto is a transport protocol, valued as its IANA protocol number.
type Proto uint8

// Supported protocols.
const (
	TCP Proto = 6
	UDP Proto = 17
)

// String returns the lower-case protocol name.
func (p Proto) String() string {
	switch p {
	case TCP:
		return "tcp"
	case UDP:
		return "udp"
	}
	return "proto(" + strconv.Itoa(int(p)) + ")"
}

// Valid reports whether p is a protocol kapand can open ports for.
func (p Proto) Valid() bool { return p == TCP || p == UDP }

// ParseProto parses "tcp" or "udp" (case-insensitive).
func ParseProto(s string) (Proto, error) {
	switch strings.ToLower(s) {
	case "tcp":
		return TCP, nil
	case "udp":
		return UDP, nil
	}
	return 0, fmt.Errorf("unknown protocol %q (want tcp or udp)", s)
}

// PortSpec is a protocol/port pair written "tcp/22".
type PortSpec struct {
	Proto Proto
	Port  uint16
}

// String returns the "proto/port" form.
func (p PortSpec) String() string { return p.Proto.String() + "/" + strconv.Itoa(int(p.Port)) }

// ParsePortSpec parses "tcp/22". A bare "22" means tcp/22.
func ParsePortSpec(s string) (PortSpec, error) {
	proto, port := "tcp", s
	if i := strings.IndexByte(s, '/'); i >= 0 {
		proto, port = s[:i], s[i+1:]
	}
	p, err := ParseProto(proto)
	if err != nil {
		return PortSpec{}, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil || n == 0 {
		return PortSpec{}, fmt.Errorf("invalid port %q (want 1-65535)", port)
	}
	return PortSpec{Proto: p, Port: uint16(n)}, nil
}

// MarshalText implements encoding.TextMarshaler.
func (p PortSpec) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (p *PortSpec) UnmarshalText(b []byte) error {
	v, err := ParsePortSpec(string(b))
	if err != nil {
		return err
	}
	*p = v
	return nil
}

// Grant is a temporary opening of a protected port for one source address.
type Grant struct {
	Addr    netip.Addr `json:"addr"`
	Port    PortSpec   `json:"port"`
	Client  string     `json:"client"` // "" if unknown, e.g. read back from the kernel
	Expires time.Time  `json:"expires"`
}

// TarpitConn is a connection currently held by the tarpit.
type TarpitConn struct {
	Addr      netip.Addr `json:"addr"`
	LocalPort uint16     `json:"local_port"`
	Mode      string     `json:"mode"` // "ssh", "http" or "drip"
	Since     time.Time  `json:"since"`
	BytesSent uint64     `json:"bytes_sent"`
}

// Counters are totals since daemon start.
type Counters struct {
	SPAReceived     uint64 `json:"spa_received"`      // datagrams on the SPA port
	SPAAccepted     uint64 `json:"spa_accepted"`      // knocks that produced a grant
	SPARejected     uint64 `json:"spa_rejected"`      // all other datagrams
	SPAReplayed     uint64 `json:"spa_replayed"`      // subset of rejected: authentic but replayed
	TarpitAccepted  uint64 `json:"tarpit_accepted"`   // connections held
	TarpitRefused   uint64 `json:"tarpit_refused"`    // connections closed at once at a limit
	TarpitBytesSent uint64 `json:"tarpit_bytes_sent"` // bytes sent to tarpit connections
	TarpitSeconds   uint64 `json:"tarpit_seconds"`    // seconds held, closed connections only
	DroppedPackets  uint64 `json:"dropped_packets"`   // kernel counter
}

// Status is the snapshot served to `kapan status` and the TUI.
type Status struct {
	Version   string     `json:"version"`
	Started   time.Time  `json:"started"`
	Now       time.Time  `json:"now"`
	Protected []PortSpec `json:"protected"`
	// ProtectedNames maps a PortSpec string such as "tcp/22" to its configured label.
	ProtectedNames map[string]string `json:"protected_names,omitempty"`
	Grants         []Grant           `json:"grants"`
	Tarpit         []TarpitConn      `json:"tarpit"`
	TarpitMax      int               `json:"tarpit_max"`
	Counters       Counters          `json:"counters"`
}

// PortLabel returns "tcp/22 (ssh)" for a labelled port and "tcp/22" otherwise.
func (s Status) PortLabel(p PortSpec) string {
	if name := s.ProtectedNames[p.String()]; name != "" {
		return p.String() + " (" + name + ")"
	}
	return p.String()
}
