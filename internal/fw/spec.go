//go:build linux

package fw

import (
	"cmp"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"github.com/efefdev/kapand/internal/config"
	"github.com/efefdev/kapand/internal/model"
)

// DefaultTable is the table name used when the config leaves it empty.
const DefaultTable = "kapand"

// loopback is always trusted so local traffic never depends on a knock.
const loopback = "lo"

// maxRateLimit keeps the burst (2*RateLimit) within the kernel's u32 and a typo from disabling the limiter.
const maxRateLimit = 1_000_000

// ifNameSize is IFNAMSIZ, which includes the trailing NUL.
const ifNameSize = 16

// Spec is everything the firewall layer needs to build the table.
type Spec struct {
	Table             string
	SPAPort           uint16 // UDP port knocks arrive on
	NFLogGroup        uint16 // NFLOG group knocks are copied to
	RateLimit         uint32 // knocks per second copied to NFLOG, from all sources together
	RateLimitPerSrc   uint32 // knocks per second from one IPv4 address or IPv6 /64
	Protected         []model.PortSpec
	TrustedInterfaces []string // never filtered; "lo" is always added
	StaticAllow       []netip.Prefix
}

// SpecFromConfig extracts the firewall settings from a loaded config.
// It does not validate; New does.
func SpecFromConfig(c *config.Config) Spec {
	s := Spec{
		Table:             c.Firewall.Table,
		SPAPort:           c.SPA.Port,
		NFLogGroup:        c.SPA.NFLogGroup,
		RateLimit:         c.SPA.RateLimit,
		RateLimitPerSrc:   c.SPA.RateLimitPerSource,
		TrustedInterfaces: slices.Clone(c.Firewall.TrustedInterfaces),
		StaticAllow:       slices.Clone(c.Firewall.StaticAllow),
	}
	if s.Table == "" {
		s.Table = DefaultTable
	}
	for _, p := range c.Protected {
		s.Protected = append(s.Protected, p.Port)
	}
	return s
}

// normalized is a validated Spec in canonical form, so equivalent specs produce the same ruleset.
type normalized struct {
	table     string
	spaPort   uint16
	logGroup  uint16
	rateLimit uint32
	perSrc    uint32
	protected []model.PortSpec
	trusted   []string
	static4   []netip.Prefix
	static6   []netip.Prefix
}

func (n *normalized) isProtected(p model.PortSpec) bool {
	_, ok := slices.BinarySearchFunc(n.protected, p, comparePortSpec)
	return ok
}

func comparePortSpec(a, b model.PortSpec) int {
	if c := cmp.Compare(a.Proto, b.Proto); c != 0 {
		return c
	}
	return cmp.Compare(a.Port, b.Port)
}

// validTableName refuses anything shell- or option-like because the name reaches the systemd-run command line.
func validTableName(name string) error {
	if name == "" {
		return errors.New("table name is empty")
	}
	if len(name) > 64 {
		return fmt.Errorf("table name %q is longer than 64 characters", name)
	}
	for i, r := range name {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case i > 0 && (r >= '0' && r <= '9' || r == '_' || r == '-'):
		default:
			return fmt.Errorf("table name %q: use letters, digits, '_' and '-', starting with a letter", name)
		}
	}
	return nil
}

func validIfName(name string) error {
	if name == "" {
		return errors.New("empty interface name")
	}
	if len(name) >= ifNameSize {
		return fmt.Errorf("interface name %q is longer than %d bytes", name, ifNameSize-1)
	}
	if strings.ContainsAny(name, "*/ \t\n\x00:") {
		// No wildcards: an exact set is easier to audit.
		return fmt.Errorf("interface name %q: wildcards and '/', ':', whitespace are not allowed; list each interface by its exact name", name)
	}
	return nil
}

// normalizePrefix masks p and maps IPv4-mapped IPv6 prefixes (n >= 96) to IPv4, since mapped addresses never appear on the wire.
func normalizePrefix(p netip.Prefix) (netip.Prefix, error) {
	if !p.IsValid() {
		return netip.Prefix{}, fmt.Errorf("invalid prefix %v", p)
	}
	a := p.Addr()
	if a.Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("prefix %v: zones are not allowed", p)
	}
	if a.Is4In6() {
		if p.Bits() < 96 {
			return netip.Prefix{}, fmt.Errorf("prefix %v mixes IPv4-mapped and native IPv6 space", p)
		}
		p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
	}
	if p.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("prefix %v would exempt every source address and make all protected ports public", p)
	}
	return p.Masked(), nil
}

func (s Spec) normalize() (*normalized, error) {
	if err := validTableName(s.Table); err != nil {
		return nil, err
	}
	if s.SPAPort == 0 {
		return nil, errors.New("SPA port must not be 0")
	}
	if s.RateLimit == 0 || s.RateLimit > maxRateLimit {
		return nil, fmt.Errorf("rate limit %d out of range (1-%d)", s.RateLimit, maxRateLimit)
	}
	if s.RateLimitPerSrc == 0 || s.RateLimitPerSrc > s.RateLimit {
		return nil, fmt.Errorf("per-source rate limit %d out of range (1-%d)", s.RateLimitPerSrc, s.RateLimit)
	}
	n := &normalized{
		table:     s.Table,
		spaPort:   s.SPAPort,
		logGroup:  s.NFLogGroup,
		rateLimit: s.RateLimit,
		perSrc:    s.RateLimitPerSrc,
	}

	for _, p := range s.Protected {
		if !p.Proto.Valid() {
			return nil, fmt.Errorf("protected port %v: protocol must be tcp or udp", p)
		}
		if p.Port == 0 {
			return nil, fmt.Errorf("protected port %v: port must not be 0", p)
		}
		if p.Proto == model.UDP && p.Port == s.SPAPort {
			// The knock rules drop the SPA port before the protected-port check, so it could never be opened.
			return nil, fmt.Errorf("protected port %v is the SPA port", p)
		}
		n.protected = append(n.protected, p)
	}
	slices.SortFunc(n.protected, comparePortSpec)
	n.protected = slices.Compact(n.protected)

	n.trusted = []string{loopback}
	for _, name := range s.TrustedInterfaces {
		if err := validIfName(name); err != nil {
			return nil, fmt.Errorf("trusted interface: %w", err)
		}
		n.trusted = append(n.trusted, name)
	}
	slices.Sort(n.trusted)
	n.trusted = slices.Compact(n.trusted)

	for _, p := range s.StaticAllow {
		np, err := normalizePrefix(p)
		if err != nil {
			return nil, fmt.Errorf("static allow: %w", err)
		}
		if np.Addr().Is4() {
			n.static4 = append(n.static4, np)
		} else {
			n.static6 = append(n.static6, np)
		}
	}
	sortPrefixes := func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return cmp.Compare(a.Bits(), b.Bits())
	}
	slices.SortFunc(n.static4, sortPrefixes)
	slices.SortFunc(n.static6, sortPrefixes)
	n.static4 = slices.Compact(n.static4)
	n.static6 = slices.Compact(n.static6)
	return n, nil
}
