//go:build linux

package fw

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"github.com/efefdev/kapand/internal/config"
	"github.com/efefdev/kapand/internal/model"
)

var (
	tcp22    = model.PortSpec{Proto: model.TCP, Port: 22}
	udp51820 = model.PortSpec{Proto: model.UDP, Port: 51820}
)

func validSpec() Spec {
	return Spec{Table: "kapand", SPAPort: 62201, NFLogGroup: 42, RateLimit: 20, RateLimitPerSrc: 5, Protected: []model.PortSpec{tcp22}}
}

func TestSpecValidation(t *testing.T) {
	tests := []struct {
		name   string
		modify func(*Spec)
		errSub string // "" = valid
	}{
		{"valid", func(*Spec) {}, ""},
		{"empty protected is valid", func(s *Spec) { s.Protected = nil }, ""},
		{"empty table", func(s *Spec) { s.Table = "" }, "empty"},
		{"table with space", func(s *Spec) { s.Table = "kap and" }, "letters"},
		{"table starting with dash", func(s *Spec) { s.Table = "-x" }, "letters"},
		{"table option-like", func(s *Spec) { s.Table = "--now" }, "letters"},
		{"table too long", func(s *Spec) { s.Table = strings.Repeat("a", 65) }, "longer"},
		{"zero SPA port", func(s *Spec) { s.SPAPort = 0 }, "SPA port"},
		{"zero rate", func(s *Spec) { s.RateLimit = 0 }, "rate limit"},
		{"huge rate", func(s *Spec) { s.RateLimit = maxRateLimit + 1 }, "rate limit"},
		{"zero per-source rate", func(s *Spec) { s.RateLimitPerSrc = 0 }, "per-source"},
		{"per-source above global", func(s *Spec) { s.RateLimitPerSrc = 21 }, "per-source"},
		{"per-source equal to global", func(s *Spec) { s.RateLimitPerSrc = 20 }, ""},
		{"bad proto", func(s *Spec) { s.Protected = []model.PortSpec{{Proto: 1, Port: 22}} }, "tcp or udp"},
		{"port zero", func(s *Spec) { s.Protected = []model.PortSpec{{Proto: model.TCP}} }, "must not be 0"},
		{"udp SPA port protected", func(s *Spec) { s.Protected = []model.PortSpec{{Proto: model.UDP, Port: 62201}} }, "SPA port"},
		{"tcp on SPA port number is fine", func(s *Spec) { s.Protected = []model.PortSpec{{Proto: model.TCP, Port: 62201}} }, ""},
		{"wildcard iface", func(s *Spec) { s.TrustedInterfaces = []string{"wg*"} }, "wildcards"},
		{"long iface", func(s *Spec) { s.TrustedInterfaces = []string{"abcdefghijklmnop"} }, "longer"},
		{"empty iface", func(s *Spec) { s.TrustedInterfaces = []string{""} }, "empty"},
		{"zero prefix v4", func(s *Spec) { s.StaticAllow = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")} }, "every source"},
		{"zero prefix v6", func(s *Spec) { s.StaticAllow = []netip.Prefix{netip.MustParsePrefix("::/0")} }, "every source"},
		{"mapped zero prefix", func(s *Spec) { s.StaticAllow = []netip.Prefix{netip.MustParsePrefix("::ffff:0.0.0.0/96")} }, "every source"},
		{"mapped short prefix", func(s *Spec) { s.StaticAllow = []netip.Prefix{netip.MustParsePrefix("::ffff:0.0.0.0/80")} }, "mixes"},
		{"invalid prefix", func(s *Spec) { s.StaticAllow = []netip.Prefix{{}} }, "invalid"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := validSpec()
			tt.modify(&s)
			_, err := s.normalize()
			if tt.errSub == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tt.errSub) {
				t.Fatalf("error = %v, want one containing %q", err, tt.errSub)
			}
		})
	}
}

func TestNormalize(t *testing.T) {
	s := validSpec()
	s.Protected = []model.PortSpec{udp51820, tcp22, tcp22}
	s.TrustedInterfaces = []string{"wg0", "lo", "tailscale0", "wg0"}
	s.StaticAllow = []netip.Prefix{
		netip.MustParsePrefix("10.1.2.3/8"),
		netip.MustParsePrefix("::ffff:192.0.2.0/120"),
		netip.MustParsePrefix("2001:db8::1/32"),
		netip.MustParsePrefix("10.0.0.0/8"),
	}
	n, err := s.normalize()
	if err != nil {
		t.Fatal(err)
	}
	if want := []model.PortSpec{tcp22, udp51820}; !slices.Equal(n.protected, want) {
		t.Errorf("protected = %v, want %v", n.protected, want)
	}
	if want := []string{"lo", "tailscale0", "wg0"}; !slices.Equal(n.trusted, want) {
		t.Errorf("trusted = %v, want %v", n.trusted, want)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.0/24")}; !slices.Equal(n.static4, want) {
		t.Errorf("static4 = %v, want %v", n.static4, want)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")}; !slices.Equal(n.static6, want) {
		t.Errorf("static6 = %v, want %v", n.static6, want)
	}
	if !n.isProtected(tcp22) || !n.isProtected(udp51820) || n.isProtected(model.PortSpec{Proto: model.UDP, Port: 22}) {
		t.Error("isProtected gives wrong answers")
	}

	n, err = validSpec().normalize()
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(n.trusted, []string{"lo"}) {
		t.Errorf("trusted = %v, want [lo]", n.trusted)
	}
}

func TestSpecFromConfig(t *testing.T) {
	c := &config.Config{
		SPA:       config.SPA{Port: 1234, NFLogGroup: 7, RateLimit: 5, RateLimitPerSource: 3},
		Firewall:  config.Firewall{TrustedInterfaces: []string{"tailscale0"}, StaticAllow: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}},
		Protected: []config.Protect{{Port: tcp22, Name: "ssh"}, {Port: udp51820}},
	}
	s := SpecFromConfig(c)
	if s.Table != DefaultTable || s.SPAPort != 1234 || s.NFLogGroup != 7 || s.RateLimit != 5 || s.RateLimitPerSrc != 3 {
		t.Errorf("scalar fields wrong: %+v", s)
	}
	if !slices.Equal(s.Protected, []model.PortSpec{tcp22, udp51820}) {
		t.Errorf("protected = %v", s.Protected)
	}
	if !slices.Equal(s.TrustedInterfaces, []string{"tailscale0"}) || len(s.StaticAllow) != 1 {
		t.Errorf("trusted/static wrong: %+v", s)
	}
	s.TrustedInterfaces[0] = "x"
	if c.Firewall.TrustedInterfaces[0] != "tailscale0" {
		t.Error("SpecFromConfig aliases the config slice")
	}
	c.Firewall.Table = "other"
	if SpecFromConfig(c).Table != "other" {
		t.Error("explicit table name ignored")
	}
}

func TestNewRejectsInvalidSpec(t *testing.T) {
	if _, err := New(Spec{}, nil); err == nil {
		t.Fatal("New accepted an empty spec")
	}
	f, err := New(validSpec(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if f.spec.table != "kapand" {
		t.Errorf("table = %q", f.spec.table)
	}
}
