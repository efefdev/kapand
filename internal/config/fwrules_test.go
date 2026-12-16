//go:build linux

package config_test

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/efefdev/kapand/internal/config"
	"github.com/efefdev/kapand/internal/fw"
	"github.com/efefdev/kapand/internal/model"
)

// TestValidateMatchesFirewall feeds the same settings to config.Validate and fw.New: a config that loads must never
// be refused by the firewall layer, and the firewall rules are enforced as written.
func TestValidateMatchesFirewall(t *testing.T) {
	prefixes := func(ss ...string) func(*config.Config) {
		return func(c *config.Config) {
			for _, s := range ss {
				c.Firewall.StaticAllow = append(c.Firewall.StaticAllow, netip.MustParsePrefix(s))
			}
		}
	}
	table := func(s string) func(*config.Config) { return func(c *config.Config) { c.Firewall.Table = s } }
	iface := func(s string) func(*config.Config) {
		return func(c *config.Config) { c.Firewall.TrustedInterfaces = []string{s} }
	}
	protect := func(p model.PortSpec) func(*config.Config) {
		return func(c *config.Config) { c.Protected = []config.Protect{{Port: p}} }
	}
	tests := []struct {
		name string
		edit func(*config.Config)
		// stricter marks settings the firewall layer would accept but config refuses on purpose.
		stricter bool
	}{
		{name: "defaults", edit: func(*config.Config) {}},
		{name: "table plain", edit: table("kapand")},
		{name: "table one letter", edit: table("k")},
		{name: "table dash", edit: table("my-table")},
		{name: "table underscore", edit: table("my_table2")},
		{name: "table 64", edit: table(strings.Repeat("a", 64))},
		{name: "table 65", edit: table(strings.Repeat("a", 65))},
		{name: "table empty", edit: table(""), stricter: true}, // SpecFromConfig would fall back to the default name
		{name: "table underscore first", edit: table("_kapand")},
		{name: "table dash first", edit: table("-kapand")},
		{name: "table digit first", edit: table("1kapand")},
		{name: "table dot", edit: table("a.b")},
		{name: "table space", edit: table("a b")},
		{name: "table non-ascii", edit: table("kapänd")},
		{name: "iface plain", edit: iface("eth0")},
		{name: "iface dash dot", edit: iface("wg-1.10")},
		{name: "iface 15", edit: iface("abcdefghijklmno")},
		{name: "iface 16", edit: iface("abcdefghijklmnop")},
		{name: "iface empty", edit: iface("")},
		{name: "iface wildcard", edit: iface("wg*")},
		{name: "iface colon", edit: iface("eth0:1")},
		{name: "iface slash", edit: iface("a/b")},
		{name: "iface space", edit: iface("a b")},
		{name: "iface tab", edit: iface("a\tb")},
		{name: "iface newline", edit: iface("a\nb")},
		{name: "iface nul", edit: iface("a\x00b")},
		{name: "iface carriage return", edit: iface("a\rb"), stricter: true},
		{name: "iface duplicate", edit: func(c *config.Config) { c.Firewall.TrustedInterfaces = []string{"eth1", "eth1"} }, stricter: true},
		{name: "static v4", edit: prefixes("10.0.0.0/8")},
		{name: "static v4 host bits", edit: prefixes("10.1.2.3/8")},
		{name: "static v6", edit: prefixes("2001:db8::/32")},
		{name: "static mapped", edit: prefixes("::ffff:10.0.0.0/104")},
		{name: "static all v4", edit: prefixes("0.0.0.0/0")},
		{name: "static all v6", edit: prefixes("::/0")},
		{name: "static all mapped", edit: prefixes("::ffff:0.0.0.0/96")},
		{name: "static mixed mapped", edit: prefixes("::ffff:0.0.0.0/95")},
		{name: "static invalid", edit: func(c *config.Config) { c.Firewall.StaticAllow = []netip.Prefix{{}} }},
		{name: "spa port zero", edit: func(c *config.Config) { c.SPA.Port = 0 }},
		{name: "rate zero", edit: func(c *config.Config) { c.SPA.RateLimit = 0 }},
		{name: "rate above config cap", edit: func(c *config.Config) { c.SPA.RateLimit = 20000 }, stricter: true},
		{name: "per source zero", edit: func(c *config.Config) { c.SPA.RateLimitPerSource = 0 }},
		{name: "per source above rate", edit: func(c *config.Config) { c.SPA.RateLimit, c.SPA.RateLimitPerSource = 10, 11 }},
		{name: "protected tcp", edit: protect(model.PortSpec{Proto: model.TCP, Port: 22})},
		{name: "protected port zero", edit: protect(model.PortSpec{Proto: model.TCP})},
		{name: "protected bad proto", edit: protect(model.PortSpec{Port: 22})},
		{name: "protected knock port", edit: protect(model.PortSpec{Proto: model.UDP, Port: 62201})},
		{name: "protected tcp knock number", edit: protect(model.PortSpec{Proto: model.TCP, Port: 62201})},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c := config.Default()
			tc.edit(&c)
			_, fwErr := fw.New(fw.SpecFromConfig(&c), nil)
			cfgErr := c.Validate()
			switch {
			case fwErr != nil && cfgErr == nil:
				t.Fatalf("config accepts what the firewall refuses: %v", fwErr)
			case tc.stricter && cfgErr == nil:
				t.Fatalf("config should refuse this")
			case !tc.stricter && (fwErr == nil) != (cfgErr == nil):
				t.Fatalf("firewall err = %v, config err = %v", fwErr, cfgErr)
			}
		})
	}
}
