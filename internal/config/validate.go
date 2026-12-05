package config

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/efefdev/kapand/internal/events"
	"github.com/efefdev/kapand/internal/model"
	"github.com/efefdev/kapand/internal/spa"
)

const (
	defaultTimeWindow     = 30 * time.Second
	defaultDefaultGrant   = 30 * time.Second
	defaultMaxGrant       = time.Hour
	defaultTarpitInterval = 10 * time.Second
	defaultAlertCooldown  = 5 * time.Minute

	minTimeWindow = time.Second
	maxTimeWindow = 5 * time.Minute

	// maxGrantLimit is the wire format maximum: a 16-bit number of seconds.
	maxGrantLimit = 65535 * time.Second

	minTarpitInterval = 100 * time.Millisecond
	maxTarpitInterval = 10 * time.Minute

	maxRateLimit = 10000
	maxTarpitCap = 65536

	// ifNameMax is IFNAMSIZ-1: the longest interface name the kernel accepts.
	ifNameMax = 15
)

var tableName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,31}$`)

// knownEvents mirrors the event kinds in package events; add new kinds here too.
var knownEvents = map[events.Kind]struct{}{
	events.DaemonStarted:  {},
	events.DaemonStopping: {},
	events.GrantIssued:    {},
	events.GrantRevoked:   {},
	events.SPARejected:    {},
	events.SPAReplay:      {},
	events.TarpitOpened:   {},
	events.TarpitClosed:   {},
	events.TarpitPressure: {},
	events.ConfigReloaded: {},
	events.Error:          {},
}

// fmtDur renders d without time.Duration.String's trailing zero units.
func fmtDur(d Duration) string {
	s := d.D().String()
	if strings.HasSuffix(s, "m0s") {
		s = strings.TrimSuffix(s, "0s")
	}
	if strings.HasSuffix(s, "h0m") {
		s = strings.TrimSuffix(s, "0m")
	}
	return s
}

// Validate checks every setting and reports all problems at once, each naming its TOML key.
// It also normalises static_allow prefixes in place.
func (c *Config) Validate() error {
	if c == nil {
		return errNoConfig
	}
	v := &validator{}
	v.spa(&c.SPA)
	v.firewall(&c.Firewall)
	v.protected(c)
	v.tarpit(c)
	v.ipc(&c.IPC)
	v.alert(&c.Alert)
	if len(v.errs) == 0 {
		return nil
	}
	return fmt.Errorf("config: invalid:\n%w", errors.Join(v.errs...))
}

type validator struct{ errs []error }

func (v *validator) add(key, format string, args ...any) {
	v.errs = append(v.errs, fmt.Errorf("%s: %s", key, fmt.Sprintf(format, args...)))
}

func (v *validator) spa(s *SPA) {
	if s.Port == 0 {
		v.add("spa.port", "must not be 0")
	}
	if s.NFLogGroup < 1 {
		v.add("spa.nflog_group", "must be at least 1 (got %d)", s.NFLogGroup)
	}
	if s.RateLimit < 1 || s.RateLimit > maxRateLimit {
		v.add("spa.rate_limit", "must be between 1 and %d (got %d)", maxRateLimit, s.RateLimit)
	}
	if s.TimeWindow.D() < minTimeWindow || s.TimeWindow.D() > maxTimeWindow {
		v.add("spa.time_window", "must be between 1s and 5m (got %s)", fmtDur(s.TimeWindow))
	}
	// One enrolled key at rate_limit knocks a second must not be able to fill the replay cache.
	if s.RateLimit >= 1 && s.RateLimit <= maxRateLimit &&
		s.TimeWindow.D() >= minTimeWindow && s.TimeWindow.D() <= maxTimeWindow {
		retain := spa.ReplayRetention(s.TimeWindow.D())
		if uint64(s.RateLimit)*uint64(retain/time.Second) > spa.ReplayCapacity {
			v.add("spa.rate_limit", "rate_limit x (2 x time_window + 5s) must not exceed the replay cache capacity of %d knocks, or one key could fill it and lock out every other client; with spa.time_window = %s the largest acceptable spa.rate_limit is %d (got %d)",
				spa.ReplayCapacity, fmtDur(s.TimeWindow), spa.ReplayCapacity/uint64(retain/time.Second), s.RateLimit)
		}
	}
	if s.DefaultGrant.D() < time.Second {
		v.add("spa.default_grant", "must be at least 1s (got %s)", fmtDur(s.DefaultGrant))
	}
	switch {
	case s.MaxGrant.D() < s.DefaultGrant.D():
		v.add("spa.max_grant", "must not be shorter than spa.default_grant (got %s, default_grant is %s)",
			fmtDur(s.MaxGrant), fmtDur(s.DefaultGrant))
	case s.MaxGrant.D() > maxGrantLimit:
		v.add("spa.max_grant", "must be at most 65535s, the most the wire format can carry (got %s)", fmtDur(s.MaxGrant))
	}
	if !filepath.IsAbs(s.ServerKeyFile) {
		v.add("spa.server_key_file", "must be an absolute path (got %q)", s.ServerKeyFile)
	}
	if !filepath.IsAbs(s.KeysDir) {
		v.add("spa.keys_dir", "must be an absolute path (got %q)", s.KeysDir)
	}
}

func (v *validator) firewall(f *Firewall) {
	if !tableName.MatchString(f.Table) {
		v.add("firewall.table", "must match %s (got %q)", tableName, f.Table)
	}

	seen := make(map[string]bool, len(f.TrustedInterfaces))
	for i, name := range f.TrustedInterfaces {
		key := fmt.Sprintf("firewall.trusted_interfaces[%d]", i)
		switch {
		case len(name) < 1 || len(name) > ifNameMax:
			v.add(key, "interface name must be 1 to %d bytes (got %q)", ifNameMax, name)
		case strings.ContainsRune(name, '/'):
			v.add(key, "interface name must not contain '/' (got %q)", name)
		case strings.IndexFunc(name, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0:
			v.add(key, "interface name must not contain whitespace or control characters (got %q)", name)
		case seen[name]:
			v.add(key, "duplicate interface %q", name)
		}
		seen[name] = true
	}

	var out []netip.Prefix
	seenPfx := make(map[netip.Prefix]bool, len(f.StaticAllow))
	for i, p := range f.StaticAllow {
		if !p.IsValid() {
			v.add(fmt.Sprintf("firewall.static_allow[%d]", i), "invalid prefix")
			continue
		}
		m := p.Masked()
		if seenPfx[m] {
			continue
		}
		seenPfx[m] = true
		out = append(out, m)
	}
	if len(out) > 0 {
		f.StaticAllow = out
	}
}

func (v *validator) protected(c *Config) {
	seen := make(map[model.PortSpec]bool, len(c.Protected))
	for i, p := range c.Protected {
		key := fmt.Sprintf("protected[%d].port", i)
		switch {
		case !p.Port.Proto.Valid():
			v.add(key, "protocol must be tcp or udp (got %q)", p.Port.String())
		case p.Port.Port == 0:
			v.add(key, "port must not be 0")
		case seen[p.Port]:
			v.add(key, "%s is listed more than once", p.Port)
		case p.Port.Proto == model.UDP && p.Port.Port == c.SPA.Port:
			v.add(key, "%s is the SPA knock port (spa.port) and cannot be protected", p.Port)
		}
		seen[p.Port] = true
	}
}

func (v *validator) tarpit(c *Config) {
	t := &c.Tarpit
	if t.Enabled {
		v.tarpitLimits(t)
		if len(t.Traps) == 0 {
			v.add("tarpit.trap", "at least one [[tarpit.trap]] is required when tarpit.enabled is true")
		}
	} else {
		// A disabled tarpit may keep half-finished settings, but impossible values are still reported.
		if t.MaxConns < 0 {
			v.add("tarpit.max_conns", "must not be negative (got %d)", t.MaxConns)
		}
		if t.MaxPerIP < 0 {
			v.add("tarpit.max_per_ip", "must not be negative (got %d)", t.MaxPerIP)
		}
		if t.Interval.D() < 0 {
			v.add("tarpit.interval", "must not be negative (got %s)", fmtDur(t.Interval))
		}
		if t.MaxHold.D() < 0 {
			v.add("tarpit.max_hold", "must not be negative (got %s)", fmtDur(t.MaxHold))
		}
		if math.IsNaN(t.PressureRatio) || t.PressureRatio < 0 || t.PressureRatio > 1 {
			v.add("tarpit.pressure_ratio", "must be a number between 0 and 1 (got %v)", t.PressureRatio)
		}
	}

	if t.Listen != "" {
		if _, err := netip.ParseAddr(t.Listen); err != nil {
			v.add("tarpit.listen", "must be empty or an IP address (got %q)", t.Listen)
		}
	}

	protectedTCP := make(map[uint16]bool)
	for _, p := range c.Protected {
		if p.Port.Proto == model.TCP {
			protectedTCP[p.Port.Port] = true
		}
	}
	seen := make(map[uint16]bool, len(t.Traps))
	for i, tr := range t.Traps {
		pk := fmt.Sprintf("tarpit.trap[%d].port", i)
		switch {
		case tr.Port == 0:
			v.add(pk, "must not be 0")
		case seen[tr.Port]:
			v.add(pk, "trap port %d is listed more than once", tr.Port)
		case t.Enabled && protectedTCP[tr.Port]:
			v.add(pk, "trap port %d is also a protected tcp port; a trap would shadow the real service", tr.Port)
		}
		seen[tr.Port] = true
		switch tr.Mode {
		case ModeSSH, ModeHTTP, ModeDrip:
		default:
			v.add(fmt.Sprintf("tarpit.trap[%d].mode", i), "must be %q, %q or %q (got %q)", ModeSSH, ModeHTTP, ModeDrip, tr.Mode)
		}
	}
}

func (v *validator) tarpitLimits(t *Tarpit) {
	if t.MaxConns < 1 || t.MaxConns > maxTarpitCap {
		v.add("tarpit.max_conns", "must be between 1 and %d (got %d)", maxTarpitCap, t.MaxConns)
	}
	if t.MaxPerIP < 1 || (t.MaxConns >= 1 && t.MaxPerIP > t.MaxConns) {
		v.add("tarpit.max_per_ip", "must be between 1 and tarpit.max_conns (got %d, max_conns is %d)", t.MaxPerIP, t.MaxConns)
	}
	if t.Interval.D() < minTarpitInterval || t.Interval.D() > maxTarpitInterval {
		v.add("tarpit.interval", "must be between 100ms and 10m (got %s)", fmtDur(t.Interval))
	}
	if t.MaxHold.D() != 0 && t.MaxHold.D() < t.Interval.D() {
		v.add("tarpit.max_hold", "must be 0 (hold forever) or at least tarpit.interval (got %s, interval is %s)",
			fmtDur(t.MaxHold), fmtDur(t.Interval))
	}
	if math.IsNaN(t.PressureRatio) || t.PressureRatio <= 0 || t.PressureRatio > 1 {
		v.add("tarpit.pressure_ratio", "must be greater than 0 and at most 1 (got %v)", t.PressureRatio)
	}
}

func (v *validator) ipc(i *IPC) {
	if !filepath.IsAbs(i.Socket) {
		v.add("ipc.socket", "must be an absolute path (got %q)", i.Socket)
	}
}

func (v *validator) alert(a *Alert) {
	if a.Cooldown.D() < 0 {
		v.add("alert.cooldown", "must not be negative (got %s)", fmtDur(a.Cooldown))
	}
	for i, e := range a.Events {
		if _, ok := knownEvents[events.Kind(e)]; !ok {
			v.add(fmt.Sprintf("alert.events[%d]", i), "unknown event kind %q", e)
		}
	}
	if a.Webhook.URL != "" {
		u, err := url.Parse(a.Webhook.URL)
		switch {
		case err != nil:
			v.add("alert.webhook.url", "not a valid URL: %v", urlErr(err))
		case u.Scheme != "http" && u.Scheme != "https":
			v.add("alert.webhook.url", "must be an absolute http or https URL")
		case u.Host == "":
			v.add("alert.webhook.url", "must be an absolute http or https URL with a host")
		}
	}
	tg := a.Telegram
	if (tg.BotToken == "") != (tg.ChatID == "") {
		if tg.BotToken == "" {
			v.add("alert.telegram.bot_token", "required when alert.telegram.chat_id is set")
		} else {
			v.add("alert.telegram.chat_id", "required when alert.telegram.bot_token is set")
		}
	}
}

// urlErr drops the URL from a url.Error, since it may embed a secret.
func urlErr(err error) error {
	if ue, ok := err.(*url.Error); ok {
		return ue.Err
	}
	return err
}
