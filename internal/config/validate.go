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

	// defaultRateLimit costs about 5% of one core: a knock with an unknown key takes two X25519 operations, about 0.1 ms.
	defaultRateLimit          = 500
	defaultRateLimitPerSource = 5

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

	// tableNameMax matches the firewall layer's limit; the name also reaches a systemd-run command line.
	tableNameMax = 64
)

var tableName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]*$`)

// ValidationError lists every problem found in a configuration, each naming its TOML key.
type ValidationError struct {
	Problems []error
}

func (e *ValidationError) Error() string {
	lines := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		lines[i] = p.Error()
	}
	return "invalid configuration:\n" + strings.Join(lines, "\n")
}

func (e *ValidationError) Unwrap() []error { return e.Problems }

// Problems returns the individual problems when err holds a *ValidationError, and nil otherwise.
func Problems(err error) []error {
	var ve *ValidationError
	if errors.As(err, &ve) {
		return ve.Problems
	}
	return nil
}

// replaySlots is the replay cache entries one knock per second can occupy: each lives ReplayRetention, plus the kernel burst of two seconds' worth.
func replaySlots(window time.Duration) uint64 {
	return uint64((spa.ReplayRetention(window)+time.Second-1)/time.Second) + 2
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
	return &ValidationError{Problems: v.errs}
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
	if s.RateLimitPerSource < 1 || (s.RateLimit >= 1 && s.RateLimitPerSource > s.RateLimit) {
		v.add("spa.rate_limit_per_source", "must be between 1 and spa.rate_limit (got %d, rate_limit is %d)", s.RateLimitPerSource, s.RateLimit)
	}
	if s.TimeWindow.D() < minTimeWindow || s.TimeWindow.D() > maxTimeWindow {
		v.add("spa.time_window", "must be between 1s and 5m (got %s)", fmtDur(s.TimeWindow))
	}
	// A key holder can knock from many source addresses, so the global rate, including its burst, bounds replay cache insertions.
	if s.RateLimit >= 1 && s.RateLimit <= maxRateLimit &&
		s.TimeWindow.D() >= minTimeWindow && s.TimeWindow.D() <= maxTimeWindow {
		slots := replaySlots(s.TimeWindow.D())
		if uint64(s.RateLimit)*slots > spa.ReplayCapacity {
			v.add("spa.rate_limit", "rate_limit x (2 x time_window + 5s + 2s of burst) must not exceed the replay cache capacity of %d knocks, or one key could fill it and lock out every other client; with spa.time_window = %s the largest acceptable spa.rate_limit is %d (got %d)",
				spa.ReplayCapacity, fmtDur(s.TimeWindow), spa.ReplayCapacity/slots, s.RateLimit)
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
	if len(f.Table) > tableNameMax || !tableName.MatchString(f.Table) {
		v.add("firewall.table", "must be 1 to %d letters, digits, '_' or '-', starting with a letter (got %q)", tableNameMax, f.Table)
	}

	seen := make(map[string]bool, len(f.TrustedInterfaces))
	for i, name := range f.TrustedInterfaces {
		key := fmt.Sprintf("firewall.trusted_interfaces[%d]", i)
		switch {
		case len(name) < 1 || len(name) > ifNameMax:
			v.add(key, "interface name must be 1 to %d bytes (got %q)", ifNameMax, name)
		case strings.ContainsAny(name, "*/:"):
			v.add(key, "interface name must not contain wildcards, '/' or ':'; list each interface by its exact name (got %q)", name)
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
		key := fmt.Sprintf("firewall.static_allow[%d]", i)
		if !p.IsValid() {
			v.add(key, "invalid prefix")
			continue
		}
		if p.Addr().Zone() != "" {
			v.add(key, "zones are not allowed (got %s)", p)
			continue
		}
		// IPv4-mapped addresses never appear on the wire, so mapped prefixes are stored as IPv4.
		if p.Addr().Is4In6() {
			if p.Bits() < 96 {
				v.add(key, "%s mixes IPv4-mapped and native IPv6 space", p)
				continue
			}
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if p.Bits() == 0 {
			v.add(key, "%s would exempt every source address and make all protected ports public", p)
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
		if !events.Kind(e).Valid() {
			v.add(fmt.Sprintf("alert.events[%d]", i), "unknown event kind %q (known: %s)", e, knownKinds())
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

func knownKinds() string {
	ks := events.Kinds()
	s := make([]string, len(ks))
	for i, k := range ks {
		s[i] = string(k)
	}
	return strings.Join(s, ", ")
}

// urlErr drops the URL from a url.Error, since it may embed a secret.
func urlErr(err error) error {
	if ue, ok := err.(*url.Error); ok {
		return ue.Err
	}
	return err
}
