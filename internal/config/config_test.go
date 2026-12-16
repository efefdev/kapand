package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/efefdev/kapand/internal/model"
)

func mustParse(t *testing.T, s string) *Config {
	t.Helper()
	c, err := Parse([]byte(s))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return c
}

func TestDefaultsApplied(t *testing.T) {
	c := mustParse(t, "")
	want := Default()
	if c.SPA != want.SPA || c.Firewall.Table != "kapand" || c.IPC != want.IPC || c.Alert.Cooldown != want.Alert.Cooldown {
		t.Fatalf("empty file did not yield defaults: %+v", c)
	}
	checks := []struct {
		name string
		ok   bool
	}{
		{"spa.port", c.SPA.Port == 62201},
		{"nflog_group", c.SPA.NFLogGroup == 42},
		{"rate_limit", c.SPA.RateLimit == 500},
		{"rate_limit_per_source", c.SPA.RateLimitPerSource == 5},
		{"time_window", c.SPA.TimeWindow.D() == 30*time.Second},
		{"default_grant", c.SPA.DefaultGrant.D() == 30*time.Second},
		{"max_grant", c.SPA.MaxGrant.D() == time.Hour},
		{"server_key_file", c.SPA.ServerKeyFile == "/etc/kapand/server.key"},
		{"keys_dir", c.SPA.KeysDir == "/etc/kapand/keys.d"},
		{"require_bind_ip", !c.SPA.RequireBindIP},
		{"tarpit.enabled", !c.Tarpit.Enabled},
		{"max_conns", c.Tarpit.MaxConns == 4096},
		{"max_per_ip", c.Tarpit.MaxPerIP == 8},
		{"interval", c.Tarpit.Interval.D() == 10*time.Second},
		{"max_hold", c.Tarpit.MaxHold == 0},
		{"pressure_ratio", c.Tarpit.PressureRatio == 0.8},
		{"socket", c.IPC.Socket == "/run/kapand/kapand.sock"},
		{"cooldown", c.Alert.Cooldown.D() == 5*time.Minute},
	}
	for _, ch := range checks {
		if !ch.ok {
			t.Errorf("default for %s wrong", ch.name)
		}
	}
}

func TestFileOverridesDefaults(t *testing.T) {
	c := mustParse(t, `
[spa]
port = 40000
max_grant = "10m"
[[protected]]
port = "22"
name = "ssh"
`)
	if c.SPA.Port != 40000 || c.SPA.MaxGrant.D() != 10*time.Minute {
		t.Fatalf("override lost: %+v", c.SPA)
	}
	if c.SPA.NFLogGroup != 42 {
		t.Fatal("untouched key lost its default")
	}
	if len(c.Protected) != 1 || c.Protected[0].Port != (model.PortSpec{Proto: model.TCP, Port: 22}) {
		t.Fatalf("protected: %+v", c.Protected)
	}
}

func TestUnknownKeyRejected(t *testing.T) {
	for _, tc := range []struct{ name, in, key string }{
		{"top level", "bogus = 1", "bogus"},
		{"in table", "[spa]\nportt = 1", "spa.portt"},
		{"in array table", "[[protected]]\nport = \"22\"\nnmae = \"x\"", "protected.nmae"},
		{"in nested array table", "[tarpit]\nenabled = true\n[[tarpit.trap]]\nport = 1\nmode = \"ssh\"\nmodee = \"x\"", "tarpit.trap.modee"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.in))
			if err == nil || !strings.Contains(err.Error(), tc.key) {
				t.Fatalf("want error naming %q, got %v", tc.key, err)
			}
		})
	}
}

func TestDecodeErrorsReadable(t *testing.T) {
	for _, tc := range []struct{ name, in string }{
		{"words", "[spa]\ntime_window = \"ten minutes\""},
		{"missing unit", "[spa]\ntime_window = \"30\""},
		{"integer", "[spa]\ntime_window = 30"},
		{"syntax", "[spa\nport = 1"},
		{"bad port spec", "[[protected]]\nport = \"tcp/0\""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.in))
			if err == nil {
				t.Fatal("want error")
			}
			t.Log(err)
			if !strings.HasPrefix(err.Error(), "config: ") {
				t.Errorf("error lacks package prefix: %v", err)
			}
		})
	}
}

func TestDurationErrorMentionsValue(t *testing.T) {
	_, err := Parse([]byte("[spa]\ntime_window = \"ten minutes\""))
	if err == nil || !strings.Contains(err.Error(), "time_window") {
		t.Fatalf("want error naming time_window, got %v", err)
	}
}

func TestPortSpecForms(t *testing.T) {
	good := map[string]model.PortSpec{
		"22":        {Proto: model.TCP, Port: 22},
		"tcp/22":    {Proto: model.TCP, Port: 22},
		"udp/51820": {Proto: model.UDP, Port: 51820},
		"TCP/443":   {Proto: model.TCP, Port: 443},
	}
	for in, want := range good {
		c, err := Parse([]byte("[[protected]]\nport = \"" + in + "\""))
		if err != nil {
			t.Errorf("%q: %v", in, err)
			continue
		}
		if c.Protected[0].Port != want {
			t.Errorf("%q: got %v want %v", in, c.Protected[0].Port, want)
		}
	}
	for _, in := range []string{"", "0", "tcp/0", "tcp/65536", "icmp/1", "tcp/", "/22", "tcp/ssh", "22/tcp", "-1"} {
		if _, err := Parse([]byte("[[protected]]\nport = \"" + in + "\"")); err == nil {
			t.Errorf("%q: want error", in)
		}
	}
}

func TestValidationFailures(t *testing.T) {
	tests := []struct {
		name string
		toml string
		key  string
	}{
		{"port zero", "[spa]\nport = 0", "spa.port"},
		{"nflog zero", "[spa]\nnflog_group = 0", "spa.nflog_group"},
		{"rate zero", "[spa]\nrate_limit = 0", "spa.rate_limit"},
		{"rate huge", "[spa]\nrate_limit = 10001", "spa.rate_limit"},
		{"per-source zero", "[spa]\nrate_limit_per_source = 0", "spa.rate_limit_per_source"},
		{"per-source above global", "[spa]\nrate_limit = 10\nrate_limit_per_source = 11", "spa.rate_limit_per_source"},
		{"window small", "[spa]\ntime_window = \"500ms\"", "spa.time_window"},
		{"window large", "[spa]\ntime_window = \"10m\"", "spa.time_window"},
		{"default grant small", "[spa]\ndefault_grant = \"0s\"", "spa.default_grant"},
		{"max below default", "[spa]\ndefault_grant = \"2m\"\nmax_grant = \"1m\"", "spa.max_grant"},
		{"max over wire", "[spa]\nmax_grant = \"19h\"", "spa.max_grant"},
		{"key file relative", "[spa]\nserver_key_file = \"server.key\"", "spa.server_key_file"},
		{"keys dir relative", "[spa]\nkeys_dir = \"keys.d\"", "spa.keys_dir"},
		{"table empty", "[firewall]\ntable = \"\"", "firewall.table"},
		{"table digit first", "[firewall]\ntable = \"1abc\"", "firewall.table"},
		{"table too long", "[firewall]\ntable = \"" + strings.Repeat("a", 65) + "\"", "firewall.table"},
		{"table underscore first", "[firewall]\ntable = \"_kapand\"", "firewall.table"},
		{"table dash first", "[firewall]\ntable = \"-kapand\"", "firewall.table"},
		{"table dot", "[firewall]\ntable = \"a.b\"", "firewall.table"},
		{"iface empty", "[firewall]\ntrusted_interfaces = [\"\"]", "firewall.trusted_interfaces[0]"},
		{"iface long", "[firewall]\ntrusted_interfaces = [\"abcdefghijklmnop\"]", "firewall.trusted_interfaces[0]"},
		{"iface space", "[firewall]\ntrusted_interfaces = [\"a b\"]", "firewall.trusted_interfaces[0]"},
		{"iface slash", "[firewall]\ntrusted_interfaces = [\"a/b\"]", "firewall.trusted_interfaces[0]"},
		{"iface wildcard", "[firewall]\ntrusted_interfaces = [\"wg*\"]", "firewall.trusted_interfaces[0]"},
		{"iface colon", "[firewall]\ntrusted_interfaces = [\"eth0:1\"]", "firewall.trusted_interfaces[0]"},
		{"static all v4", "[firewall]\nstatic_allow = [\"0.0.0.0/0\"]", "firewall.static_allow[0]"},
		{"static all v6", "[firewall]\nstatic_allow = [\"10.0.0.0/8\", \"::/0\"]", "firewall.static_allow[1]"},
		{"static all mapped", "[firewall]\nstatic_allow = [\"::ffff:0.0.0.0/96\"]", "firewall.static_allow[0]"},
		{"static mixed mapped", "[firewall]\nstatic_allow = [\"::ffff:0.0.0.0/95\"]", "firewall.static_allow[0]"},
		{"iface dup", "[firewall]\ntrusted_interfaces = [\"eth1\", \"eth1\"]", "firewall.trusted_interfaces[1]"},
		{"protected dup", "[[protected]]\nport = \"22\"\n[[protected]]\nport = \"tcp/22\"", "protected[1].port"},
		{"protected knock port", "[[protected]]\nport = \"udp/62201\"", "protected[0].port"},
		{"tarpit conns zero", "[tarpit]\nenabled = true\nmax_conns = 0\n" + trap, "tarpit.max_conns"},
		{"tarpit conns huge", "[tarpit]\nenabled = true\nmax_conns = 65537\n" + trap, "tarpit.max_conns"},
		{"tarpit per ip zero", "[tarpit]\nenabled = true\nmax_per_ip = 0\n" + trap, "tarpit.max_per_ip"},
		{"tarpit per ip over conns", "[tarpit]\nenabled = true\nmax_conns = 4\nmax_per_ip = 5\n" + trap, "tarpit.max_per_ip"},
		{"tarpit interval small", "[tarpit]\nenabled = true\ninterval = \"10ms\"\n" + trap, "tarpit.interval"},
		{"tarpit interval large", "[tarpit]\nenabled = true\ninterval = \"11m\"\n" + trap, "tarpit.interval"},
		{"tarpit hold short", "[tarpit]\nenabled = true\nmax_hold = \"1s\"\n" + trap, "tarpit.max_hold"},
		{"tarpit ratio zero", "[tarpit]\nenabled = true\npressure_ratio = 0.0\n" + trap, "tarpit.pressure_ratio"},
		{"tarpit ratio over", "[tarpit]\nenabled = true\npressure_ratio = 1.5\n" + trap, "tarpit.pressure_ratio"},
		{"tarpit no traps", "[tarpit]\nenabled = true", "tarpit.trap"},
		{"trap port zero", "[tarpit]\nenabled = true\n[[tarpit.trap]]\nport = 0\nmode = \"ssh\"", "tarpit.trap[0].port"},
		{"trap port dup", "[tarpit]\nenabled = true\n" + trap + trap, "tarpit.trap[1].port"},
		{"trap bad mode", "[tarpit]\nenabled = true\n[[tarpit.trap]]\nport = 2222\nmode = \"ftp\"", "tarpit.trap[0].mode"},
		{"trap empty mode", "[tarpit]\nenabled = true\n[[tarpit.trap]]\nport = 2222", "tarpit.trap[0].mode"},
		{"trap on protected", "[[protected]]\nport = \"tcp/2222\"\n[tarpit]\nenabled = true\n" + trap, "tarpit.trap[0].port"},
		{"listen bad", "[tarpit]\nlisten = \"example.com\"", "tarpit.listen"},
		{"disabled negative conns", "[tarpit]\nmax_conns = -1", "tarpit.max_conns"},
		{"disabled ratio", "[tarpit]\npressure_ratio = 2.0", "tarpit.pressure_ratio"},
		{"disabled bad mode", "[[tarpit.trap]]\nport = 1\nmode = \"x\"", "tarpit.trap[0].mode"},
		{"ipc relative", "[ipc]\nsocket = \"kapand.sock\"", "ipc.socket"},
		{"cooldown negative", "[alert]\ncooldown = \"-1s\"", "alert.cooldown"},
		{"unknown event", "[alert]\nevents = [\"grant_issued\", \"nope\"]", "alert.events[1]"},
		{"webhook relative", "[alert.webhook]\nurl = \"/hook\"", "alert.webhook.url"},
		{"webhook ftp", "[alert.webhook]\nurl = \"ftp://example.com/x\"", "alert.webhook.url"},
		{"webhook no host", "[alert.webhook]\nurl = \"https://\"", "alert.webhook.url"},
		{"telegram token only", "[alert.telegram]\nbot_token = \"x\"", "alert.telegram.chat_id"},
		{"telegram chat only", "[alert.telegram]\nchat_id = \"1\"", "alert.telegram.bot_token"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := Parse([]byte(tc.toml))
			if err == nil {
				t.Fatal("want error, got nil")
			}
			if !strings.Contains(err.Error(), tc.key+":") {
				t.Fatalf("error should name %q:\n%v", tc.key, err)
			}
		})
	}
}

const trap = "[[tarpit.trap]]\nport = 2222\nmode = \"ssh\"\n"

func TestDisabledTarpitSkipsLimitChecks(t *testing.T) {
	mustParse(t, "[tarpit]\nmax_conns = 0\nmax_per_ip = 0\ninterval = \"0s\"\npressure_ratio = 0.0")
}

func TestTarpitOnlySetupAllowed(t *testing.T) {
	c := mustParse(t, "[tarpit]\nenabled = true\n"+trap)
	if len(c.Protected) != 0 {
		t.Fatal("unexpected protected entries")
	}
}

func TestUDPPortSameNumberAsKnockOnTCPAllowed(t *testing.T) {
	mustParse(t, "[[protected]]\nport = \"tcp/62201\"")
}

func TestHoldForeverAllowed(t *testing.T) {
	mustParse(t, "[tarpit]\nenabled = true\nmax_hold = \"0s\"\n"+trap)
}

func TestAllEventKindsAccepted(t *testing.T) {
	c := mustParse(t, `[alert]
events = ["daemon_started","daemon_stopping","grant_issued","grant_revoked","spa_rejected","spa_replay","tarpit_opened","tarpit_closed","tarpit_pressure","config_reloaded","error"]`)
	if len(c.Alert.Events) != 11 {
		t.Fatalf("events: %v", c.Alert.Events)
	}
}

func TestMultipleProblemsAllReported(t *testing.T) {
	_, err := Parse([]byte(`
[spa]
port = 0
rate_limit = 0
[firewall]
table = "bad.name"
[ipc]
socket = "rel"
[alert]
events = ["nope"]
`))
	if err == nil {
		t.Fatal("want error")
	}
	for _, key := range []string{"spa.port:", "spa.rate_limit:", "firewall.table:", "ipc.socket:", "alert.events[0]:"} {
		if !strings.Contains(err.Error(), key) {
			t.Errorf("missing %s in:\n%v", key, err)
		}
	}
}

func TestErrorMessageFormat(t *testing.T) {
	_, err := Parse([]byte("[spa]\ntime_window = \"10m\""))
	if err == nil || !strings.Contains(err.Error(), "spa.time_window: must be between 1s and 5m (got 10m)") {
		t.Fatalf("got %v", err)
	}
}

func TestStaticAllowNormalised(t *testing.T) {
	c := mustParse(t, `[firewall]
static_allow = ["10.1.2.3/8", "10.0.0.0/8", "2001:db8::1/32", "192.0.2.0/24"]`)
	var got []string
	for _, p := range c.Firewall.StaticAllow {
		got = append(got, p.String())
	}
	want := "10.0.0.0/8 2001:db8::/32 192.0.2.0/24"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v want %s", got, want)
	}
}

func TestStaticAllowInvalid(t *testing.T) {
	if _, err := Parse([]byte("[firewall]\nstatic_allow = [\"10.0.0.0/33\"]")); err == nil || !strings.Contains(err.Error(), "static_allow") {
		t.Fatalf("got %v", err)
	}
	if _, err := Parse([]byte("[firewall]\nstatic_allow = [\"nonsense\"]")); err == nil {
		t.Fatal("want error")
	}
}

func TestTableNameFormsAccepted(t *testing.T) {
	for _, name := range []string{"kapand", "my-table", "a_b-2", strings.Repeat("a", 64)} {
		if c := mustParse(t, "[firewall]\ntable = \""+name+"\""); c.Firewall.Table != name {
			t.Errorf("table %q became %q", name, c.Firewall.Table)
		}
	}
}

func TestStaticAllowMappedStoredAsIPv4(t *testing.T) {
	c := mustParse(t, "[firewall]\nstatic_allow = [\"::ffff:10.1.0.0/112\", \"10.1.0.0/16\"]")
	if len(c.Firewall.StaticAllow) != 1 || c.Firewall.StaticAllow[0].String() != "10.1.0.0/16" {
		t.Fatalf("got %v", c.Firewall.StaticAllow)
	}
}

func TestUnknownEventListsKnownKinds(t *testing.T) {
	_, err := Parse([]byte("[alert]\nevents = [\"nope\"]"))
	if err == nil || !strings.Contains(err.Error(), "grant_issued") {
		t.Fatalf("got %v", err)
	}
}

func TestValidationErrorOneProblemPerLine(t *testing.T) {
	_, err := Parse([]byte("[spa]\nport = 0\n[ipc]\nsocket = \"rel\""))
	problems := Problems(err)
	if len(problems) != 2 {
		t.Fatalf("problems = %v", problems)
	}
	want := "invalid configuration:\n" + problems[0].Error() + "\n" + problems[1].Error()
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err, want)
	}
	if Problems(errors.New("x")) != nil {
		t.Fatal("Problems of a plain error should be nil")
	}
}

func TestTrustedInterfacesAcceptLoopbackAndMaxLength(t *testing.T) {
	mustParse(t, "[firewall]\ntrusted_interfaces = [\"lo\", \"abcdefghijklmno\"]")
}

func TestValidateNil(t *testing.T) {
	var c *Config
	if err := c.Validate(); err == nil {
		t.Fatal("want error for nil config")
	}
}

func writeFile(t *testing.T, mode os.FileMode, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReplayCacheBound(t *testing.T) {
	if _, err := Parse(nil); err != nil {
		t.Fatalf("defaults: %v", err)
	}
	// 2 x 300s + 5s of retention plus 2s of burst is 607 slots per knock/s; 262144 / 607 = 431.
	if _, err := Parse([]byte("[spa]\ntime_window = \"5m\"\nrate_limit = 431")); err != nil {
		t.Fatalf("431/s at 5m must be valid: %v", err)
	}
	_, err := Parse([]byte("[spa]\ntime_window = \"5m\"\nrate_limit = 432"))
	if err == nil {
		t.Fatal("432/s at 5m must be rejected")
	}
	for _, want := range []string{"spa.rate_limit", "time_window", "largest acceptable spa.rate_limit is 431"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q lacks %q", err, want)
		}
	}
	if _, err := Parse([]byte("[spa]\nrate_limit = 3912")); err != nil {
		t.Fatalf("3912/s at the default window must be valid: %v", err)
	}
	if _, err := Parse([]byte("[spa]\nrate_limit = 3913")); err == nil {
		t.Fatal("3913/s at the default window must be rejected")
	}
}

func TestLoadSecretPermissions(t *testing.T) {
	const tg = "[alert.telegram]\nbot_token = \"1:x\"\nchat_id = \"2\"\n"
	const hook = "[alert.webhook]\nurl = \"https://example.com/h\"\n"
	tests := []struct {
		name    string
		content string
		mode    os.FileMode
		wantErr bool
	}{
		{"token 600", tg, 0o600, false},
		{"token 640", tg, 0o640, false},
		{"token 660", tg, 0o660, true},
		{"token 620", tg, 0o620, true},
		{"token 604", tg, 0o604, true},
		{"token 602", tg, 0o602, true},
		{"token 644", tg, 0o644, true},
		{"webhook 600", hook, 0o600, false},
		{"webhook 640", hook, 0o640, false},
		{"webhook 644", hook, 0o644, true},
		{"no secrets 644", "[spa]\nport = 4000\n", 0o644, false},
		{"empty 666", "", 0o666, false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			c, err := Load(writeFile(t, tc.mode, tc.content))
			if tc.wantErr {
				if err == nil || !strings.Contains(err.Error(), "chmod 640") {
					t.Fatalf("want chmod 640 error, got %v", err)
				}
				return
			}
			if err != nil || c == nil {
				t.Fatalf("Load: %v", err)
			}
		})
	}
}

func TestLoadErrors(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.toml")); err == nil {
		t.Fatal("want error for missing file")
	}
	p := writeFile(t, 0o600, "[spa]\nport = 0\n")
	_, err := Load(p)
	if err == nil || !strings.Contains(err.Error(), "spa.port") || !strings.Contains(err.Error(), p) {
		t.Fatalf("want error naming file and key, got %v", err)
	}
}

func TestExampleFileLoads(t *testing.T) {
	c, err := Load("../../config.example.toml")
	if err != nil {
		t.Fatalf("example config must load: %v", err)
	}
	if c.Tarpit.Enabled {
		t.Error("tarpit must be disabled in the example")
	}
	if len(c.Firewall.StaticAllow) != 0 || len(c.Firewall.TrustedInterfaces) != 0 {
		t.Error("lock-out safety net must stay commented out in the example")
	}
	if len(c.Protected) != 1 || c.Protected[0].Port.String() != "tcp/22" || len(c.Tarpit.Traps) != 3 {
		t.Errorf("example content changed unexpectedly: %d protected, %d traps", len(c.Protected), len(c.Tarpit.Traps))
	}
	d := Default()
	if c.SPA != d.SPA || c.IPC != d.IPC || c.Firewall.Table != d.Firewall.Table || c.Tarpit.MaxConns != d.Tarpit.MaxConns {
		t.Error("example values drifted from the defaults")
	}
}

func TestExampleFullyUncommented(t *testing.T) {
	raw, err := os.ReadFile("../../config.example.toml")
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, line := range strings.Split(string(raw), "\n") {
		if rest, ok := strings.CutPrefix(line, "#"); ok && isKeyLine(rest) {
			line = rest
		}
		out = append(out, line)
	}
	c, err := Parse([]byte(strings.Join(out, "\n")))
	if err != nil {
		t.Fatalf("uncommented example must parse: %v", err)
	}
	if len(c.Firewall.TrustedInterfaces) != 1 || len(c.Firewall.StaticAllow) != 2 ||
		c.Alert.Webhook.URL == "" || c.Alert.Telegram.BotToken == "" || len(c.Alert.Events) == 0 || c.Tarpit.Listen == "" {
		t.Errorf("optional keys not all picked up: %+v", c)
	}
}

func isKeyLine(s string) bool {
	k, _, ok := strings.Cut(s, " = ")
	return ok && k != "" && !strings.ContainsAny(k, " :,.")
}
