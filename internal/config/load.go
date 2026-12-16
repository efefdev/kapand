package config

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/BurntSushi/toml"
)

// secretFileMode is the permission bits that must be clear on a file holding secrets.
// Group read is allowed for the root:kapand 0640 layout.
const secretFileMode = 0o026

// Default returns the configuration used when the file is silent.
func Default() Config {
	return Config{
		SPA: SPA{
			Port:               62201,
			NFLogGroup:         42,
			RateLimit:          defaultRateLimit,
			RateLimitPerSource: defaultRateLimitPerSource,
			TimeWindow:         Duration(defaultTimeWindow),
			DefaultGrant:       Duration(defaultDefaultGrant),
			MaxGrant:           Duration(defaultMaxGrant),
			ServerKeyFile:      "/etc/kapand/server.key",
			KeysDir:            "/etc/kapand/keys.d",
		},
		Firewall: Firewall{Table: "kapand"},
		Tarpit: Tarpit{
			MaxConns:      4096,
			MaxPerIP:      8,
			Interval:      Duration(defaultTarpitInterval),
			MaxHold:       0,
			PressureRatio: 0.8,
		},
		IPC:   IPC{Socket: "/run/kapand/kapand.sock"},
		Alert: Alert{Cooldown: Duration(defaultAlertCooldown)},
	}
}

// Load reads the file at path on top of Default() and validates the result.
// Unknown keys are errors. It refuses a file holding a secret that others can access or group can write.
func Load(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	defer f.Close()

	// Stat the open descriptor, not the path, so the checked mode belongs to the bytes read.
	info, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("config: reading %s: %w", path, err)
	}

	c, err := Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.hasSecrets() && info.Mode().Perm()&secretFileMode != 0 {
		return nil, fmt.Errorf("%s: contains a Telegram bot token or webhook URL but is accessible by others or writable by group (mode %04o); run: chmod 640 %s (owner root, group kapand)",
			path, info.Mode().Perm(), path)
	}
	return c, nil
}

// Parse decodes TOML data on top of Default() and validates it without touching the file system.
func Parse(data []byte) (*Config, error) {
	c := Default()
	md, err := toml.Decode(string(data), &c)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	if un := md.Undecoded(); len(un) > 0 {
		names := make([]string, len(un))
		for i, k := range un {
			names[i] = k.String()
		}
		return nil, fmt.Errorf("config: unknown key(s): %s", strings.Join(names, ", "))
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

func (c *Config) hasSecrets() bool {
	return c.Alert.Telegram.BotToken != "" || c.Alert.Webhook.URL != ""
}

var errNoConfig = errors.New("config: nil receiver")
