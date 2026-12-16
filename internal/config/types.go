// Package config defines kapand's configuration file and loads it.
package config

import (
	"net/netip"
	"time"

	"github.com/efefdev/kapand/internal/model"
)

// DefaultPath is where the daemon looks for its config unless told otherwise.
const DefaultPath = "/etc/kapand/config.toml"

// Config is the whole of /etc/kapand/config.toml.
type Config struct {
	SPA       SPA       `toml:"spa"`
	Firewall  Firewall  `toml:"firewall"`
	Tarpit    Tarpit    `toml:"tarpit"`
	IPC       IPC       `toml:"ipc"`
	Alert     Alert     `toml:"alert"`
	Protected []Protect `toml:"protected"` // [[protected]] entries
}

// SPA configures Single Packet Authorization.
type SPA struct {
	Port               uint16   `toml:"port"`                  // UDP port knocks are sent to. Default 62201.
	NFLogGroup         uint16   `toml:"nflog_group"`           // NFLOG group the kernel copies knocks to. Default 42.
	RateLimit          uint32   `toml:"rate_limit"`            // knocks per second the kernel passes to the daemon, all sources together. Default 500.
	RateLimitPerSource uint32   `toml:"rate_limit_per_source"` // knocks per second from one IPv4 address or IPv6 /64. Default 5.
	TimeWindow         Duration `toml:"time_window"`           // accepted clock skew either way. Default 30s.
	DefaultGrant       Duration `toml:"default_grant"`         // grant length when the client asks for 0. Default 30s.
	MaxGrant           Duration `toml:"max_grant"`             // hard cap on any grant. Default 1h.
	ServerKeyFile      string   `toml:"server_key_file"`       // Default /etc/kapand/server.key
	KeysDir            string   `toml:"keys_dir"`              // one file per client. Default /etc/kapand/keys.d
	RequireBindIP      bool     `toml:"require_bind_ip"`       // reject knocks that do not embed the client's address. Default false.
}

// Firewall configures the nftables table kapand owns.
type Firewall struct {
	Table             string         `toml:"table"`              // nftables table name (family inet). Default "kapand".
	TrustedInterfaces []string       `toml:"trusted_interfaces"` // never filtered, besides "lo". e.g. ["tailscale0"]
	StaticAllow       []netip.Prefix `toml:"static_allow"`       // source prefixes that are never filtered
}

// Protect is one port hidden behind SPA.
type Protect struct {
	Port model.PortSpec `toml:"port"` // "tcp/22"
	Name string         `toml:"name"` // label for status output, e.g. "ssh". Optional.
}

// Tarpit configures the trap listeners.
type Tarpit struct {
	Enabled       bool     `toml:"enabled"`        // Default false.
	MaxConns      int      `toml:"max_conns"`      // total connections held. Default 4096.
	MaxPerIP      int      `toml:"max_per_ip"`     // connections held per source address. Default 8.
	Interval      Duration `toml:"interval"`       // pause between drips to one connection. Default 10s.
	MaxHold       Duration `toml:"max_hold"`       // drop a connection after this long; 0 = hold forever. Default 0.
	PressureRatio float64  `toml:"pressure_ratio"` // emit a pressure event at this fill ratio. Default 0.8.
	Listen        string   `toml:"listen"`         // address to bind trap ports on. Default "" (all addresses, v4 and v6).
	Traps         []Trap   `toml:"trap"`           // [[tarpit.trap]] entries
}

// Trap is one trap port.
type Trap struct {
	Port uint16 `toml:"port"` // TCP port to listen on
	Mode string `toml:"mode"` // "ssh", "http" or "drip"
}

// Trap modes.
const (
	ModeSSH  = "ssh"
	ModeHTTP = "http"
	ModeDrip = "drip"
)

// IPC configures the control socket used by the kapan CLI and TUI.
type IPC struct {
	Socket string `toml:"socket"` // Default /run/kapand/kapand.sock
}

// Alert configures notifications.
type Alert struct {
	Events   []string `toml:"events"`   // event kinds to send; empty = the default set (see package alert)
	Cooldown Duration `toml:"cooldown"` // minimum gap between two alerts of the same kind and address. Default 5m.
	Webhook  Webhook  `toml:"webhook"`
	Telegram Telegram `toml:"telegram"`
}

// Webhook posts each alert as JSON to a URL.
type Webhook struct {
	URL string `toml:"url"` // empty = disabled
}

// Telegram sends each alert through a bot.
type Telegram struct {
	BotToken string `toml:"bot_token"` // empty = disabled
	ChatID   string `toml:"chat_id"`
}

// Duration is a time.Duration that reads from TOML as a string like "30s".
type Duration time.Duration

// D returns the value as a time.Duration.
func (d Duration) D() time.Duration { return time.Duration(d) }

func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

func (d *Duration) UnmarshalText(b []byte) error {
	v, err := time.ParseDuration(string(b))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}
