package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"github.com/efefdev/kapand/internal/keys"
	"github.com/efefdev/kapand/internal/model"
	"github.com/efefdev/kapand/internal/spa"
	"github.com/efefdev/kapand/internal/stun"
)

const (
	defaultSPAPort = 62201
	defaultSTUN    = "stun.cloudflare.com:3478"
)

// profile is a server this machine knocks on, stored as <config dir>/kapan/profiles/<name>.toml.
type profile struct {
	Host      string         `toml:"host"`
	SPAPort   uint16         `toml:"spa_port"`
	ServerKey keys.PublicKey `toml:"server_key"`
	Open      model.PortSpec `toml:"open"`     // port to ask for by default
	Duration  string         `toml:"duration"` // "" = the server's default
	Bind      string         `toml:"bind"`     // "", "auto", "public" or an address
	STUN      string         `toml:"stun"`     // host:port for bind = "public"; "" = defaultSTUN
}

var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

func clientDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("cannot find your config directory: %w", err)
	}
	return filepath.Join(base, "kapan"), nil
}

func clientKeyPath() (string, error) {
	dir, err := clientDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "client.key"), nil
}

func cmdKeygen(args []string) error {
	fl := newFlags("keygen", "keygen")
	if pos, err := parseArgs(fl, args); err != nil {
		return err
	} else if len(pos) != 0 {
		return usageErr("keygen takes no arguments")
	}

	path, err := clientKeyPath()
	if err != nil {
		return err
	}
	if key, err := keys.LoadPrivateKey(path); err == nil {
		// Never replace a key: every server it is enrolled on would reject the new one.
		say(os.Stdout, "This machine already has a key (%s).\nPublic key: %s", path, key.Public())
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	key, err := keys.Generate()
	if err != nil {
		return err
	}
	if err := keys.SavePrivateKey(path, key); err != nil {
		return err
	}
	say(os.Stdout, "Private key written to %s (keep it secret).", path)
	say(os.Stdout, "Public key: %s", key.Public())
	say(os.Stdout, "\nEnrol it on the server:\n  sudo kapan client add <name> %s -allow tcp/22", key.Public())
	return nil
}

func cmdProfile(args []string) error {
	if len(args) == 0 {
		return usageErr("profile add <name> -host <host> -server-key <key> | profile list")
	}
	dir, err := clientDir()
	if err != nil {
		return err
	}
	dir = filepath.Join(dir, "profiles")

	switch args[0] {
	case "list":
		entries, err := os.ReadDir(dir)
		if err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		var names []string
		for _, e := range entries {
			if n, ok := strings.CutSuffix(e.Name(), ".toml"); ok {
				names = append(names, n)
			}
		}
		if len(names) == 0 {
			say(os.Stdout, "No profiles yet. Add one with: kapan profile add <name> -host <host> -server-key <key>")
			return nil
		}
		sort.Strings(names)
		for _, n := range names {
			p, err := loadProfile(n)
			if err != nil {
				say(os.Stdout, "%-16s (unreadable: %v)", n, err)
				continue
			}
			say(os.Stdout, "%-16s %s  opens %s", n, net.JoinHostPort(p.Host, strconv.Itoa(int(p.SPAPort))), p.Open)
		}
		return nil

	case "add":
		fl := newFlags("profile add", "profile add <name> -host <host> -server-key <key> [flags]")
		host := fl.String("host", "", "server host name or address (required)")
		serverKey := fl.String("server-key", "", "the server's public key, printed by `kapan init` (required)")
		spaPort := fl.Uint("spa-port", defaultSPAPort, "the server's knock port (spa.port)")
		open := fl.String("open", "tcp/22", "port to open by default")
		duration := fl.Duration("for", 0, "how long to ask for by default (0 = the server's default)")
		bind := fl.String("bind", "", `bind knocks to an address: "auto" (this machine's outgoing address; breaks behind NAT), "public" (the public address a STUN server sees; contacts the -stun server) or an IP`)
		stunServer := fl.String("stun", "", "STUN server host:port for -bind public (default "+defaultSTUN+")")
		pos, err := parseArgs(fl, args[1:])
		if err != nil {
			return err
		}
		if len(pos) != 1 || *host == "" || *serverKey == "" {
			fl.Usage()
			return usageErr("profile add needs a name, -host and -server-key")
		}
		name := pos[0]
		if !nameRE.MatchString(name) {
			return usageErr("invalid profile name %q (letters, digits, . _ -)", name)
		}
		p := profile{Host: *host, Bind: *bind, STUN: *stunServer}
		if p.ServerKey, err = keys.ParsePublicKey(*serverKey); err != nil {
			return fmt.Errorf("-server-key: %w", err)
		}
		if *spaPort == 0 || *spaPort > 65535 {
			return usageErr("-spa-port must be 1-65535")
		}
		p.SPAPort = uint16(*spaPort)
		if p.Open, err = model.ParsePortSpec(*open); err != nil {
			return fmt.Errorf("-open: %w", err)
		}
		if err := checkDuration(*duration); err != nil {
			return err
		}
		if *duration != 0 {
			p.Duration = duration.String()
		}
		if err := checkBind(p.Bind); err != nil {
			return err
		}
		if err := checkSTUN(p.STUN); err != nil {
			return err
		}

		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		path := filepath.Join(dir, name+".toml")
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
		if err != nil {
			return err
		}
		if err := toml.NewEncoder(f).Encode(p); err != nil {
			f.Close()
			return err
		}
		if err := f.Close(); err != nil {
			return err
		}
		say(os.Stdout, "Profile %q saved. Knock with: kapan knock %s", name, name)
		return nil
	}
	return usageErr("unknown profile command %q", args[0])
}

func loadProfile(name string) (profile, error) {
	var p profile
	if !nameRE.MatchString(name) {
		return p, fmt.Errorf("invalid profile name %q", name)
	}
	dir, err := clientDir()
	if err != nil {
		return p, err
	}
	path := filepath.Join(dir, "profiles", name+".toml")
	if _, err := toml.DecodeFile(path, &p); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return p, fmt.Errorf("no profile named %q (see `kapan profile list`)", name)
		}
		return p, fmt.Errorf("%s: %w", path, err)
	}
	if p.Host == "" || p.SPAPort == 0 {
		return p, fmt.Errorf("%s: host and spa_port are required", path)
	}
	if err := p.ServerKey.Validate(); err != nil {
		return p, fmt.Errorf("%s: server_key: %w", path, err)
	}
	if p.Duration != "" {
		d, err := time.ParseDuration(p.Duration)
		if err == nil {
			err = checkDuration(d)
		}
		if err != nil {
			return p, fmt.Errorf("%s: duration %q must be whole seconds, at most 65535s", path, p.Duration)
		}
	}
	return p, nil
}

func checkBind(s string) error {
	if s == "" || s == "auto" || s == "public" {
		return nil
	}
	if _, err := netip.ParseAddr(s); err != nil {
		return usageErr(`-bind must be "auto", "public" or an IP address`)
	}
	return nil
}

// checkDuration rejects what the knock format cannot carry; rounding down to 0 would silently request the server default.
func checkDuration(d time.Duration) error {
	if d < 0 || d%time.Second != 0 || d > 65535*time.Second {
		return usageErr("-for must be a whole number of seconds, at most 65535 (got %s)", d)
	}
	return nil
}

func checkSTUN(s string) error {
	if s == "" {
		return nil
	}
	host, port, err := net.SplitHostPort(s)
	if err != nil || host == "" {
		return usageErr("-stun must be host:port")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return usageErr("-stun port must be 1-65535")
	}
	return nil
}

func cmdKnock(ctx context.Context, args []string) error {
	fl := newFlags("knock", "knock <profile> [flags]")
	open := fl.String("open", "", "port to open, e.g. tcp/22 (default: the profile's)")
	duration := fl.Duration("for", 0, "how long to ask for, in whole seconds; 0 = the server's default (default: the profile's)")
	bind := fl.String("bind", "", `"auto", "public" (asks the -stun server for this network's public address), an IP address, or "" for none (default: the profile's)`)
	stunServer := fl.String("stun", "", "STUN server host:port for -bind public (default: the profile's, else "+defaultSTUN+")")
	noWait := fl.Bool("no-wait", false, "do not check that the port opened (the check makes one TCP connection to it, which the service may log)")
	pos, err := parseArgs(fl, args)
	if err != nil {
		return err
	}
	if len(pos) != 1 {
		fl.Usage()
		return usageErr("knock needs exactly one profile name")
	}
	p, err := loadProfile(pos[0])
	if err != nil {
		return err
	}

	req := spa.Request{Port: p.Open}
	if *open != "" {
		if req.Port, err = model.ParsePortSpec(*open); err != nil {
			return fmt.Errorf("-open: %w", err)
		}
	}
	// An explicit flag overrides the profile even when set to its zero value.
	given := map[string]bool{}
	fl.Visit(func(f *flag.Flag) { given[f.Name] = true })
	switch {
	case given["for"]:
		req.Duration = *duration
	case p.Duration != "":
		if req.Duration, err = time.ParseDuration(p.Duration); err != nil {
			return fmt.Errorf("profile duration: %w", err)
		}
	}
	if err := checkDuration(req.Duration); err != nil {
		return err
	}
	bindTo := p.Bind
	if given["bind"] {
		bindTo = *bind
	}
	if err := checkBind(bindTo); err != nil {
		return err
	}
	stunAddr := p.STUN
	if given["stun"] {
		if bindTo != "public" {
			return usageErr("-stun only applies with -bind public")
		}
		stunAddr = *stunServer
	}
	if err := checkSTUN(stunAddr); err != nil {
		return err
	}
	if stunAddr == "" {
		stunAddr = defaultSTUN
	}

	keyPath, err := clientKeyPath()
	if err != nil {
		return err
	}
	key, err := keys.LoadPrivateKey(keyPath)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return errors.New("this machine has no key yet; run `kapan keygen` and enrol the public key on the server")
		}
		return err
	}

	// Resolve once and reuse the address for the check: the grant is for the address family the server saw.
	var d net.Dialer
	conn, err := d.DialContext(ctx, "udp", net.JoinHostPort(p.Host, strconv.Itoa(int(p.SPAPort))))
	if err != nil {
		return fmt.Errorf("cannot reach %s: %w", p.Host, err)
	}
	defer conn.Close()
	server := conn.RemoteAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()

	switch bindTo {
	case "":
	case "auto":
		req.BindAddr = conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	case "public":
		// Query over the knock's address family so the result is the source the server will see.
		network := "udp6"
		if server.Is4() {
			network = "udp4"
		}
		pub, err := stun.Discover(ctx, network, stunAddr)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return fmt.Errorf("-bind public: finding the public address with %s: %w", stunAddr, err)
		}
		if pub.Is4() != server.Is4() {
			return fmt.Errorf("-bind public: %s returned %s, which is not the knock's address family", stunAddr, pub)
		}
		req.BindAddr = pub
	default:
		req.BindAddr, _ = netip.ParseAddr(bindTo)
	}

	packet, err := spa.Seal(key, p.ServerKey, req)
	if err != nil {
		return err
	}
	if _, err := conn.Write(packet); err != nil {
		return fmt.Errorf("sending the knock: %w", err)
	}

	if *noWait || req.Port.Proto != model.TCP {
		// The server never replies and UDP cannot be probed generically.
		say(os.Stdout, "Knock sent to %s for %s.", server, req.Port)
		return nil
	}

	target := netip.AddrPortFrom(server, req.Port.Port).String()
	deadline := time.Now().Add(4 * time.Second)
	for {
		time.Sleep(150 * time.Millisecond)
		c, err := (&net.Dialer{Timeout: time.Second}).DialContext(ctx, "tcp", target)
		if err == nil {
			c.Close()
			say(os.Stdout, "%s is open on %s.", req.Port, server)
			return nil
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			note := ""
			if bindTo == "public" {
				note = "\n- with -bind public, a symmetric NAT or a different path for the knock than for STUN gives a wrong address"
			}
			return fmt.Errorf("knock sent, but %s on %s did not open. The server never says why. Check:\n"+
				"- this machine's clock\n"+
				"- the key is enrolled and allowed to open this port\n"+
				"- a firewall drops UDP %d\n"+
				"- -bind matches the address the server sees%s\n"+
				"`journalctl -u kapand` on the server shows the reason", req.Port, server, p.SPAPort, note)
		}
	}
}
