//go:build linux

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	kapand "github.com/efefdev/kapand"
	"github.com/efefdev/kapand/internal/config"
	"github.com/efefdev/kapand/internal/fw"
	"github.com/efefdev/kapand/internal/ipc"
	"github.com/efefdev/kapand/internal/keys"
	"github.com/efefdev/kapand/internal/model"
)

const serviceName = "kapand"

func serverCommand(ctx context.Context, cmd string, args []string) error {
	switch cmd {
	case "init":
		return cmdInit(args)
	case "client":
		return cmdClient(ctx, args)
	case "doctor":
		return cmdDoctor(args)
	case "start":
		return cmdStart(args)
	case "confirm":
		return cmdConfirm(args)
	case "stop":
		return cmdStop(args)
	case "remove":
		return cmdRemove(args)
	case "rollback":
		return cmdRollback(args)
	}
	return usageErr("unknown command %q", cmd)
}

func configFlag(fl *flag.FlagSet) *string {
	return fl.String("config", config.DefaultPath, "path to kapand's configuration file")
}

func needRoot(what string) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("`kapan %s` must run as root (try sudo)", what)
	}
	return nil
}

// File layout. The daemon runs unprivileged and parses internet packets, so it
// must not be able to change anything root later acts on.
//
//	/etc/kapand/             root:kapand 0750
//	/etc/kapand/config.toml  root:kapand 0640
//	/etc/kapand/keys.d/      root:kapand 0750, files 0640
//	/etc/kapand/server.key   kapand:kapand 0400
//
// Ownership is changed through file descriptors so a swapped symlink cannot redirect it.

func serviceIDs() (uid, gid int, ok bool) {
	u, err := user.Lookup(serviceName)
	if err != nil {
		return 0, 0, false
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	return uid, gid, err1 == nil && err2 == nil
}

// requireRootOwned fails unless path is a non-symlink that only root can modify.
func requireRootOwned(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		return fmt.Errorf("%s is a symbolic link; refusing to use it as root", path)
	case !ok || st.Uid != 0:
		return fmt.Errorf("%s is not owned by root; refusing to trust it as root (inspect it, then: chown root %s)", path, path)
	case fi.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("%s is writable by group or others; refusing to trust it as root (chmod go-w %s)", path, path)
	}
	return nil
}

// requireRootOwnedPath applies requireRootOwned to path and every directory above it, since replacing any of them redirects the path.
func requireRootOwnedPath(path string) error {
	p := filepath.Clean(path)
	for {
		if err := requireRootOwned(p); err != nil {
			return err
		}
		parent := filepath.Dir(p)
		if parent == p {
			return nil
		}
		p = parent
	}
}

// loadConfig loads the config; as root it refuses a file others could have written, since root acts on the paths it names.
func loadConfig(path string) (*config.Config, error) {
	if os.Geteuid() == 0 {
		if err := requireRootOwnedPath(path); err != nil {
			return nil, err
		}
	}
	return config.Load(path)
}

func secureDir(dir string, gid int) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	d, err := os.OpenFile(dir, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("%s: %w", dir, err)
	}
	defer d.Close()
	if err := d.Chown(0, gid); err != nil {
		return err
	}
	return d.Chmod(0o750)
}

func secureFile(path string, uid, gid int, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil {
		return err
	} else if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", path)
	}
	if err := f.Chown(uid, gid); err != nil {
		return err
	}
	return f.Chmod(mode)
}

func cmdInit(args []string) error {
	fl := newFlags("init", "init [-config path]")
	cfgPath := configFlag(fl)
	if pos, err := parseArgs(fl, args); err != nil {
		return err
	} else if len(pos) != 0 {
		return usageErr("init takes no arguments")
	}
	if err := needRoot("init"); err != nil {
		return err
	}

	uid, gid, haveUser := serviceIDs() // without the user everything stays root:root

	dir := filepath.Dir(*cfgPath)
	if err := secureDir(dir, gid); err != nil {
		return err
	}

	// Never overwrite an existing config; O_EXCL|O_NOFOLLOW so it is not created through a link.
	f, err := os.OpenFile(*cfgPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
	switch {
	case err == nil:
		_, werr := f.Write(kapand.ExampleConfig)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			return werr
		}
		say(os.Stdout, "Wrote %s", *cfgPath)
	case errors.Is(err, fs.ErrExist):
		say(os.Stdout, "Keeping existing %s", *cfgPath)
	default:
		return err
	}
	// Validate before chown so a config others could write is not silently blessed.
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if err := secureFile(*cfgPath, 0, gid, 0o640); err != nil {
		return err
	}

	if err := secureDir(cfg.SPA.KeysDir, gid); err != nil {
		return err
	}
	if err := requireRootOwnedPath(filepath.Dir(cfg.SPA.ServerKeyFile)); err != nil {
		return err
	}
	key, err := keys.LoadPrivateKey(cfg.SPA.ServerKeyFile)
	if errors.Is(err, fs.ErrNotExist) {
		if key, err = keys.Generate(); err != nil {
			return err
		}
		if err = keys.SavePrivateKey(cfg.SPA.ServerKeyFile, key); err != nil {
			return err
		}
		say(os.Stdout, "Generated the server key %s", cfg.SPA.ServerKeyFile)
	}
	if err != nil {
		return err
	}
	if err := secureFile(cfg.SPA.ServerKeyFile, uid, gid, 0o400); err != nil {
		return err
	}

	if !haveUser {
		say(os.Stdout, "\nNote: there is no %q system user yet, so the files are root-only and the service cannot read them.\n"+
			"packaging/install.sh creates the user; by hand: useradd --system --no-create-home --shell /usr/sbin/nologin %s\n"+
			"Then run `kapan init` again to fix the ownership.", serviceName, serviceName)
	}

	say(os.Stdout, `
Server public key: %s

Next:
  1. Edit %s: list the ports to hide under [[protected]] and, strongly recommended,
     set firewall.static_allow or firewall.trusted_interfaces as a way in that never depends on kapand.
  2. On each client:   kapan keygen
     then here:        kapan client add <name> <client public key> -allow tcp/22
     and on the client: kapan profile add <server> -host <this host> -server-key %s
  3. kapan doctor      (checks for conflicts with other firewalls)
  4. kapan start       (starts kapand; undone automatically unless you run `+"`kapan confirm`"+`)`,
		key.Public(), *cfgPath, key.Public())
	return nil
}

func cmdClient(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usageErr("client add <name> <public key> -allow <ports> | client list | client remove <name>")
	}
	sub, args := args[0], args[1:]

	fl := newFlags("client "+sub, "client "+sub+" ...")
	cfgPath := configFlag(fl)
	allow := fl.String("allow", "", "comma-separated ports this key may open, e.g. tcp/22,udp/51820 (add: required)")
	maxGrant := fl.Duration("max-grant", 0, "longest grant this key may ask for (add; 0 = the server-wide limit)")
	pos, err := parseArgs(fl, args)
	if err != nil {
		return err
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	dir := cfg.SPA.KeysDir
	if os.Geteuid() == 0 {
		if err := requireRootOwnedPath(dir); err != nil {
			return err
		}
	}

	switch sub {
	case "list":
		store, err := keys.LoadDir(dir)
		if err != nil {
			return err
		}
		if store.Len() == 0 {
			say(os.Stdout, "No client keys enrolled. Add one with: kapan client add <name> <public key> -allow tcp/22")
			return nil
		}
		for _, c := range store.Clients() {
			ports := make([]string, len(c.Allow))
			for i, p := range c.Allow {
				ports[i] = p.String()
			}
			limit := ""
			if c.MaxGrant > 0 {
				limit = "  max " + c.MaxGrant.String()
			}
			say(os.Stdout, "%-20s %s  %s%s", c.Name, c.PublicKey, strings.Join(ports, ","), limit)
		}
		return nil

	case "add":
		if len(pos) != 2 || *allow == "" {
			return usageErr("client add <name> <public key> -allow tcp/22[,udp/51820]")
		}
		if err := needRoot("client add"); err != nil {
			return err
		}
		name := pos[0]
		if !nameRE.MatchString(name) {
			return usageErr("invalid client name %q (letters, digits, . _ -)", name)
		}
		pub, err := keys.ParsePublicKey(pos[1])
		if err != nil {
			return fmt.Errorf("public key: %w", err)
		}
		var ports []string
		protected := map[model.PortSpec]bool{}
		for _, p := range cfg.Protected {
			protected[p.Port] = true
		}
		for _, s := range strings.Split(*allow, ",") {
			p, err := model.ParsePortSpec(strings.TrimSpace(s))
			if err != nil {
				return fmt.Errorf("-allow: %w", err)
			}
			if !protected[p] {
				say(os.Stderr, "warning: %s is not a [[protected]] port in %s, so knocks for it will be refused", p, *cfgPath)
			}
			ports = append(ports, strconv.Quote(p.String()))
		}

		var b strings.Builder
		fmt.Fprintf(&b, "name = %q\npublic_key = %q\nallow = [%s]\n", name, pub.String(), strings.Join(ports, ", "))
		if *maxGrant > 0 {
			fmt.Fprintf(&b, "max_grant = %q\n", maxGrant.String())
		}
		path := filepath.Join(dir, name+".toml")
		// 0640 and never group-writable: anyone who can write here can enrol a key.
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
		if errors.Is(err, fs.ErrExist) {
			return fmt.Errorf("a client named %q already exists (%s); remove it first to replace its key", name, path)
		}
		if err != nil {
			return err
		}
		_, werr := f.WriteString(b.String())
		if _, gid, ok := serviceIDs(); ok && werr == nil {
			werr = f.Chown(0, gid) // by descriptor: the daemon reads it through its group
		}
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			os.Remove(path)
			return werr
		}
		// Re-reading the directory catches a key already enrolled under another name.
		if _, err := keys.LoadDir(dir); err != nil {
			os.Remove(path)
			return fmt.Errorf("not enrolled: %w", err)
		}
		say(os.Stdout, "Enrolled %q.", name)
		return reloadIfRunning(ctx, cfg)

	case "remove":
		if len(pos) != 1 {
			return usageErr("client remove <name>")
		}
		if err := needRoot("client remove"); err != nil {
			return err
		}
		if !nameRE.MatchString(pos[0]) {
			return usageErr("invalid client name %q", pos[0])
		}
		path := filepath.Join(dir, pos[0]+".toml")
		if err := os.Remove(path); err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("no client file %s (see `kapan client list`)", path)
			}
			return err
		}
		say(os.Stdout, "Removed %q. Grants it already holds expire on their own; `kapan revoke` closes them now.", pos[0])
		return reloadIfRunning(ctx, cfg)
	}
	return usageErr("unknown client command %q", sub)
}

func reloadIfRunning(ctx context.Context, cfg *config.Config) error {
	c, err := ipc.Dial(ctx, cfg.IPC.Socket)
	if errors.Is(err, ipc.ErrNotRunning) {
		say(os.Stdout, "kapand is not running; the change applies when it starts.")
		return nil
	}
	if err != nil {
		return fmt.Errorf("saved, but could not tell kapand to reload: %w", err)
	}
	defer c.Close()
	if err := c.Reload(ctx); err != nil {
		return fmt.Errorf("saved, but kapand could not reload: %w", fromDaemon(err))
	}
	say(os.Stdout, "kapand reloaded.")
	return nil
}

func cmdDoctor(args []string) error {
	fl := newFlags("doctor", "doctor [-config path]")
	cfgPath := configFlag(fl)
	if pos, err := parseArgs(fl, args); err != nil {
		return err
	} else if len(pos) != 0 {
		return usageErr("doctor takes no arguments")
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	problems := printFindings(diagnose(cfg))
	if problems > 0 {
		return fmt.Errorf("%d problem(s) found", problems)
	}
	return nil
}

func diagnose(cfg *config.Config) []fw.Finding {
	findings := fw.Diagnose(fw.SpecFromConfig(cfg))

	if _, err := keys.LoadPrivateKey(cfg.SPA.ServerKeyFile); err != nil {
		findings = append(findings, fw.Finding{Severity: fw.Problem, Title: "Server key unusable", Detail: err.Error() + ". Run `kapan init`."})
	}
	store, err := keys.LoadDir(cfg.SPA.KeysDir)
	switch {
	case err != nil:
		findings = append(findings, fw.Finding{Severity: fw.Problem, Title: "Client keys unusable", Detail: err.Error()})
	case store.Len() == 0 && len(cfg.Protected) > 0:
		findings = append(findings, fw.Finding{Severity: fw.Warn, Title: "No client keys enrolled",
			Detail: "Nobody can knock. Once kapand starts, protected ports are reachable only through firewall.static_allow and firewall.trusted_interfaces."})
	}
	if len(cfg.Protected) == 0 {
		findings = append(findings, fw.Finding{Severity: fw.Info, Title: "No protected ports", Detail: "Add [[protected]] entries to hide ports behind a knock."})
	}
	return findings
}

func printFindings(findings []fw.Finding) (problems int) {
	if len(findings) == 0 {
		say(os.Stdout, "No findings.")
		return 0
	}
	for _, f := range findings {
		if f.Severity == fw.Problem {
			problems++
		}
		say(os.Stdout, "[%s] %s\n    %s", strings.ToUpper(f.Severity.String()), f.Title, f.Detail)
	}
	return problems
}

func systemctl(args ...string) error {
	out, err := exec.Command("systemctl", args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("systemctl %s: %w: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func cmdStart(args []string) error {
	fl := newFlags("start", "start [-timeout 60s] [-no-rollback]")
	cfgPath := configFlag(fl)
	timeout := fl.Duration("timeout", 60*time.Second, "undo everything unless `kapan confirm` runs within this time")
	noRollback := fl.Bool("no-rollback", false, "start and enable at boot without the safety rollback (only when you have console access)")
	if pos, err := parseArgs(fl, args); err != nil {
		return err
	} else if len(pos) != 0 {
		return usageErr("start takes no arguments")
	}
	if err := needRoot("start"); err != nil {
		return err
	}
	if *timeout < 10*time.Second || *timeout > time.Hour {
		return usageErr("-timeout must be between 10s and 1h")
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if problems := printFindings(diagnose(cfg)); problems > 0 {
		return fmt.Errorf("not starting: fix the %d problem(s) above first", problems)
	}

	if !*noRollback {
		exe, err := rollbackExecutable()
		if err != nil {
			return err
		}
		// Armed before the rules go live so ports are never closed with no rollback scheduled.
		if err := fw.ArmRollback(exe, cfg.Firewall.Table, *timeout); err != nil {
			return fmt.Errorf("could not arm the safety rollback, so nothing was started: %w\n(-no-rollback skips it, if you have console access)", err)
		}
	}

	// Not enabled until confirm: the rollback timer does not survive a reboot.
	if err := systemctl("restart", serviceName); err != nil {
		// The daemon installs its table before its other parts start, so a failed start would leave ports closed.
		say(os.Stderr, "kapand failed to start: %v", err)
		if terr := teardown(cfg.Firewall.Table); terr != nil {
			return fmt.Errorf("%w\nThe safety rollback is still armed and will retry in at most %s", terr, *timeout)
		}
		return errors.New("start failed and was undone. See `journalctl -u kapand -n 30` for the reason")
	}

	if *noRollback {
		if err := systemctl("enable", serviceName); err != nil {
			return err
		}
		say(os.Stdout, "\nkapand is running and enabled at boot. Protected ports are now closed to everyone who has not knocked.")
		return nil
	}
	say(os.Stdout, `
kapand is running. Protected ports are now closed to everyone who has not knocked.

KEEP THIS SESSION OPEN. From another terminal, check that you can still get in
(knock, then connect). Then run:

    sudo kapan confirm

If you do not confirm within %s, kapand is stopped and its firewall table is
deleted, putting the host back as it was. Until you confirm, a reboot has the
same effect: kapand is not yet enabled at boot.`, *timeout)
	return nil
}

// rollbackExecutable returns this binary's path for the root rollback timer; it must not be replaceable by an unprivileged user.
func rollbackExecutable() (string, error) {
	exe, err := os.Executable()
	if err == nil {
		exe, err = filepath.EvalSymlinks(exe)
	}
	if err != nil {
		return "", fmt.Errorf("cannot locate the kapan binary for the rollback timer: %w", err)
	}
	if err := requireRootOwnedPath(exe); err != nil {
		return "", fmt.Errorf("the rollback timer would run this binary as root later, so it must be installed where only root can write: %w\n(install kapan to /usr/local/bin, or use -no-rollback if you have console access)", err)
	}
	return exe, nil
}

func cmdConfirm(args []string) error {
	if len(args) != 0 {
		return usageErr("confirm takes no arguments")
	}
	if err := needRoot("confirm"); err != nil {
		return err
	}
	if err := systemctl("is-active", "--quiet", serviceName); err != nil {
		return errors.New("kapand is not running, so there is nothing to confirm. If `kapan start` ran more than its\n" +
			"timeout ago, the rollback has already put the host back; see `journalctl -u kapand -n 30` and run `kapan start` again")
	}
	if err := systemctl("enable", serviceName); err != nil {
		return fmt.Errorf("%w\nThe safety rollback is still armed", err)
	}
	if err := fw.DisarmRollback(); err != nil {
		return err
	}
	say(os.Stdout, "Confirmed. kapand stays on and starts at boot.")
	return nil
}

func cmdStop(args []string) error {
	if len(args) != 0 {
		return usageErr("stop takes no arguments")
	}
	if err := needRoot("stop"); err != nil {
		return err
	}
	if err := systemctl("stop", serviceName); err != nil {
		return err
	}
	say(os.Stdout, "kapand stopped. Its firewall table is still in place: protected ports stay closed and knocks are\nnot answered. `kapan remove` deletes the table as well.")
	return nil
}

func cmdRemove(args []string) error {
	fl := newFlags("remove", "remove [-config path] [-table name]")
	cfgPath := configFlag(fl)
	table := fl.String("table", "", "nftables table to delete (default: firewall.table from the config)")
	if pos, err := parseArgs(fl, args); err != nil {
		return err
	} else if len(pos) != 0 {
		return usageErr("remove takes no arguments")
	}
	if err := needRoot("remove"); err != nil {
		return err
	}
	if *table == "" {
		// Guessing the default could delete nothing yet report success.
		cfg, err := loadConfig(*cfgPath)
		if err != nil {
			return fmt.Errorf("cannot read the config to find the table name: %w\nName it yourself: kapan remove -table %s", err, fw.DefaultTable)
		}
		*table = cfg.Firewall.Table
	}
	return teardown(*table)
}

// cmdRollback is run by the safety timer; it is unlisted and must work without a readable config.
func cmdRollback(args []string) error {
	fl := newFlags("rollback", "rollback -table <name>")
	table := fl.String("table", fw.DefaultTable, "nftables table to delete")
	if _, err := parseArgs(fl, args); err != nil {
		return err
	}
	if err := needRoot("rollback"); err != nil {
		return err
	}
	return teardown(*table)
}

func teardown(table string) error {
	// Stop first so the daemon cannot re-create the table; a missing unit is fine.
	stopErr := systemctl("disable", "--now", serviceName)
	if stopErr != nil && systemctl("is-active", "--quiet", serviceName) == nil {
		return fmt.Errorf("could not stop kapand, so its table was left in place (a running daemon reinstalls it): %w", stopErr)
	}
	if err := fw.RemoveTable(table); err != nil {
		return fmt.Errorf("could not delete nftables table %q: %w", table, err)
	}
	// The timer stays armed until the host is back as it was.
	if err := fw.DisarmRollback(); err != nil {
		say(os.Stderr, "warning: could not cancel the rollback timer: %v", err)
	}
	say(os.Stdout, "kapand is stopped and disabled, and its firewall table %q is deleted. Ports are as they were before kapand.", table)
	if stopErr != nil {
		say(os.Stdout, "(note: %v)", stopErr)
	}
	return nil
}
