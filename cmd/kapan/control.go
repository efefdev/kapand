package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net/netip"
	"os"
	"runtime"
	"strings"
	"unicode"

	"github.com/charmbracelet/x/term"

	"github.com/efefdev/kapand/internal/config"
	"github.com/efefdev/kapand/internal/ipc"
	"github.com/efefdev/kapand/internal/model"
	"github.com/efefdev/kapand/internal/tui"
)

const defaultSocket = "/run/kapand/kapand.sock"

// socketFlag registers -socket and -config; the socket defaults to ipc.socket from the config.
func socketFlag(fl *flag.FlagSet) func() string {
	socket := fl.String("socket", "", "kapand's control socket (default: ipc.socket from the config, else "+defaultSocket+")")
	cfgPath := fl.String("config", config.DefaultPath, "configuration file to read ipc.socket from")
	return func() string {
		if *socket != "" {
			return *socket
		}
		if cfg, err := config.Load(*cfgPath); err == nil && cfg.IPC.Socket != "" {
			return cfg.IPC.Socket
		}
		return defaultSocket
	}
}

func dial(ctx context.Context, socket string) (*ipc.Client, error) {
	c, err := ipc.Dial(ctx, socket)
	switch {
	case errors.Is(err, ipc.ErrNotRunning) && runtime.GOOS != "linux":
		return nil, errors.New("there is no kapand on this machine: the daemon runs only on Linux; here kapan can keygen, profile and knock")
	case errors.Is(err, ipc.ErrNotRunning):
		return nil, fmt.Errorf("kapand is not running (no daemon at %s); start it with `sudo kapan start`", socket)
	case errors.Is(err, ipc.ErrPermission):
		return nil, fmt.Errorf("no permission to use %s; run with sudo or add yourself to the kapand group", socket)
	}
	return c, err
}

// fromDaemon makes an error received over the control socket safe to print on an administrator's terminal.
func fromDaemon(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(printable(err.Error()))
}

func printable(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || (r >= 0x7f && r <= 0x9f) || unicode.Is(unicode.Cf, r):
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func cmdStatus(ctx context.Context, args []string) error {
	fl := newFlags("status", "status [-json]")
	socket := socketFlag(fl)
	asJSON := fl.Bool("json", false, "print the status as JSON")
	if pos, err := parseArgs(fl, args); err != nil {
		return err
	} else if len(pos) != 0 {
		return usageErr("status takes no arguments")
	}
	c, err := dial(ctx, socket())
	if err != nil {
		return err
	}
	defer c.Close()
	st, err := c.Status(ctx)
	if err != nil {
		return fromDaemon(err)
	}
	if *asJSON {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(st)
	}

	width, color := 0, false
	if fd := os.Stdout.Fd(); term.IsTerminal(fd) {
		if w, _, err := term.GetSize(fd); err == nil {
			width = w
		}
		color = os.Getenv("NO_COLOR") == ""
	}
	fmt.Print(tui.RenderStatus(st, width, color))
	return nil
}

func cmdTUI(ctx context.Context, args []string) error {
	fl := newFlags("tui", "tui")
	socket := socketFlag(fl)
	if pos, err := parseArgs(fl, args); err != nil {
		return err
	} else if len(pos) != 0 {
		return usageErr("tui takes no arguments")
	}
	// Dial first so a missing daemon or permission problem is reported plainly.
	c, err := dial(ctx, socket())
	if err != nil {
		return err
	}
	defer c.Close()
	return tuiExit(tui.Run(ctx, c), ctx.Err() != nil)
}

// tuiExit makes a dashboard ended by SIGINT, SIGTERM or SIGHUP a failure. ctx is cancelled by the same signals
// and may win the race with the dashboard's own handler, in which case tui.Run returns nil.
func tuiExit(err error, signalled bool) error {
	if errors.Is(err, tui.ErrInterrupted) || (err == nil && signalled) {
		return tui.ErrInterrupted
	}
	return err
}

func cmdRevoke(ctx context.Context, args []string) error {
	fl := newFlags("revoke", "revoke <address> <port>   e.g. revoke 203.0.113.7 tcp/22")
	socket := socketFlag(fl)
	pos, err := parseArgs(fl, args)
	if err != nil {
		return err
	}
	if len(pos) != 2 {
		fl.Usage()
		return usageErr("revoke needs an address and a port")
	}
	addr, err := netip.ParseAddr(pos[0])
	if err != nil {
		return usageErr("invalid address %q", pos[0])
	}
	port, err := model.ParsePortSpec(pos[1])
	if err != nil {
		return usageErr("%v", err)
	}
	c, err := dial(ctx, socket())
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Revoke(ctx, addr, port); err != nil {
		return fromDaemon(err)
	}
	say(os.Stdout, "Revoked %s for %s. Connections that are already open stay open until they end.", port, addr)
	return nil
}

func cmdReload(ctx context.Context, args []string) error {
	fl := newFlags("reload", "reload")
	socket := socketFlag(fl)
	if pos, err := parseArgs(fl, args); err != nil {
		return err
	} else if len(pos) != 0 {
		return usageErr("reload takes no arguments")
	}
	c, err := dial(ctx, socket())
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Reload(ctx); err != nil {
		return fmt.Errorf("reload failed, the previous configuration is still active: %w", fromDaemon(err))
	}
	say(os.Stdout, "Configuration and client keys reloaded.")
	return nil
}
