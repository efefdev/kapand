// Command kapan sets up and talks to kapand, and sends knocks.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/efefdev/kapand/internal/version"
)

const usage = `kapan — control kapand and send knocks

Client (any machine):
  kapan keygen                         create this machine's key and print its public half
  kapan profile add <name> ...         remember a server (host, its public key, default port)
  kapan profile list
  kapan knock <profile> [flags]        open a port on the server for this machine's address

Server (run as root):
  kapan init                           create /etc/kapand, the config and the server key
  kapan client add <name> <key> ...    enrol a client key
  kapan client list | remove <name>
  kapan doctor                         check the host for things that conflict with kapand
  kapan start [-timeout 60s]           start kapand; rolled back unless confirmed in time
  kapan confirm                        keep the running setup (cancels the rollback)
  kapan stop                           stop kapand (protected ports stay closed)
  kapan remove                         stop kapand and delete its firewall table

Server (members of the kapand group):
  kapan status [-json]                 one-shot status
  kapan tui                            live dashboard
  kapan revoke <address> <port>        close a port that a knock opened
  kapan reload                         re-read the config and client keys

  kapan version

Run "kapan <command> -h" for a command's flags.
`

// errUsage classifies an error as a malformed command line rather than a failure.
var errUsage = errors.New("usage")

type usageError string

func (e usageError) Error() string        { return string(e) }
func (e usageError) Is(target error) bool { return target == errUsage }

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cmd, args := os.Args[1], os.Args[2:]
	var err error
	switch cmd {
	case "keygen":
		err = cmdKeygen(args)
	case "profile":
		err = cmdProfile(args)
	case "knock":
		err = cmdKnock(ctx, args)
	case "status":
		err = cmdStatus(ctx, args)
	case "tui":
		err = cmdTUI(ctx, args)
	case "revoke":
		err = cmdRevoke(ctx, args)
	case "reload":
		err = cmdReload(ctx, args)
	case "init", "client", "doctor", "start", "confirm", "stop", "remove", "rollback":
		err = serverCommand(ctx, cmd, args)
	case "version", "-version", "--version":
		fmt.Println("kapan", version.Version)
	case "help", "-h", "-help", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprintf(os.Stderr, "kapan: unknown command %q\n\n%s", cmd, usage)
		os.Exit(2)
	}

	switch {
	case err == nil:
	case errors.Is(err, flag.ErrHelp):
	case errors.Is(err, errUsage):
		fmt.Fprintln(os.Stderr, "kapan:", err)
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "kapan:", err)
		os.Exit(1)
	}
}

// newFlags returns a flag set whose -h output starts with the given synopsis.
func newFlags(name, synopsis string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.Usage = func() {
		fmt.Fprintf(fs.Output(), "usage: kapan %s\n", synopsis)
		fs.PrintDefaults()
	}
	return fs
}

// parseArgs parses flags anywhere among the arguments (flag stops at the first positional) and returns the positionals.
func parseArgs(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	out := fs.Output()
	for {
		// The flag package prints its own error; main prints it once instead.
		fs.SetOutput(io.Discard)
		err := fs.Parse(args)
		fs.SetOutput(out)
		if err != nil {
			if errors.Is(err, flag.ErrHelp) {
				fs.Usage()
				return nil, err
			}
			return nil, usageErr("%v", err)
		}
		if fs.NArg() == 0 {
			return pos, nil
		}
		pos = append(pos, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func usageErr(format string, a ...any) error {
	return usageError(fmt.Sprintf(format, a...))
}

func say(w io.Writer, format string, a ...any) { fmt.Fprintf(w, format+"\n", a...) }
