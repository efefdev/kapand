//go:build linux

package fw

import (
	"bytes"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// The rollback is a transient systemd timer, not a goroutine, so it fires even if kapand, kapan or the admin's SSH session dies.
// It does not survive a reboot, which is fine because an unconfirmed kapand is not enabled at boot.

const rollbackUnit = "kapand-rollback"

const (
	rollbackTimer   = rollbackUnit + ".timer"
	rollbackService = rollbackUnit + ".service"
)

// armCommand builds the systemd-run invocation. AccuracySec=1s (default is one minute), RemainAfterElapse=no
// (unload after firing) and --collect (a failed service must not block the unit name) are deliberate.
func armCommand(exe, table string, d time.Duration) ([]string, error) {
	if !filepath.IsAbs(exe) {
		return nil, fmt.Errorf("rollback executable %q is not an absolute path", exe)
	}
	if err := validTableName(table); err != nil {
		return nil, err
	}
	if d < time.Second {
		return nil, fmt.Errorf("rollback delay %v is shorter than 1s", d)
	}
	secs := int64((d + time.Second - 1) / time.Second) // round up: never earlier than asked
	return []string{
		"systemd-run",
		"--unit=" + rollbackUnit,
		"--description=kapand lock-out rollback: deletes nftables table inet " + table + " unless confirmed",
		fmt.Sprintf("--on-active=%ds", secs),
		"--timer-property=AccuracySec=1s",
		"--timer-property=RemainAfterElapse=no",
		"--collect",
		"--quiet",
		"--",
		exe, "rollback", "--table", table,
	}, nil
}

func disarmCommand() []string { return []string{"systemctl", "stop", rollbackTimer} }

func resetFailedCommand() []string {
	return []string{"systemctl", "reset-failed", rollbackTimer, rollbackService}
}

func armedCommand() []string {
	return []string{"systemctl", "show", "--property=ActiveState,SubState", rollbackTimer}
}

func parseArmed(out string) bool {
	var active, sub string
	for line := range strings.Lines(out) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		switch k {
		case "ActiveState":
			active = v
		case "SubState":
			sub = v
		}
	}
	return active == "active" && sub == "waiting"
}

func run(argv []string) ([]byte, error) {
	cmd := exec.Command(argv[0], argv[1:]...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	err := cmd.Run()
	if err != nil {
		return out.Bytes(), fmt.Errorf("%s: %w: %s", strings.Join(argv, " "), err, strings.TrimSpace(out.String()))
	}
	return out.Bytes(), nil
}

// ArmRollback schedules `<exe> rollback --table <table>` after d as a transient systemd timer, replacing any armed one.
// exe must be the absolute path of the kapan binary.
func ArmRollback(exe, table string, d time.Duration) error {
	argv, err := armCommand(exe, table, d)
	if err != nil {
		return fmt.Errorf("fw: %w", err)
	}
	if err := DisarmRollback(); err != nil {
		return err
	}
	if _, err := run(argv); err != nil {
		return fmt.Errorf("fw: arm rollback: %w", err)
	}
	return nil
}

// DisarmRollback stops the rollback timer. It is not an error if none is armed.
func DisarmRollback() error {
	_, err := run(disarmCommand())
	var exitErr *exec.ExitError
	// systemctl exits 5 when the unit is not loaded.
	if err != nil && !(errors.As(err, &exitErr) && exitErr.ExitCode() == 5) {
		return fmt.Errorf("fw: disarm rollback: %w", err)
	}
	// Clear a failed state so the unit name is free.
	_, _ = run(resetFailedCommand())
	return nil
}

// RollbackArmed reports whether the rollback timer is waiting to fire.
func RollbackArmed() (bool, error) {
	out, err := run(armedCommand())
	if err != nil {
		return false, fmt.Errorf("fw: rollback status: %w", err)
	}
	return parseArmed(string(out)), nil
}
