//go:build linux

package fw

import (
	"slices"
	"testing"
	"time"
)

func TestArmCommand(t *testing.T) {
	got, err := armCommand("/usr/local/bin/kapan", "kapand", 90*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"systemd-run",
		"--unit=kapand-rollback",
		"--description=kapand lock-out rollback: deletes nftables table inet kapand unless confirmed",
		"--on-active=90s",
		"--timer-property=AccuracySec=1s",
		"--timer-property=RemainAfterElapse=no",
		"--collect",
		"--quiet",
		"--",
		"/usr/local/bin/kapan", "rollback", "--table", "kapand",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("armCommand =\n%q\nwant\n%q", got, want)
	}

	got, _ = armCommand("/k", "t", 1500*time.Millisecond)
	if !slices.Contains(got, "--on-active=2s") {
		t.Errorf("1.5s not rounded up: %q", got)
	}

	for _, tc := range []struct {
		exe, table string
		d          time.Duration
	}{
		{"kapan", "kapand", time.Minute},
		{"/k", "--now", time.Minute},
		{"/k", "a;rm -rf /", time.Minute},
		{"/k", "kapand", 500 * time.Millisecond},
		{"/k", "kapand", -time.Second},
	} {
		if _, err := armCommand(tc.exe, tc.table, tc.d); err == nil {
			t.Errorf("armCommand(%q, %q, %v) accepted", tc.exe, tc.table, tc.d)
		}
	}
}

func TestDisarmCommands(t *testing.T) {
	if got := disarmCommand(); !slices.Equal(got, []string{"systemctl", "stop", "kapand-rollback.timer"}) {
		t.Errorf("disarmCommand = %q", got)
	}
	if got := resetFailedCommand(); !slices.Equal(got, []string{"systemctl", "reset-failed", "kapand-rollback.timer", "kapand-rollback.service"}) {
		t.Errorf("resetFailedCommand = %q", got)
	}
}
