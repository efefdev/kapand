//go:build linux

package fw

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFlushesRuleset(t *testing.T) {
	for _, tc := range []struct {
		script string
		want   bool
	}{
		{"#!/usr/sbin/nft -f\n\nflush ruleset\n\ntable inet filter {\n}\n", true},
		{"  flush   ruleset  # wipe\n", true},
		{"table inet x {}; flush ruleset\n", true},
		{"# flush ruleset\n", false},
		{"flush table inet filter\n", false},
		{"table inet filter\ndelete table inet filter\n", false},
		{"", false},
	} {
		if got := flushesRuleset(tc.script); got != tc.want {
			t.Errorf("flushesRuleset(%q) = %t, want %t", tc.script, got, tc.want)
		}
	}
}

func TestNftablesServiceFindings(t *testing.T) {
	dir := t.TempDir()
	flushing := filepath.Join(dir, "nftables.conf")
	clean := filepath.Join(dir, "clean.conf")
	if err := os.WriteFile(flushing, []byte("flush ruleset\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(clean, []byte("table inet filter {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := nftablesConfs
	defer func() { nftablesConfs = old }()

	nftablesConfs = []string{clean, filepath.Join(dir, "missing.conf")}
	if fs := nftablesServiceFindings(); len(fs) != 0 {
		t.Errorf("findings without flush ruleset: %+v", fs)
	}
	nftablesConfs = []string{flushing, clean}
	fs := nftablesServiceFindings()
	if len(fs) != 1 || fs[0].Severity != Warn || !strings.Contains(fs[0].Detail, flushing) {
		t.Fatalf("findings = %+v", fs)
	}
	t.Log(fs[0].Detail)
}
