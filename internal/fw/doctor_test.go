//go:build linux

package fw

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/efefdev/kapand/internal/model"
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

func TestNatPorts(t *testing.T) {
	match := []expr.Any{
		&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_TCP}},
		&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
		&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: be16(2222)},
	}
	local := map[string]bool{string([]byte{10, 0, 0, 1}): true}
	redirect := append(slices.Clone(match), &expr.Immediate{Register: 1, Data: be16(22)}, &expr.Redir{RegisterProtoMin: 1})
	from, to, ok := natPorts(redirect, local)
	if !ok || from != (model.PortSpec{Proto: model.TCP, Port: 2222}) || to != (model.PortSpec{Proto: model.TCP, Port: 22}) {
		t.Errorf("redirect: %v %v %v", from, to, ok)
	}
	dnat := func(addr []byte) []expr.Any {
		return append(slices.Clone(match),
			&expr.Immediate{Register: 1, Data: addr},
			&expr.Immediate{Register: 2, Data: be16(22)},
			&expr.NAT{Type: expr.NATTypeDestNAT, Family: unix.NFPROTO_IPV4, RegAddrMin: 1, RegProtoMin: 2})
	}
	if _, to, ok := natPorts(dnat([]byte{10, 0, 0, 1}), local); !ok || to.Port != 22 {
		t.Errorf("dnat to a local address: %v %v", to, ok)
	}
	if _, _, ok := natPorts(dnat([]byte{172, 17, 0, 2}), local); ok {
		t.Error("dnat to another host reported")
	}
}
