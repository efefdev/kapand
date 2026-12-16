//go:build linux

// Privileged tests against the real kernel; they skip without CAP_NET_ADMIN. Run with:
//
//	KAPAND_DOCKER_FLAGS="--privileged" scripts/go.sh test ./internal/fw/ -v

package fw

import (
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"github.com/efefdev/kapand/internal/model"
)

const testTable = "kapandtest"

func requireNFT(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root in a disposable network namespace: KAPAND_DOCKER_FLAGS=--privileged scripts/go.sh test ./internal/fw/")
	}
	c, err := nftables.New()
	if err != nil {
		t.Skipf("nf_tables unavailable: %v", err)
	}
	if _, err := c.ListTables(); err != nil {
		if errors.Is(err, unix.EPERM) {
			t.Skip("nf_tables not writable (missing CAP_NET_ADMIN; run docker with --privileged)")
		}
		t.Skipf("nf_tables unavailable: %v", err)
	}
}

func testSpec() Spec {
	return Spec{
		Table:             testTable,
		SPAPort:           62201,
		NFLogGroup:        42,
		RateLimit:         20,
		RateLimitPerSrc:   5,
		Protected:         []model.PortSpec{tcp22, udp51820},
		TrustedInterfaces: []string{"tailscale0"},
		StaticAllow:       pfx("10.0.0.0/8", "192.0.2.0/24", "2001:db8::/32"),
	}
}

func newTestFirewall(t *testing.T, s Spec) *Firewall {
	t.Helper()
	f, err := New(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = RemoveTable(s.Table)
		_ = f.Close()
	})
	return f
}

func logNFT(t *testing.T, table string) {
	t.Helper()
	if _, err := exec.LookPath("nft"); err != nil {
		return
	}
	out, err := exec.Command("nft", "list", "table", "inet", table).CombinedOutput()
	if err != nil {
		t.Errorf("nft list table failed: %v\n%s", err, out)
		return
	}
	t.Logf("nft list table inet %s:\n%s", table, out)
}

func countTables(t *testing.T, name string) int {
	t.Helper()
	c, _ := nftables.New()
	tables, err := c.ListTables()
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, tb := range tables {
		if tb.Name == name {
			n++
		}
	}
	return n
}

func TestApplyStructure(t *testing.T) {
	requireNFT(t)
	spec := testSpec()
	f := newTestFirewall(t, spec)
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	logNFT(t, testTable)

	n, _ := spec.normalize()
	c, _ := nftables.New()
	if diffs := mustInspect(t, c, n); len(diffs) > 0 {
		t.Fatalf("installed table differs from spec: %v", diffs)
	}

	ch, err := c.ListChain(inetTable(testTable), chainPre)
	if err != nil {
		t.Fatal(err)
	}
	if *ch.Hooknum != *nftables.ChainHookPrerouting || *ch.Priority != -150 || *ch.Policy != nftables.ChainPolicyAccept {
		t.Errorf("chain pre: hook %d prio %d policy %d", *ch.Hooknum, *ch.Priority, *ch.Policy)
	}
	rules, err := c.GetRules(inetTable(testTable), ch)
	if err != nil || len(rules) != 3 {
		t.Fatalf("chain pre: %d rules, err %v", len(rules), err)
	}
	ch, err = c.ListChain(inetTable(testTable), chainInput)
	if err != nil || *ch.Hooknum != *nftables.ChainHookInput || *ch.Priority != -150 {
		t.Fatalf("chain input: %+v, %v", ch, err)
	}
	for _, name := range []string{setKnock4, setKnock6} {
		s, err := c.GetSetByName(inetTable(testTable), name)
		if err != nil || !s.Dynamic || !s.HasTimeout || s.Timeout != meterTimeout || s.Size != meterSize {
			t.Fatalf("set %s: %+v err %v", name, s, err)
		}
	}
	s, err := c.GetSetByName(inetTable(testTable), setAllow4)
	if err != nil || !s.HasTimeout || s.KeyType.Bytes != allow4KeyLen {
		t.Fatalf("set allow4: %+v err %v", s, err)
	}

	other := testSpec()
	other.Protected = []model.PortSpec{tcp22}
	on, _ := other.normalize()
	if diffs := mustInspect(t, c, on); len(diffs) == 0 {
		t.Error("inspectTable did not notice a changed protected set")
	}
	other = testSpec()
	other.SPAPort = 1
	on, _ = other.normalize()
	if diffs := mustInspect(t, c, on); len(diffs) == 0 {
		t.Error("inspectTable did not notice a changed SPA port")
	}
	other = testSpec()
	other.RateLimitPerSrc = 6
	on, _ = other.normalize()
	if diffs := mustInspect(t, c, on); len(diffs) == 0 {
		t.Error("inspectTable did not notice a changed per-source rate")
	}

	d, err := f.Dropped()
	if err != nil || d != 0 {
		t.Errorf("Dropped = %d, %v; want 0", d, err)
	}
}

func TestApplyEmptySets(t *testing.T) {
	requireNFT(t)
	spec := Spec{Table: testTable, SPAPort: 62201, RateLimit: 1, RateLimitPerSrc: 1}
	f := newTestFirewall(t, spec)
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	n, _ := spec.normalize()
	c, _ := nftables.New()
	if diffs := mustInspect(t, c, n); len(diffs) > 0 {
		t.Fatalf("installed table differs from spec: %v", diffs)
	}
	if err := f.Grant(netip.MustParseAddr("192.0.2.1"), tcp22, time.Second); err == nil {
		t.Error("Grant accepted an unprotected port")
	}
}

func TestApplyIdempotent(t *testing.T) {
	requireNFT(t)
	spec := testSpec()
	f := newTestFirewall(t, spec)
	for i := range 3 {
		if err := f.Apply(); err != nil {
			t.Fatalf("Apply #%d: %v", i+1, err)
		}
	}
	if n := countTables(t, testTable); n != 1 {
		t.Fatalf("%d tables named %s, want 1", n, testTable)
	}
	n, _ := spec.normalize()
	c, _ := nftables.New()
	if diffs := mustInspect(t, c, n); len(diffs) > 0 {
		t.Fatalf("after repeated Apply: %v", diffs)
	}
}

func findGrant(gs []model.Grant, a netip.Addr, p model.PortSpec) (model.Grant, bool) {
	i := slices.IndexFunc(gs, func(g model.Grant) bool { return g.Addr == a && g.Port == p })
	if i < 0 {
		return model.Grant{}, false
	}
	return gs[i], true
}

func TestGrantRoundTrip(t *testing.T) {
	requireNFT(t)
	f := newTestFirewall(t, testSpec())
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name  string
		addr  netip.Addr
		want  netip.Addr
		port  model.PortSpec
		other model.PortSpec
	}{
		{"v4", netip.MustParseAddr("198.51.100.9"), netip.MustParseAddr("198.51.100.9"), tcp22, udp51820},
		{"v4-mapped", netip.MustParseAddr("::ffff:198.51.100.10"), netip.MustParseAddr("198.51.100.10"), udp51820, tcp22},
		{"v6", netip.MustParseAddr("2001:db8::9"), netip.MustParseAddr("2001:db8::9"), tcp22, udp51820},
		{"v6 zone dropped", netip.MustParseAddr("fe80::1%eth0"), netip.MustParseAddr("fe80::1"), udp51820, tcp22},
	} {
		t.Run(tc.name, func(t *testing.T) {
			start := time.Now()
			if err := f.Grant(tc.addr, tc.port, 2*time.Second); err != nil {
				t.Fatal(err)
			}
			gs, err := f.Grants()
			if err != nil {
				t.Fatal(err)
			}
			g, ok := findGrant(gs, tc.want, tc.port)
			if !ok {
				t.Fatalf("grant %v %v not read back; got %v", tc.want, tc.port, gs)
			}
			if g.Client != "" {
				t.Errorf("Client = %q, want empty", g.Client)
			}
			if exp := start.Add(2 * time.Second); g.Expires.Before(exp.Add(-200*time.Millisecond)) || g.Expires.After(exp.Add(200*time.Millisecond)) {
				t.Errorf("Expires = %v, want about %v", g.Expires, exp)
			}
			if _, ok := findGrant(gs, tc.want, tc.other); ok {
				t.Errorf("grant leaked to %v", tc.other)
			}

			if err := f.Grant(tc.addr, tc.port, 500*time.Millisecond); err != nil {
				t.Fatal(err)
			}
			gs, _ = f.Grants()
			if g2, ok := findGrant(gs, tc.want, tc.port); !ok || g2.Expires.Before(g.Expires.Add(-50*time.Millisecond)) {
				t.Errorf("shorter refresh shortened the grant: %v -> %v (found %t)", g.Expires, g2.Expires, ok)
			}

			if err := f.Grant(tc.addr, tc.port, 10*time.Second); err != nil {
				t.Fatal(err)
			}
			gs, _ = f.Grants()
			if g3, ok := findGrant(gs, tc.want, tc.port); !ok || g3.Expires.Before(start.Add(9*time.Second)) {
				t.Errorf("longer refresh did not extend: %v (found %t)", g3.Expires, ok)
			}
			if n := len(gs); n != 1 {
				t.Errorf("%d grants after refreshes, want 1: %v", n, gs)
			}

			if existed, err := f.RevokeGrant(tc.addr, tc.port); err != nil || !existed {
				t.Fatalf("revoke = %t, %v", existed, err)
			}
			if existed, err := f.RevokeGrant(tc.addr, tc.port); err != nil || existed {
				t.Errorf("revoking an absent grant = %t, %v", existed, err)
			}
			gs, _ = f.Grants()
			if len(gs) != 0 {
				t.Errorf("grants after revoke: %v", gs)
			}
		})
	}

	t.Run("expiry", func(t *testing.T) {
		a4, a6 := netip.MustParseAddr("198.51.100.20"), netip.MustParseAddr("2001:db8::20")
		if err := f.Grant(a4, tcp22, 1500*time.Millisecond); err != nil {
			t.Fatal(err)
		}
		if err := f.Grant(a6, udp51820, 1500*time.Millisecond); err != nil {
			t.Fatal(err)
		}
		if gs, _ := f.Grants(); len(gs) != 2 {
			t.Fatalf("grants = %v, want 2", gs)
		}
		time.Sleep(2 * time.Second)
		gs, err := f.Grants()
		if err != nil || len(gs) != 0 {
			t.Fatalf("after expiry: %v %v", gs, err)
		}
		if err := f.Grant(a4, tcp22, time.Second); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("invalid", func(t *testing.T) {
		if err := f.Grant(netip.Addr{}, tcp22, time.Second); err == nil {
			t.Error("accepted invalid address")
		}
		if err := f.Grant(netip.MustParseAddr("0.0.0.0"), tcp22, time.Second); err == nil {
			t.Error("accepted unspecified address")
		}
		if err := f.Grant(netip.MustParseAddr("192.0.2.1"), model.PortSpec{Proto: model.TCP, Port: 80}, time.Second); err == nil {
			t.Error("accepted unprotected port")
		}
		if err := f.Grant(netip.MustParseAddr("192.0.2.1"), tcp22, 0); err == nil {
			t.Error("accepted zero ttl")
		}
		if err := f.Grant(netip.MustParseAddr("192.0.2.1"), tcp22, MaxGrantTTL+time.Hour); err == nil {
			t.Error("accepted huge ttl")
		}
	})
}

func TestGrantsSurviveReapply(t *testing.T) {
	requireNFT(t)
	spec := testSpec()
	f := newTestFirewall(t, spec)
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	a4, a6 := netip.MustParseAddr("198.51.100.30"), netip.MustParseAddr("2001:db8::30")
	for _, g := range []struct {
		a netip.Addr
		p model.PortSpec
	}{{a4, tcp22}, {a6, tcp22}, {a4, udp51820}} {
		if err := f.Grant(g.a, g.p, 30*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	before, err := f.Grants()
	if err != nil || len(before) != 3 {
		t.Fatalf("before: %v %v", before, err)
	}
	time.Sleep(time.Second)

	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	after, err := f.Grants()
	if err != nil || len(after) != 3 {
		t.Fatalf("after same-spec Apply: %v %v", after, err)
	}
	for _, b := range before {
		a, ok := findGrant(after, b.Addr, b.Port)
		if !ok {
			t.Fatalf("grant %v %v lost", b.Addr, b.Port)
		}
		if d := a.Expires.Sub(b.Expires); d < -150*time.Millisecond || d > 150*time.Millisecond {
			t.Errorf("grant %v %v expiry moved by %v", b.Addr, b.Port, d)
		}
	}

	spec2 := spec
	spec2.Protected = []model.PortSpec{tcp22}
	f2, err := New(spec2, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := f2.Apply(); err != nil {
		t.Fatal(err)
	}
	after2, err := f2.Grants()
	if err != nil {
		t.Fatal(err)
	}
	if len(after2) != 2 {
		t.Fatalf("after shrinking protected ports: %v", after2)
	}
	if _, ok := findGrant(after2, a4, udp51820); ok {
		t.Error("grant for an unprotected port survived")
	}
	for _, p := range []netip.Addr{a4, a6} {
		if _, ok := findGrant(after2, p, tcp22); !ok {
			t.Errorf("grant %v tcp/22 lost", p)
		}
	}
}

func testTableExists(name string) (bool, error) {
	c, err := newConn()
	if err != nil {
		return false, err
	}
	return tableExists(c, name)
}

func TestRemoveTable(t *testing.T) {
	requireNFT(t)
	f := newTestFirewall(t, testSpec())
	if ok, err := testTableExists(testTable); err != nil || ok {
		t.Fatalf("table exists before Apply = %t, %v", ok, err)
	}
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	if ok, err := testTableExists(testTable); err != nil || !ok {
		t.Fatalf("table exists after Apply = %t, %v", ok, err)
	}
	if err := RemoveTable(testTable); err != nil {
		t.Fatal(err)
	}
	if ok, _ := testTableExists(testTable); ok {
		t.Fatal("table still exists after RemoveTable")
	}
	if err := RemoveTable(testTable); err != nil {
		t.Fatalf("RemoveTable of absent table: %v", err)
	}
	if err := RemoveTable("bad name"); err == nil {
		t.Error("RemoveTable accepted an invalid name")
	}

	c, _ := nftables.New()
	c.AddTable(&nftables.Table{Name: "someoneelse", Family: nftables.TableFamilyINet})
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = RemoveTable("someoneelse") }()
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	if err := RemoveTable(testTable); err != nil {
		t.Fatal(err)
	}
	if ok, _ := testTableExists("someoneelse"); !ok {
		t.Error("RemoveTable deleted a foreign table")
	}

	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Apply(); !errors.Is(err, ErrClosed) {
		t.Errorf("Apply after Close = %v, want ErrClosed", err)
	}
}

func TestDiagnose(t *testing.T) {
	requireNFT(t)
	spec := testSpec()
	spec.TrustedInterfaces = nil
	spec.StaticAllow = nil
	f := newTestFirewall(t, spec)

	has := func(fs []Finding, sev Severity, title string) bool {
		return slices.ContainsFunc(fs, func(x Finding) bool { return x.Severity == sev && x.Title == title })
	}
	fs := Diagnose(spec)
	if !has(fs, Warn, "kapand's table is not installed") || !has(fs, Warn, "No way in without a knock") {
		t.Errorf("before Apply: %+v", fs)
	}
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	fs = Diagnose(spec)
	if !has(fs, Info, "kapand's table matches the configuration") {
		t.Errorf("after Apply: %+v", fs)
	}

	c, _ := nftables.New()
	tb := c.AddTable(&nftables.Table{Name: "strict", Family: nftables.TableFamilyIPv4})
	drop := nftables.ChainPolicyDrop
	c.AddChain(&nftables.Chain{Name: "input", Table: tb, Type: nftables.ChainTypeFilter,
		Hooknum: nftables.ChainHookInput, Priority: nftables.ChainPriorityFilter, Policy: &drop})
	if err := c.Flush(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		c.DelTable(tb)
		_ = c.Flush()
	}()
	fs = Diagnose(spec)
	if !has(fs, Warn, "Another firewall drops incoming traffic by default") {
		t.Errorf("foreign drop policy not reported: %+v", fs)
	}

	changed := spec
	changed.SPAPort = 1000
	if fs := Diagnose(changed); !has(fs, Warn, "kapand's table differs from the configuration") {
		t.Errorf("changed spec not reported: %+v", fs)
	}
	if fs := Diagnose(Spec{}); !has(fs, Problem, "Firewall configuration is invalid") {
		t.Errorf("invalid spec not reported: %+v", fs)
	}
	for _, x := range Diagnose(spec) {
		t.Logf("%-7s %s: %s", x.Severity, x.Title, x.Detail)
	}
}

func TestFailedApplyKeepsOldTable(t *testing.T) {
	requireNFT(t)
	spec := testSpec()
	f := newTestFirewall(t, spec)
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("198.51.100.40")
	if err := f.Grant(a, tcp22, 30*time.Second); err != nil {
		t.Fatal(err)
	}

	changed := spec
	changed.Protected = []model.PortSpec{{Proto: model.TCP, Port: 2022}}
	cn, _ := changed.normalize()
	c, _ := nftables.New()
	bad := []carriedGrant{{set: setAllow4, key: []byte{1, 2, 3}, timeout: time.Second}}
	if err := buildRuleset(c, cn, bad, nftables.CounterObj{}); err != nil {
		t.Fatal(err)
	}
	if err := c.Flush(); err == nil {
		t.Fatal("kernel accepted a malformed element; cannot test atomicity this way")
	}

	n, _ := spec.normalize()
	c, _ = nftables.New()
	if diffs := mustInspect(t, c, n); len(diffs) > 0 {
		t.Fatalf("old table damaged by a rejected batch: %v", diffs)
	}
	gs, err := f.Grants()
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := findGrant(gs, a, tcp22); !ok {
		t.Fatalf("grant lost by a rejected batch: %v", gs)
	}
}

func TestConcurrentUse(t *testing.T) {
	requireNFT(t)
	f := newTestFirewall(t, testSpec())
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := range 4 {
		wg.Go(func() {
			for j := range 20 {
				a := netip.AddrFrom4([4]byte{198, 51, 100, byte(i*20 + j)})
				if err := f.Grant(a, tcp22, 10*time.Second); err != nil {
					errs <- err
					return
				}
			}
		})
	}
	wg.Go(func() {
		for range 20 {
			if _, err := f.Grants(); err != nil {
				errs <- err
				return
			}
			if _, err := f.Dropped(); err != nil {
				errs <- err
				return
			}
		}
	})
	wg.Go(func() {
		for range 3 {
			if err := f.Apply(); err != nil {
				errs <- err
				return
			}
		}
	})
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	gs, err := f.Grants()
	if err != nil || len(gs) != 80 {
		t.Fatalf("%d grants after concurrent use (want 80), err %v", len(gs), err)
	}
}

func mustInspect(t *testing.T, c *nftables.Conn, n *normalized) []string {
	t.Helper()
	diffs, err := inspectTable(c, n)
	if err != nil {
		t.Fatalf("inspectTable: %v", err)
	}
	return diffs
}

func TestIntact(t *testing.T) {
	requireNFT(t)
	f := newTestFirewall(t, testSpec())
	if ok, err := f.Intact(); err != nil || ok {
		t.Fatalf("Intact before Apply = %t, %v; want false, nil", ok, err)
	}
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.Intact(); err != nil || !ok {
		t.Fatalf("Intact after Apply = %t, %v; want true, nil", ok, err)
	}
	if err := f.Grant(netip.MustParseAddr("198.51.100.50"), tcp22, 10*time.Second); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.Intact(); err != nil || !ok {
		t.Fatalf("Intact with a grant = %t, %v; want true", ok, err)
	}

	tb := inetTable(testTable)
	alter := []struct {
		name string
		do   func(c *nftables.Conn)
	}{
		{"chain pre flushed", func(c *nftables.Conn) { c.FlushChain(&nftables.Chain{Name: chainPre, Table: tb}) }},
		{"all rules flushed", func(c *nftables.Conn) { c.FlushTable(tb) }},
		{"protected set flushed", func(c *nftables.Conn) { c.FlushSet(&nftables.Set{Name: setProtected, Table: tb}) }},
		{"table deleted (nft flush ruleset)", func(c *nftables.Conn) { c.DelTable(tb) }},
		{"table made dormant", func(*nftables.Conn) { nftCmd(t, "add table inet "+testTable+" { flags dormant; }") }},
		{"chain input flushed", func(c *nftables.Conn) { c.FlushChain(&nftables.Chain{Name: chainInput, Table: tb}) }},
		{"rule replaced, same comment", func(c *nftables.Conn) { replaceGuardDrop(t, c, tb) }},
	}
	for _, a := range alter {
		t.Run(a.name, func(t *testing.T) {
			if err := f.Apply(); err != nil {
				t.Fatal(err)
			}
			c, _ := nftables.New()
			a.do(c)
			if err := c.Flush(); err != nil {
				t.Fatal(err)
			}
			if ok, err := f.Intact(); err != nil || ok {
				t.Fatalf("Intact = %t, %v; want false, nil", ok, err)
			}
			if err := f.Apply(); err != nil {
				t.Fatal(err)
			}
			if ok, err := f.Intact(); err != nil || !ok {
				t.Fatalf("Intact after re-Apply = %t, %v; want true", ok, err)
			}
		})
	}
	if out, err := exec.Command("nft", "flush", "ruleset").CombinedOutput(); err == nil {
		if ok, err := f.Intact(); err != nil || ok {
			t.Errorf("Intact after real `nft flush ruleset` = %t, %v; want false, nil", ok, err)
		}
	} else if _, lerr := exec.LookPath("nft"); lerr == nil {
		t.Errorf("nft flush ruleset: %v\n%s", err, out)
	}
}

func nftCmd(t *testing.T, script string) {
	t.Helper()
	if out, err := exec.Command("nft", script).CombinedOutput(); err != nil {
		t.Fatalf("nft %s: %v\n%s", script, err, out)
	}
}

// replaceGuardDrop swaps the guard's final drop for an accept that keeps the drop rule's comment.
func replaceGuardDrop(t *testing.T, c *nftables.Conn, tb *nftables.Table) {
	t.Helper()
	ch := &nftables.Chain{Name: chainGuard, Table: tb}
	rules, err := c.GetRules(tb, ch)
	if err != nil || len(rules) == 0 {
		t.Fatalf("guard rules: %d, %v", len(rules), err)
	}
	last := rules[len(rules)-1]
	if err := c.DelRule(last); err != nil {
		t.Fatal(err)
	}
	c.AddRule(&nftables.Rule{Table: tb, Chain: ch, Exprs: []expr.Any{verdict(expr.VerdictAccept)}, UserData: last.UserData})
}

func TestRevokeGrant(t *testing.T) {
	requireNFT(t)
	f := newTestFirewall(t, testSpec())
	if existed, err := f.RevokeGrant(netip.MustParseAddr("198.51.100.60"), tcp22); err != nil || existed {
		t.Fatalf("RevokeGrant without a table = %t, %v; want false, nil", existed, err)
	}
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	for _, a := range []netip.Addr{netip.MustParseAddr("198.51.100.60"), netip.MustParseAddr("2001:db8::60")} {
		if existed, err := f.RevokeGrant(a, tcp22); err != nil || existed {
			t.Errorf("RevokeGrant(%v) of nothing = %t, %v", a, existed, err)
		}
		if err := f.Grant(a, tcp22, 10*time.Second); err != nil {
			t.Fatal(err)
		}
		if existed, err := f.RevokeGrant(a, udp51820); err != nil || existed {
			t.Errorf("RevokeGrant(%v) of another port = %t, %v", a, existed, err)
		}
		if existed, err := f.RevokeGrant(a, tcp22); err != nil || !existed {
			t.Errorf("RevokeGrant(%v) = %t, %v; want true", a, existed, err)
		}
		if existed, err := f.RevokeGrant(a, tcp22); err != nil || existed {
			t.Errorf("second RevokeGrant(%v) = %t, %v; want false", a, existed, err)
		}
	}
	a := netip.MustParseAddr("198.51.100.61")
	if err := f.Grant(a, tcp22, 200*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(400 * time.Millisecond)
	if existed, err := f.RevokeGrant(a, tcp22); err != nil || existed {
		t.Errorf("RevokeGrant of expired grant = %t, %v; want false", existed, err)
	}
}

func TestGetElement(t *testing.T) {
	requireNFT(t)
	f := newTestFirewall(t, testSpec())
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	a := netip.MustParseAddr("2001:db8::70")
	name, key := allowKey(a, tcp22)
	if _, found, err := getElement(testTable, name, key); err != nil || found {
		t.Fatalf("getElement before grant = %t, %v", found, err)
	}
	if err := f.Grant(a, tcp22, 5*time.Second); err != nil {
		t.Fatal(err)
	}
	left, found, err := getElement(testTable, name, key)
	if err != nil || !found || left > 5*time.Second || left < 4*time.Second {
		t.Fatalf("getElement = %v, %t, %v; want about 5s, true", left, found, err)
	}
	_, other := allowKey(a, udp51820)
	if _, found, err := getElement(testTable, name, other); err != nil || found {
		t.Fatalf("getElement other port = %t, %v", found, err)
	}
	if _, _, err := getElement("nosuchtable", name, key); err != nil {
		t.Logf("missing table: %v", err)
	}
}

func fillAllow4(t *testing.T, n int) {
	t.Helper()
	set := setRef(testTable, setAllow4)
	for done := 0; done < n; {
		c, _ := nftables.New()
		var batch []nftables.SetElement
		for ; done < n && len(batch) < 2000; done++ {
			_, key := allowKey(netip.AddrFrom4([4]byte{10, byte(done >> 16), byte(done >> 8), byte(done)}), tcp22)
			batch = append(batch, nftables.SetElement{Key: key, Timeout: time.Minute})
		}
		if err := c.SetAddElements(set, batch); err != nil {
			t.Fatal(err)
		}
		if err := c.Flush(); err != nil {
			t.Fatalf("fill allow4: %v", err)
		}
	}
}

func grantTiming(t *testing.T, f *Firewall, base byte) time.Duration {
	t.Helper()
	var ds []time.Duration
	for i := range 21 {
		a := netip.AddrFrom4([4]byte{203, 0, base, byte(i)})
		start := time.Now()
		if err := f.Grant(a, tcp22, 10*time.Second); err != nil {
			t.Fatal(err)
		}
		if err := f.Grant(a, tcp22, 20*time.Second); err != nil {
			t.Fatal(err)
		}
		ds = append(ds, time.Since(start))
	}
	slices.Sort(ds)
	return ds[len(ds)/2]
}

func TestGrantCostIndependentOfSetSize(t *testing.T) {
	requireNFT(t)
	f := newTestFirewall(t, testSpec())
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	small := grantTiming(t, f, 1)
	const big = 50000
	fillAllow4(t, big)
	large := grantTiming(t, f, 2)

	c, _ := nftables.New()
	start := time.Now()
	if _, _, err := findElement(c, setRef(testTable, setAllow4), make([]byte, allow4KeyLen)); err != nil {
		t.Fatal(err)
	}
	dump := time.Since(start)
	t.Logf("median Grant+refresh: %v with ~20 grants, %v with %d grants; one full-set dump at that size: %v", small, large, big, dump)
	if large > 5*small+5*time.Millisecond {
		t.Errorf("Grant got much slower with a large set: %v -> %v", small, large)
	}
}

func TestGrantSetFull(t *testing.T) {
	requireNFT(t)
	old := maxGrants
	maxGrants = 4
	defer func() { maxGrants = old }()
	f := newTestFirewall(t, testSpec())
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	if ok, err := f.Intact(); err != nil || !ok {
		t.Fatalf("Intact with small sets = %t, %v", ok, err)
	}
	addr := func(i int) netip.Addr { return netip.AddrFrom4([4]byte{198, 51, 100, byte(80 + i)}) }
	for i := range 4 {
		if err := f.Grant(addr(i), tcp22, 10*time.Second); err != nil {
			t.Fatalf("grant %d: %v", i, err)
		}
	}
	err := f.Grant(addr(4), tcp22, 10*time.Second)
	if !errors.Is(err, ErrSetFull) {
		t.Fatalf("5th grant: %v, want ErrSetFull", err)
	}
	t.Logf("5th grant: %v", err)
	if err := f.Grant(addr(0), tcp22, 30*time.Second); err != nil {
		t.Fatalf("refresh in a full set: %v", err)
	}
	if err := f.Grant(netip.MustParseAddr("2001:db8::80"), tcp22, 10*time.Second); err != nil {
		t.Fatalf("v6 grant while v4 is full: %v", err)
	}
	if existed, err := f.RevokeGrant(addr(1), tcp22); err != nil || !existed {
		t.Fatal(existed, err)
	}
	if err := f.Grant(addr(4), tcp22, 10*time.Second); err != nil {
		t.Fatalf("grant after revoke: %v", err)
	}
}
