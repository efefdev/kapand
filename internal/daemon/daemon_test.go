//go:build linux

package daemon

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/efefdev/kapand/internal/config"
	"github.com/efefdev/kapand/internal/events"
	"github.com/efefdev/kapand/internal/fw"
	"github.com/efefdev/kapand/internal/keys"
	"github.com/efefdev/kapand/internal/model"
	"github.com/efefdev/kapand/internal/spa"
)

var (
	ssh   = model.PortSpec{Proto: model.TCP, Port: 22}
	addrA = netip.MustParseAddr("192.0.2.10")
	addrB = netip.MustParseAddr("2001:db8::10")
)

// fakeFW mimics the kernel's grant semantics: a refresh never shortens a grant.
type fakeFW struct {
	mu        sync.Mutex
	grants    map[grantKey]time.Time
	grantErr  error
	grantsErr error
	applied   bool
	closed    bool
	spec      fw.Spec

	// grantsHook runs at the start of Grants, without the fake's lock.
	grantsHook func()
}

func newFakeFW() *fakeFW { return &fakeFW{grants: make(map[grantKey]time.Time)} }

func (f *fakeFW) Apply() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.applied = true
	return nil
}

func (f *fakeFW) Grant(addr netip.Addr, port model.PortSpec, ttl time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.grantErr != nil {
		return f.grantErr
	}
	k := grantKey{addr, port}
	if exp := time.Now().Add(ttl); exp.After(f.grants[k]) {
		f.grants[k] = exp
	}
	return nil
}

func (f *fakeFW) RevokeGrant(addr netip.Addr, port model.PortSpec) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	k := grantKey{addr, port}
	_, ok := f.grants[k]
	delete(f.grants, k)
	return ok, nil
}

func (f *fakeFW) Grants() ([]model.Grant, error) {
	if f.grantsHook != nil {
		f.grantsHook()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.grantsErr != nil {
		return nil, f.grantsErr
	}
	var out []model.Grant
	for k, exp := range f.grants {
		out = append(out, model.Grant{Addr: k.addr, Port: k.port, Expires: exp})
	}
	return out, nil
}

func (f *fakeFW) Dropped() (uint64, error) { return 7, nil }
func (f *fakeFW) Intact() (bool, error)    { return true, nil }

func (f *fakeFW) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = true
	return nil
}

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg := config.Default()
	cfg.SPA.KeysDir = t.TempDir()
	cfg.Protected = []config.Protect{{Port: ssh, Name: "ssh"}}
	return &cfg
}

func newTestDaemon(t *testing.T, f *fakeFW, log *slog.Logger) *daemon {
	t.Helper()
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	priv, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	cfg := testConfig(t)
	return &daemon{
		log:         log,
		version:     "test",
		started:     time.Now(),
		bus:         events.New(),
		verifier:    spa.NewVerifier(priv, &keys.Store{}, spaOptions(cfg)),
		noise:       newThrottle(),
		newFirewall: func(fw.Spec, *slog.Logger) (firewall, error) { return nil, errors.New("unexpected newFirewall call") },
		reloading:   make(chan struct{}, 1),
		cfg:         cfg,
		fw:          f,
		owners:      make(map[grantKey]owner),
		perClient:   make(map[string]int),
	}
}

func knock(client string, addr netip.Addr, ttl time.Duration) spa.Decision {
	return spa.Decision{Client: client, Addr: addr, Port: ssh, TTL: ttl}
}

func TestSharedGrantKeepsRealExpiry(t *testing.T) {
	f := newFakeFW()
	d := newTestDaemon(t, f, nil)
	t0 := time.Now()
	if over, err := d.grant(knock("alice", addrA, 600*time.Second), t0); over || err != nil {
		t.Fatalf("alice: %t %v", over, err)
	}
	if over, err := d.grant(knock("bob", addrA, 2*time.Second), t0.Add(time.Second)); over || err != nil {
		t.Fatalf("bob: %t %v", over, err)
	}
	key := grantKey{addrA, ssh}
	if o := d.owners[key]; o.client != "bob" || !o.expires.Equal(t0.Add(600*time.Second)) {
		t.Fatalf("owner = %+v, want bob until the 600 s expiry", o)
	}
	if len(d.perClient) != 1 || d.perClient["bob"] != 1 {
		t.Fatalf("perClient = %v, want only bob=1", d.perClient)
	}

	d.mu.Lock()
	d.pruneOwnersLocked(t0.Add(9 * time.Minute))
	d.mu.Unlock()
	st, err := d.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Grants) != 1 || st.Grants[0].Client != "bob" {
		t.Fatalf("grants after 9 minutes = %+v, want bob's", st.Grants)
	}

	d.mu.Lock()
	d.pruneOwnersLocked(t0.Add(601 * time.Second))
	d.mu.Unlock()
	if len(d.owners) != 0 || len(d.perClient) != 0 {
		t.Fatalf("after expiry owners = %v perClient = %v, want both empty", d.owners, d.perClient)
	}
}

func TestRefreshNeverShortensRecordedExpiry(t *testing.T) {
	d := newTestDaemon(t, newFakeFW(), nil)
	t0 := time.Now()
	d.grant(knock("alice", addrA, time.Hour), t0)
	d.grant(knock("alice", addrA, time.Second), t0.Add(time.Second))
	if o := d.owners[grantKey{addrA, ssh}]; !o.expires.Equal(t0.Add(time.Hour)) {
		t.Fatalf("expires = %v, want %v", o.expires, t0.Add(time.Hour))
	}
	if d.perClient["alice"] != 1 {
		t.Fatalf("perClient = %v", d.perClient)
	}
}

func TestGrantCap(t *testing.T) {
	d := newTestDaemon(t, newFakeFW(), nil)
	now := time.Now()
	base := netip.MustParseAddr("10.0.0.0")
	addr := base
	for range maxGrantsPerClient {
		addr = addr.Next()
		if over, err := d.grant(knock("alice", addr, time.Minute), now); over || err != nil {
			t.Fatalf("grant %v: %t %v", addr, over, err)
		}
	}
	if over, _ := d.grant(knock("alice", addr.Next(), time.Minute), now); !over {
		t.Fatal("grant beyond the cap was allowed")
	}
	if over, err := d.grant(knock("alice", addr, time.Hour), now); over || err != nil {
		t.Fatalf("refresh at the cap: %t %v", over, err)
	}
	if over, err := d.grant(knock("bob", addr, time.Minute), now); over || err != nil {
		t.Fatalf("another client taking over a grant: %t %v", over, err)
	}
	if d.perClient["alice"] != maxGrantsPerClient-1 || d.perClient["bob"] != 1 {
		t.Fatalf("perClient = %v", d.perClient)
	}
}

func TestGrantFailureRecordsNothing(t *testing.T) {
	f := newFakeFW()
	f.grantErr = errors.New("netlink: boom")
	d := newTestDaemon(t, f, nil)
	if _, err := d.grant(knock("alice", addrA, time.Minute), time.Now()); err == nil {
		t.Fatal("want error")
	}
	if len(d.owners) != 0 || len(d.perClient) != 0 {
		t.Fatalf("owners = %v perClient = %v", d.owners, d.perClient)
	}
}

func TestStatusDoesNotBlockKnocks(t *testing.T) {
	f := newFakeFW()
	d := newTestDaemon(t, f, nil)
	entered, release := make(chan struct{}), make(chan struct{})
	f.grantsHook = func() {
		close(entered)
		<-release
	}
	type result struct {
		st  model.Status
		err error
	}
	res := make(chan result, 1)
	go func() {
		st, err := d.Status(context.Background())
		res <- result{st, err}
	}()
	<-entered

	done := make(chan error, 1)
	go func() {
		_, err := d.grant(knock("alice", addrB, time.Minute), time.Now())
		done <- err
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("a knock waited for the status dump")
	}
	close(release)
	r := <-res
	if r.err != nil {
		t.Fatal(r.err)
	}
	if r.st.Counters.DroppedPackets != 7 {
		t.Errorf("dropped = %d", r.st.Counters.DroppedPackets)
	}
	if got := r.st.ProtectedNames; len(got) != 1 || got["tcp/22"] != "ssh" {
		t.Errorf("ProtectedNames = %v", got)
	}
}

func TestStatusRetriesAfterReloadClosedHandle(t *testing.T) {
	stale, fresh := newFakeFW(), newFakeFW()
	d := newTestDaemon(t, stale, nil)
	fresh.grants[grantKey{addrA, ssh}] = time.Now().Add(time.Minute)
	stale.grantsErr = fw.ErrClosed
	stale.grantsHook = func() {
		d.mu.Lock()
		d.fw = fresh
		d.mu.Unlock()
	}
	st, err := d.Status(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(st.Grants) != 1 {
		t.Fatalf("grants = %v", st.Grants)
	}
}

func TestProtectedNamesOmitsUnnamed(t *testing.T) {
	cfg := config.Default()
	if protectedNames(&cfg) != nil {
		t.Fatal("want nil without protected ports")
	}
	cfg.Protected = []config.Protect{{Port: ssh}, {Port: model.PortSpec{Proto: model.UDP, Port: 51820}, Name: "wireguard"}}
	if got := protectedNames(&cfg); len(got) != 1 || got["udp/51820"] != "wireguard" {
		t.Fatalf("got %v", got)
	}
}

func TestRevoke(t *testing.T) {
	f := newFakeFW()
	d := newTestDaemon(t, f, nil)
	d.grant(knock("alice", addrA, time.Minute), time.Now())
	if err := d.Revoke(context.Background(), netip.MustParseAddr("::ffff:192.0.2.10"), ssh); err != nil {
		t.Fatal(err)
	}
	if len(d.owners) != 0 || len(d.perClient) != 0 {
		t.Fatalf("owners = %v perClient = %v", d.owners, d.perClient)
	}
	if err := d.Revoke(context.Background(), addrA, ssh); err == nil || !strings.Contains(err.Error(), "no grant") {
		t.Fatalf("second revoke: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := d.Revoke(ctx, addrA, ssh); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled revoke: %v", err)
	}
}

func writeConfig(t *testing.T, d *daemon, body string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config.toml")
	head := fmt.Sprintf("[spa]\nkeys_dir = %q\n", d.cfg.SPA.KeysDir)
	if err := os.WriteFile(p, []byte(head+body), 0o600); err != nil {
		t.Fatal(err)
	}
	d.cfgPath = p
}

func TestReloadGivesUpWhenContextEnds(t *testing.T) {
	d := newTestDaemon(t, newFakeFW(), nil)
	d.reloading <- struct{}{} // another reload is running
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	if err := d.Reload(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("Reload = %v, want DeadlineExceeded", err)
	}
}

func TestReloadRefusesProtectedPortOnRunningTrap(t *testing.T) {
	d := newTestDaemon(t, newFakeFW(), nil)
	d.cfg.Tarpit.Enabled = true
	d.cfg.Tarpit.Traps = []config.Trap{{Port: 2222, Mode: config.ModeSSH}}
	writeConfig(t, d, "[[protected]]\nport = \"tcp/2222\"\n")
	called := false
	d.newFirewall = func(fw.Spec, *slog.Logger) (firewall, error) {
		called = true
		return newFakeFW(), nil
	}
	err := d.Reload(context.Background())
	if err == nil || !strings.Contains(err.Error(), "tarpit.trap[0].port") || !strings.Contains(err.Error(), "restart") {
		t.Fatalf("Reload = %v", err)
	}
	if called {
		t.Fatal("a firewall was built for a refused configuration")
	}
	if len(d.cfg.Protected) != 1 || d.cfg.Protected[0].Port != ssh {
		t.Fatalf("running config changed: %+v", d.cfg.Protected)
	}
}

func TestReloadAppliesNewProtectedPorts(t *testing.T) {
	old := newFakeFW()
	d := newTestDaemon(t, old, nil)
	writeConfig(t, d, "[[protected]]\nport = \"tcp/443\"\nname = \"web\"\n[ipc]\nsocket = \"/run/other.sock\"\n")
	next := newFakeFW()
	d.newFirewall = func(spec fw.Spec, _ *slog.Logger) (firewall, error) {
		next.spec = spec
		return next, nil
	}
	sub := d.bus.Subscribe(4)
	defer sub.Close()
	if err := d.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !next.applied || !old.closed || d.fw != next {
		t.Fatalf("applied=%t old closed=%t swapped=%t", next.applied, old.closed, d.fw == next)
	}
	if len(next.spec.Protected) != 1 || next.spec.Protected[0].Port != 443 {
		t.Fatalf("spec = %+v", next.spec)
	}
	if d.cfg.IPC.Socket != config.Default().IPC.Socket {
		t.Fatalf("restart-only ipc.socket changed to %q", d.cfg.IPC.Socket)
	}
	e := <-sub.C
	if e.Kind != events.ConfigReloaded || !strings.Contains(e.Detail, "restart kapand to apply changes to: ipc") {
		t.Fatalf("event = %+v", e)
	}
}

func TestReloadReportsConfigProblems(t *testing.T) {
	d := newTestDaemon(t, newFakeFW(), nil)
	writeConfig(t, d, "[firewall]\ntrusted_interfaces = [\"wg*\"]\n")
	err := d.Reload(context.Background())
	if err == nil || !strings.Contains(err.Error(), "firewall.trusted_interfaces[0]") {
		t.Fatalf("Reload = %v", err)
	}
}

func TestWaitReady(t *testing.T) {
	closed := func() <-chan struct{} {
		c := make(chan struct{})
		close(c)
		return c
	}
	boom := errors.New("ipc: bind failed")

	if ok, err := waitReady(context.Background(), make(chan error, 1), closed(), closed()); !ok || err != nil {
		t.Fatalf("all ready = %t, %v", ok, err)
	}

	errc := make(chan error, 1)
	errc <- boom
	if ok, err := waitReady(context.Background(), errc, closed(), make(chan struct{})); ok || !errors.Is(err, boom) {
		t.Fatalf("failure before ready = %t, %v", ok, err)
	}

	// A failure reported together with the last ready signal must not be missed.
	for range 100 {
		errc := make(chan error, 1)
		errc <- boom
		if ok, err := waitReady(context.Background(), errc, closed()); ok || !errors.Is(err, boom) {
			t.Fatalf("failure alongside ready = %t, %v", ok, err)
		}
	}

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if ok, err := waitReady(ctx, make(chan error, 1), make(chan struct{})); ok || err != nil {
		t.Fatalf("cancelled = %t, %v", ok, err)
	}
}

func TestPrefixed(t *testing.T) {
	inner := errors.New("ipc: /run/kapand/kapand.sock: kapand already running")
	if got := prefixed("ipc", inner); got != inner {
		t.Errorf("prefixed twice: %v", got)
	}
	got := prefixed("nflog", errors.New("binding NFLOG group 42: denied"))
	if got.Error() != "nflog: binding NFLOG group 42: denied" {
		t.Errorf("got %v", got)
	}
}

func TestLogErrorOneLinePerProblem(t *testing.T) {
	_, perr := config.Parse([]byte("[spa]\nport = 0\n[ipc]\nsocket = \"rel\""))
	err := fmt.Errorf("/etc/kapand/config.toml: %w", perr)
	var buf bytes.Buffer
	logError(slog.New(slog.NewTextHandler(&buf, nil)), "kapand exiting", err)
	out := buf.String()
	if strings.Contains(out, `\n`) {
		t.Fatalf("escaped newline in log:\n%s", out)
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.Contains(lines[0], "config.toml: invalid configuration") ||
		!strings.Contains(lines[1], "spa.port") || !strings.Contains(lines[2], "ipc.socket") {
		t.Fatalf("log:\n%s", out)
	}

	buf.Reset()
	logError(slog.New(slog.NewTextHandler(&buf, nil)), "kapand exiting", errors.New("plain"))
	if strings.Count(buf.String(), "\n") != 1 || !strings.Contains(buf.String(), "err=plain") {
		t.Fatalf("log:\n%s", buf.String())
	}
}

func TestNotify(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notify")
	ln, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: path, Net: "unixgram"})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	t.Setenv("NOTIFY_SOCKET", path)
	if err := sdNotify("READY=1"); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 64)
	ln.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, err := ln.Read(buf)
	if err != nil || string(buf[:n]) != "READY=1" {
		t.Fatalf("read %q, %v", buf[:n], err)
	}

	t.Setenv("NOTIFY_SOCKET", "")
	if err := sdNotify("READY=1"); err != nil {
		t.Fatalf("outside systemd: %v", err)
	}
}

func TestNotifyFailureLoggedThrottled(t *testing.T) {
	t.Setenv("NOTIFY_SOCKET", filepath.Join(t.TempDir(), "missing"))
	var buf bytes.Buffer
	d := newTestDaemon(t, newFakeFW(), slog.New(slog.NewTextHandler(&buf, nil)))
	for range 3 {
		d.notify("WATCHDOG=1")
	}
	if n := strings.Count(buf.String(), "systemd notification failed"); n != 1 {
		t.Fatalf("logged %d times:\n%s", n, buf.String())
	}
	if !strings.Contains(buf.String(), `state="WATCHDOG=1"`) {
		t.Fatalf("log:\n%s", buf.String())
	}
}

func TestNeedsRestart(t *testing.T) {
	a, b := config.Default(), config.Default()
	b.SPA.Port = 1
	b.Tarpit.Enabled = true
	b.Alert.Events = []string{"error"}
	got := strings.Join(needsRestart(&a, &b), ",")
	if got != "spa.port,tarpit,alert" {
		t.Fatalf("got %s", got)
	}
}
