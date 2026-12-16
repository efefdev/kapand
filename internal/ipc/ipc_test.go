package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/efefdev/kapand/internal/events"
	"github.com/efefdev/kapand/internal/model"
)

type fakeBackend struct {
	mu        sync.Mutex
	status    model.Status
	err       error
	panicNext bool
	revoked   []string
	reloads   int
	block     chan struct{}
}

func (f *fakeBackend) Status(ctx context.Context) (model.Status, error) {
	f.mu.Lock()
	block := f.block
	f.mu.Unlock()
	if block != nil {
		select {
		case <-block:
		case <-ctx.Done():
		}
		return model.Status{}, nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.panicNext {
		f.panicNext = false
		panic("boom")
	}
	return f.status, f.err
}

func (f *fakeBackend) Revoke(ctx context.Context, a netip.Addr, p model.PortSpec) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.revoked = append(f.revoked, a.String()+" "+p.String())
	return f.err
}

func (f *fakeBackend) Reload(ctx context.Context) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.reloads++
	return f.err
}

type harness struct {
	srv    *Server
	path   string
	be     *fakeBackend
	bus    *events.Bus
	cancel context.CancelFunc
	done   chan error
}

func discardLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

func shortDir(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("", "ipc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	return d
}

func newHarness(t *testing.T, tweak func(*Server)) *harness {
	t.Helper()
	h := &harness{
		path: filepath.Join(shortDir(t), "run", "k.sock"),
		be:   &fakeBackend{},
		bus:  events.New(),
		done: make(chan error, 1),
	}
	h.srv = NewServer(h.path, h.be, h.bus, discardLog())
	if tweak != nil {
		tweak(h.srv)
	}
	ctx, cancel := context.WithCancel(context.Background())
	h.cancel = cancel
	go func() { h.done <- h.srv.Run(ctx) }()
	select {
	case <-h.srv.ready:
	case err := <-h.done:
		t.Fatalf("server failed to start: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("server did not start")
	}
	t.Cleanup(h.stop)
	return h
}

func (h *harness) stop() {
	h.cancel()
	select {
	case <-h.done:
		h.done <- nil
	case <-time.After(5 * time.Second):
	}
}

func (h *harness) client(t *testing.T) *Client {
	t.Helper()
	c, err := Dial(context.Background(), h.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

type rawConn struct {
	net.Conn
	br *bufio.Reader
}

func (h *harness) raw(t *testing.T) *rawConn {
	t.Helper()
	c, err := net.Dial("unix", h.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return &rawConn{c, bufio.NewReader(c)}
}

func (r *rawConn) send(t *testing.T, s string) {
	t.Helper()
	if _, err := r.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
}

func (r *rawConn) recv(t *testing.T) response {
	t.Helper()
	r.SetReadDeadline(time.Now().Add(5 * time.Second))
	line, err := r.br.ReadBytes('\n')
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	var resp response
	if err := json.Unmarshal(line, &resp); err != nil {
		t.Fatalf("bad response %q: %v", line, err)
	}
	return resp
}

func (r *rawConn) expectClosed(t *testing.T) {
	t.Helper()
	r.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := r.br.ReadByte(); err == nil {
		t.Fatal("expected connection to be closed")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("connection was not closed in time")
	}
}

func TestRoundTrip(t *testing.T) {
	h := newHarness(t, nil)
	h.be.status = model.Status{
		Version:   "1.2.3",
		Protected: []model.PortSpec{{Proto: model.TCP, Port: 22}},
		Grants: []model.Grant{{
			Addr: netip.MustParseAddr("203.0.113.7"), Port: model.PortSpec{Proto: model.TCP, Port: 22},
			Client: "laptop", Expires: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC),
		}},
		Counters: model.Counters{SPAAccepted: 4},
	}
	c := h.client(t)
	ctx := context.Background()

	st, err := c.Status(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if st.Version != "1.2.3" || len(st.Grants) != 1 || st.Grants[0].Client != "laptop" || st.Counters.SPAAccepted != 4 ||
		!st.Grants[0].Expires.Equal(h.be.status.Grants[0].Expires) {
		t.Fatalf("status mismatch: %+v", st)
	}
	if err := c.Revoke(ctx, netip.MustParseAddr("2001:db8::1"), model.PortSpec{Proto: model.UDP, Port: 53}); err != nil {
		t.Fatal(err)
	}
	if err := c.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if len(h.be.revoked) != 1 || h.be.revoked[0] != "2001:db8::1 udp/53" || h.be.reloads != 1 {
		t.Fatalf("backend saw %v, reloads %d", h.be.revoked, h.be.reloads)
	}
}

func TestHelloAndVersion(t *testing.T) {
	h := newHarness(t, nil)
	r := h.raw(t)
	r.send(t, `{"op":"hello","future_field":42}`+"\n")
	if resp := r.recv(t); !resp.OK || resp.V != 1 {
		t.Fatalf("hello: %+v", resp)
	}
}

func TestBackendError(t *testing.T) {
	h := newHarness(t, nil)
	h.be.err = errors.New("there is no grant for 1.2.3.4 on tcp/1")
	c := h.client(t)
	ctx := context.Background()
	if _, err := c.Status(ctx); err == nil || err.Error() != h.be.err.Error() {
		t.Fatalf("status err = %v", err)
	}
	if err := c.Revoke(ctx, netip.MustParseAddr("1.2.3.4"), model.PortSpec{Proto: model.TCP, Port: 1}); err == nil || err.Error() != h.be.err.Error() {
		t.Fatalf("revoke err = %v", err)
	}
	if err := c.Reload(ctx); err == nil {
		t.Fatal("reload should fail")
	}
	h.be.err = nil
	if err := c.Reload(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestBackendPanicRecovered(t *testing.T) {
	h := newHarness(t, nil)
	h.be.panicNext = true
	c := h.client(t)
	if _, err := c.Status(context.Background()); err == nil || !strings.Contains(err.Error(), "internal error") {
		t.Fatalf("err = %v", err)
	}
	if _, err := c.Status(context.Background()); err != nil {
		t.Fatalf("server did not survive the panic: %v", err)
	}
}

func TestBadRequests(t *testing.T) {
	h := newHarness(t, nil)
	r := h.raw(t)
	for name, line := range map[string]string{
		"unknown op":   `{"op":"frobnicate"}`,
		"malformed":    `{"op":`,
		"not an obj":   `[1,2]`,
		"missing op":   `{}`,
		"bad addr":     `{"op":"revoke","addr":"nope","port":"tcp/22"}`,
		"bad port":     `{"op":"revoke","addr":"1.2.3.4","port":"tcp/0"}`,
		"zoned addr":   `{"op":"revoke","addr":"fe80::1%\u001b[31mX\u0007","port":"tcp/22"}`,
		"plain zone":   `{"op":"revoke","addr":"fe80::1%eth0","port":"tcp/22"}`,
		"unspecified":  `{"op":"revoke","addr":"0.0.0.0","port":"tcp/22"}`,
		"unspec v6":    `{"op":"revoke","addr":"::","port":"tcp/22"}`,
		"empty line":   ``,
		"wrong typing": `{"op":5}`,
	} {
		r.send(t, line+"\n")
		if resp := r.recv(t); resp.OK || resp.Error == "" {
			t.Errorf("%s: got %+v", name, resp)
		}
	}
	if len(h.be.revoked) != 0 {
		t.Fatal("backend must not see invalid requests")
	}
	r.send(t, `{"op":"reload"}`+"\n")
	if resp := r.recv(t); !resp.OK {
		t.Fatalf("%+v", resp)
	}
}

func TestOversizedLine(t *testing.T) {
	h := newHarness(t, nil)
	r := h.raw(t)
	go r.Write([]byte(`{"op":"status","pad":"` + strings.Repeat("x", 70<<10) + `"}` + "\n"))
	resp := r.recv(t)
	if resp.OK || !strings.Contains(resp.Error, "exceeds") {
		t.Fatalf("%+v", resp)
	}
	r.expectClosed(t)
}

func TestIdleTimeout(t *testing.T) {
	h := newHarness(t, func(s *Server) { s.idleTimeout = 100 * time.Millisecond })
	r := h.raw(t)
	r.expectClosed(t)
}

func TestConnectionLimit(t *testing.T) {
	h := newHarness(t, func(s *Server) { s.maxConns = 2 })
	a, b := h.raw(t), h.raw(t)
	for _, r := range []*rawConn{a, b} {
		r.send(t, `{"op":"hello"}`+"\n")
		r.recv(t)
	}
	c := h.raw(t)
	resp := c.recv(t)
	if resp.OK || !strings.Contains(resp.Error, "too many") {
		t.Fatalf("%+v", resp)
	}
	c.expectClosed(t)
	a.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		d := h.raw(t)
		d.send(t, `{"op":"hello"}`+"\n")
		if d.recv(t).OK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slot never freed")
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSubscriberLimit(t *testing.T) {
	h := newHarness(t, func(s *Server) { s.maxConns = 4; s.maxSubscribers = 2 })
	time.Sleep(50 * time.Millisecond)
	base := runtime.NumGoroutine()

	subscribe := func() (*rawConn, response) {
		r := h.raw(t)
		r.send(t, `{"op":"subscribe"}`+"\n")
		return r, r.recv(t)
	}
	a, resp := subscribe()
	if !resp.OK {
		t.Fatalf("first subscribe: %+v", resp)
	}
	b, resp := subscribe()
	if !resp.OK {
		t.Fatalf("second subscribe: %+v", resp)
	}
	c, resp := subscribe()
	if resp.OK || resp.Error != "too many subscribers" {
		t.Fatalf("third subscribe: %+v", resp)
	}
	c.send(t, `{"op":"hello"}`+"\n")
	if !c.recv(t).OK {
		t.Fatal("refused connection should stay usable")
	}
	d := h.client(t)
	if err := d.Reload(context.Background()); err != nil {
		t.Fatalf("request while streams are held: %v", err)
	}

	a.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c.send(t, `{"op":"subscribe"}`+"\n")
		if c.recv(t).OK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("subscriber slot never freed")
		}
		time.Sleep(20 * time.Millisecond)
	}

	h.cancel()
	select {
	case <-h.done:
		h.done <- nil
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	b.expectClosed(t)
	c.expectClosed(t)
	waitGoroutines(t, base)
	h.srv.mu.Lock()
	n := h.srv.subs
	h.srv.mu.Unlock()
	if n != 0 {
		t.Fatalf("subscriber count after shutdown = %d", n)
	}
}

func TestSocketMode(t *testing.T) {
	h := newHarness(t, nil)
	fi, err := os.Stat(h.path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o660 || fi.Mode().Type() != os.ModeSocket {
		t.Fatalf("mode = %v", fi.Mode())
	}
	di, _ := os.Stat(filepath.Dir(h.path))
	if di.Mode().Perm() != 0o750 {
		t.Fatalf("dir mode = %v", di.Mode())
	}
	left, _ := filepath.Glob(filepath.Join(filepath.Dir(h.path), ".kapand-sock-*"))
	if len(left) != 0 {
		t.Fatalf("temp dirs left: %v", left)
	}
}

func staleSocket(t *testing.T, path string) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	ln.SetUnlinkOnClose(false) // leave the file behind, like a crashed daemon
	ln.Close()
}

func TestStaleSocketReplaced(t *testing.T) {
	path := filepath.Join(shortDir(t), "k.sock")
	staleSocket(t, path)
	srv := NewServer(path, &fakeBackend{}, events.New(), discardLog())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- srv.Run(ctx) }()
	<-srv.ready
	c, err := Dial(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestLiveSocketRefused(t *testing.T) {
	h := newHarness(t, nil)
	srv2 := NewServer(h.path, &fakeBackend{}, nil, discardLog())
	err := srv2.Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("err = %v", err)
	}
	if err := h.client(t).Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestNonSocketPathRefused(t *testing.T) {
	path := filepath.Join(shortDir(t), "k.sock")
	if err := os.WriteFile(path, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	err := NewServer(path, &fakeBackend{}, nil, discardLog()).Run(context.Background())
	if err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "precious" {
		t.Fatal("file was modified")
	}
}

func TestEventsTwoSubscribersInOrder(t *testing.T) {
	h := newHarness(t, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	c1, c2 := h.client(t), h.client(t)
	ch1, err := c1.Events(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ch2, err := c2.Events(ctx)
	if err != nil {
		t.Fatal(err)
	}
	const n = 50
	for i := 0; i < n; i++ {
		h.bus.Publish(events.Event{
			Kind: events.GrantIssued, Addr: netip.MustParseAddr("203.0.113.7"),
			Port: model.PortSpec{Proto: model.TCP, Port: 22}, Detail: string(rune('A' + i%26)), Client: "c" + string(rune('0'+i%10)),
		})
	}
	for name, ch := range map[string]<-chan events.Event{"1": ch1, "2": ch2} {
		for i := 0; i < n; i++ {
			select {
			case ev := <-ch:
				if ev.Detail != string(rune('A'+i%26)) || ev.Kind != events.GrantIssued || ev.Addr.String() != "203.0.113.7" ||
					ev.Port.String() != "tcp/22" || ev.Time.IsZero() {
					t.Fatalf("sub %s event %d: %+v", name, i, ev)
				}
			case <-time.After(5 * time.Second):
				t.Fatalf("sub %s: timeout at event %d", name, i)
			}
		}
	}
	cancel()
	for _, ch := range []<-chan events.Event{ch1, ch2} {
		select {
		case _, ok := <-ch:
			if ok {
				t.Fatal("unexpected event")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("channel not closed after cancel")
		}
	}
}

func TestEventsWithoutBus(t *testing.T) {
	path := filepath.Join(shortDir(t), "k.sock")
	srv := NewServer(path, &fakeBackend{}, nil, discardLog())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go srv.Run(ctx)
	<-srv.ready
	c, err := Dial(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Events(ctx); err == nil {
		t.Fatal("expected error")
	}
}

func waitGoroutines(t *testing.T, max int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n := runtime.NumGoroutine()
		if n <= max {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<16)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("goroutines: %d > %d\n%s", n, max, buf)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestSubscriberDisconnectCleansUp(t *testing.T) {
	h := newHarness(t, nil)
	time.Sleep(50 * time.Millisecond)
	base := runtime.NumGoroutine()

	for i := 0; i < 10; i++ {
		r := h.raw(t)
		r.send(t, `{"op":"subscribe"}`+"\n")
		if !r.recv(t).OK {
			t.Fatal("subscribe refused")
		}
		r.Close()
	}
	waitGoroutines(t, base+0)

	for i := 0; i < 1000; i++ {
		h.bus.Publish(events.Event{Kind: events.Error})
	}
}

func TestStuckSubscriberDropped(t *testing.T) {
	h := newHarness(t, func(s *Server) { s.writeTimeout = 100 * time.Millisecond })
	r := h.raw(t)
	r.send(t, `{"op":"subscribe"}`+"\n")
	r.recv(t)
	big := strings.Repeat("x", 4096)
	deadline := time.Now().Add(10 * time.Second)
	for {
		for i := 0; i < 200; i++ {
			h.bus.Publish(events.Event{Kind: events.Error, Detail: big})
		}
		time.Sleep(20 * time.Millisecond)
		h.srv.mu.Lock()
		n := len(h.srv.conns)
		h.srv.mu.Unlock()
		if n == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("stuck subscriber was not dropped")
		}
	}
}

func TestShutdownClosesClientsAndRemovesSocket(t *testing.T) {
	h := newHarness(t, nil)
	idle := h.raw(t)
	sub := h.raw(t)
	sub.send(t, `{"op":"subscribe"}`+"\n")
	sub.recv(t)
	c := h.client(t)
	ctx := context.Background()
	if err := c.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	h.cancel()
	select {
	case err := <-h.done:
		if err != nil {
			t.Fatalf("Run = %v", err)
		}
		h.done <- nil
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	idle.expectClosed(t)
	sub.expectClosed(t)
	if _, err := os.Lstat(h.path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("socket still there: %v", err)
	}
	if err := c.Reload(ctx); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("after shutdown err = %v", err)
	}
}

func TestDialSentinels(t *testing.T) {
	dir := shortDir(t)
	_, err := Dial(context.Background(), filepath.Join(dir, "missing.sock"))
	if !errors.Is(err, ErrNotRunning) {
		t.Fatalf("missing: %v", err)
	}
	stale := filepath.Join(dir, "stale.sock")
	staleSocket(t, stale)
	if _, err := Dial(context.Background(), stale); !errors.Is(err, ErrNotRunning) {
		t.Fatalf("refused: %v", err)
	}
	if err := translateError("p", &net.OpError{Op: "dial", Err: &os.SyscallError{Syscall: "connect", Err: syscall.EACCES}}); !errors.Is(err, ErrPermission) {
		t.Fatalf("EACCES: %v", err)
	}
	if os.Geteuid() != 0 { // root bypasses file permissions
		p := filepath.Join(dir, "locked.sock")
		ln, err := net.Listen("unix", p)
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		os.Chmod(p, 0)
		if _, err := Dial(context.Background(), p); !errors.Is(err, ErrPermission) {
			t.Fatalf("locked: %v", err)
		}
	}
}

func TestClientContextCancel(t *testing.T) {
	h := newHarness(t, nil)
	c := h.client(t)
	release := make(chan struct{})
	h.be.mu.Lock()
	h.be.block = release
	h.be.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := c.Status(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	close(release)
	h.be.mu.Lock()
	h.be.block = nil
	h.be.mu.Unlock()
	if _, err := c.Status(context.Background()); err != nil {
		t.Fatal(err)
	}
}
