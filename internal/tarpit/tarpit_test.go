package tarpit

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/efefdev/kapand/internal/config"
	"github.com/efefdev/kapand/internal/events"
	"github.com/efefdev/kapand/internal/model"
)

func quiet() *slog.Logger { return slog.New(slog.DiscardHandler) }

func baseCfg(modes ...string) config.Tarpit {
	if len(modes) == 0 {
		modes = []string{config.ModeSSH}
	}
	cfg := config.Tarpit{
		Enabled:       true,
		MaxConns:      100,
		MaxPerIP:      100,
		Interval:      config.Duration(20 * time.Millisecond),
		PressureRatio: 0.8,
	}
	for _, m := range modes {
		cfg.Traps = append(cfg.Traps, config.Trap{Port: 0, Mode: m})
	}
	return cfg
}

func start(t *testing.T, cfg config.Tarpit, bus *events.Bus) (*Tarpit, []int) {
	t.Helper()
	tp := New(cfg, bus, quiet())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tp.Run(ctx) }()
	select {
	case <-tp.Ready():
	case <-time.After(5 * time.Second):
		t.Fatal("tarpit not ready")
	}
	addrs := tp.Addrs()
	if len(addrs) != len(cfg.Traps) {
		cancel()
		t.Fatalf("bind failed: %v", <-done)
	}
	t.Cleanup(func() {
		cancel()
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("Run returned %v", err)
			}
		case <-time.After(3 * time.Second):
			t.Error("Run did not return after cancel")
		}
	})
	ports := make([]int, len(addrs))
	for i, a := range addrs {
		ports[i] = a.(*net.TCPAddr).Port
	}
	return tp, ports
}

func dial(t *testing.T, port int, src string) net.Conn {
	t.Helper()
	c, err := tryDial(port, src)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

// dialMaybeRefused: an immediate RST can win the race against connect(), so a reset counts as refused.
func dialMaybeRefused(t *testing.T, port int, src string) net.Conn {
	t.Helper()
	c, err := tryDial(port, src)
	if err != nil {
		if errors.Is(err, syscall.ECONNRESET) {
			return nil
		}
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	return c
}

func tryDial(port int, src string) (net.Conn, error) {
	d := net.Dialer{Timeout: 2 * time.Second}
	if src != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(src)}
	}
	return d.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(port))
}

func waitFor(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func waitActive(t *testing.T, tp *Tarpit, n int) {
	t.Helper()
	waitFor(t, fmt.Sprintf("Active == %d (have %d)", n, tp.Stats().Active), 3*time.Second, func() bool { return tp.Stats().Active == n })
}

func readFor(c net.Conn, d time.Duration) []byte {
	var out bytes.Buffer
	buf := make([]byte, 4096)
	_ = c.SetReadDeadline(time.Now().Add(d))
	for {
		n, err := c.Read(buf)
		out.Write(buf[:n])
		if err != nil {
			return out.Bytes()
		}
	}
}

func TestSSHMode(t *testing.T) {
	_, ports := start(t, baseCfg(config.ModeSSH), nil)
	data := readFor(dial(t, ports[0], ""), 500*time.Millisecond)
	if !bytes.HasSuffix(data, []byte("\r\n")) && bytes.Contains(data, []byte("\r\n")) == false {
		t.Fatalf("no complete line: %q", data)
	}
	lines := strings.Split(string(data), "\r\n")
	lines = lines[:len(lines)-1]
	if len(lines) < 3 {
		t.Fatalf("only %d lines in 500ms: %q", len(lines), data)
	}
	for _, l := range lines {
		if len(l) < 3 || len(l) > 32 {
			t.Errorf("line length %d out of range: %q", len(l), l)
		}
		if strings.HasPrefix(l, "SSH-") {
			t.Errorf("line looks like a banner: %q", l)
		}
		for _, r := range l {
			if r < 0x20 || r > 0x7e {
				t.Errorf("non-printable %q in %q", r, l)
			}
		}
	}
}

var headerRe = regexp.MustCompile(`^X-[A-Za-z0-9]{8}: [A-Za-z0-9]{16}$`)

func TestHTTPMode(t *testing.T) {
	_, ports := start(t, baseCfg(config.ModeHTTP), nil)
	data := readFor(dial(t, ports[0], ""), 500*time.Millisecond)
	if !bytes.HasPrefix(data, []byte("HTTP/1.1 200 OK\r\n")) {
		t.Fatalf("stream does not start with status line: %q", data)
	}
	if bytes.Contains(data, []byte("\r\n\r\n")) {
		t.Fatalf("blank line sent: %q", data)
	}
	lines := strings.Split(string(data), "\r\n")
	lines = lines[1 : len(lines)-1]
	if len(lines) < 3 {
		t.Fatalf("only %d header lines: %q", len(lines), data)
	}
	for _, l := range lines {
		if !headerRe.MatchString(l) {
			t.Errorf("bad header line %q", l)
		}
	}
}

func TestDripMode(t *testing.T) {
	tp, ports := start(t, baseCfg(config.ModeDrip), nil)
	data := readFor(dial(t, ports[0], ""), 500*time.Millisecond)
	if len(data) < 5 || len(data) > 40 {
		t.Fatalf("got %d bytes in 500ms, want one per 20ms interval", len(data))
	}
	cs := tp.Conns()
	if len(cs) != 1 || cs[0].BytesSent < uint64(len(data)) || cs[0].BytesSent > uint64(len(data))+2 {
		t.Fatalf("conns = %+v, received %d", cs, len(data))
	}
}

func TestPayloadGenerators(t *testing.T) {
	for range 20000 {
		l := appendSSHLine(nil)
		if len(l) < 5 || len(l) > 34 || !bytes.HasSuffix(l, []byte("\r\n")) || bytes.HasPrefix(l, []byte("SSH-")) {
			t.Fatalf("bad ssh line %q", l)
		}
	}
	if b := appendDripByte(nil); len(b) != 1 {
		t.Fatalf("drip len %d", len(b))
	}
	h := appendHTTPHeader(nil)
	if !headerRe.MatchString(strings.TrimSuffix(string(h), "\r\n")) {
		t.Fatalf("bad header %q", h)
	}
}

func TestMaxPerIP(t *testing.T) {
	cfg := baseCfg()
	cfg.MaxPerIP = 2
	tp, ports := start(t, cfg, nil)
	for range 4 {
		dialMaybeRefused(t, ports[0], "127.0.0.1")
	}
	waitFor(t, "refusals", 3*time.Second, func() bool { return tp.Stats().Refused == 2 })
	if s := tp.Stats(); s.Active != 2 || s.Accepted != 2 {
		t.Fatalf("stats = %+v", s)
	}
	dial(t, ports[0], "127.0.0.2")
	waitActive(t, tp, 3)
}

func TestMaxConns(t *testing.T) {
	cfg := baseCfg()
	cfg.MaxConns = 3
	tp, ports := start(t, cfg, nil)
	var refused net.Conn
	for i := range 5 {
		c := dialMaybeRefused(t, ports[0], fmt.Sprintf("127.0.0.%d", 2+i))
		if i == 4 {
			refused = c
		}
	}
	waitFor(t, "refusals", 3*time.Second, func() bool { return tp.Stats().Refused == 2 })
	if s := tp.Stats(); s.Active != 3 || s.Accepted != 3 {
		t.Fatalf("stats = %+v", s)
	}
	if refused == nil {
		return
	}
	_ = refused.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := refused.Read(make([]byte, 1)); err == nil || errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("refused connection still open: %v", err)
	}
}

func TestLimitKey(t *testing.T) {
	a := netip.MustParseAddr("192.0.2.7")
	if limitKey(a) != a {
		t.Fatal("IPv4 must be keyed by address")
	}
	x := limitKey(netip.MustParseAddr("2001:db8:1:2:aaaa::1"))
	y := limitKey(netip.MustParseAddr("2001:db8:1:2:bbbb::ffff"))
	z := limitKey(netip.MustParseAddr("2001:db8:1:3::1"))
	if x != y || x == z {
		t.Fatalf("IPv6 must be keyed by /64: %v %v %v", x, y, z)
	}
}

func TestMaxHold(t *testing.T) {
	cfg := baseCfg()
	cfg.MaxHold = config.Duration(1100 * time.Millisecond)
	bus := events.New()
	sub := bus.Subscribe(64)
	defer sub.Close()
	tp, ports := start(t, cfg, bus)
	c := dial(t, ports[0], "")
	waitActive(t, tp, 1)
	time.Sleep(500 * time.Millisecond)
	if tp.Stats().Active != 1 {
		t.Fatal("closed before MaxHold")
	}
	waitFor(t, "close at MaxHold", 2*time.Second, func() bool { return tp.Stats().Active == 0 })
	if hs := tp.Stats().HeldSeconds; hs < 1 {
		t.Fatalf("HeldSeconds = %d", hs)
	}
	_ = c.SetReadDeadline(time.Now().Add(time.Second))
	for {
		if _, err := c.Read(make([]byte, 512)); err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatal("client was not disconnected")
			}
			break
		}
	}
	closed := waitEvent(t, sub, events.TarpitClosed)
	if !strings.HasPrefix(closed.Detail, "held 1s, ") {
		t.Fatalf("closed detail = %q", closed.Detail)
	}
}

func waitEvent(t *testing.T, sub *events.Subscription, kind events.Kind) events.Event {
	t.Helper()
	timeout := time.After(3 * time.Second)
	for {
		select {
		case e := <-sub.C:
			if e.Kind == kind {
				return e
			}
		case <-timeout:
			t.Fatalf("no %s event", kind)
		}
	}
}

func TestConnsSnapshotAndEvents(t *testing.T) {
	bus := events.New()
	sub := bus.Subscribe(64)
	defer sub.Close()
	tp, ports := start(t, baseCfg(config.ModeSSH, config.ModeHTTP), bus)

	c1 := dial(t, ports[0], "127.0.0.2")
	op := waitEvent(t, sub, events.TarpitOpened)
	if op.Addr != netip.MustParseAddr("127.0.0.2") || op.Port != (model.PortSpec{Proto: model.TCP, Port: uint16(ports[0])}) || op.Detail != "ssh" {
		t.Fatalf("opened event = %+v", op)
	}
	time.Sleep(10 * time.Millisecond)
	dial(t, ports[1], "127.0.0.3")
	op = waitEvent(t, sub, events.TarpitOpened)
	if op.Detail != "http" || op.Port.Port != uint16(ports[1]) {
		t.Fatalf("second opened event = %+v", op)
	}
	waitActive(t, tp, 2)
	time.Sleep(150 * time.Millisecond)

	cs := tp.Conns()
	if len(cs) != 2 {
		t.Fatalf("conns = %+v", cs)
	}
	if cs[0].Addr != netip.MustParseAddr("127.0.0.2") || cs[0].Mode != "ssh" || cs[0].LocalPort != uint16(ports[0]) {
		t.Errorf("first conn = %+v", cs[0])
	}
	if cs[1].Mode != "http" || cs[1].LocalPort != uint16(ports[1]) {
		t.Errorf("second conn = %+v", cs[1])
	}
	if !cs[0].Since.Before(cs[1].Since) || time.Since(cs[0].Since) > 5*time.Second {
		t.Errorf("Since not oldest-first or implausible: %v %v", cs[0].Since, cs[1].Since)
	}
	if cs[0].BytesSent == 0 || cs[1].BytesSent == 0 {
		t.Errorf("no bytes counted: %+v", cs)
	}
	if st := tp.Stats(); st.BytesSent < cs[0].BytesSent+cs[1].BytesSent {
		t.Errorf("stats bytes %d < conn sums", st.BytesSent)
	}

	c1.Close()
	cl := waitEvent(t, sub, events.TarpitClosed)
	if cl.Addr != netip.MustParseAddr("127.0.0.2") || !regexp.MustCompile(`^held \S+, \d+ bytes$`).MatchString(cl.Detail) {
		t.Fatalf("closed event = %+v", cl)
	}
}

func TestPressureHysteresis(t *testing.T) {
	cfg := baseCfg()
	cfg.MaxConns = 10
	cfg.PressureRatio = 0.5
	bus := events.New()
	sub := bus.Subscribe(256)
	defer sub.Close()
	tp, ports := start(t, cfg, bus)

	var cs []net.Conn
	open := func(n int) {
		for range n {
			cs = append(cs, dial(t, ports[0], ""))
		}
		waitActive(t, tp, len(cs))
	}
	closeLast := func(n int) {
		for range n {
			cs[len(cs)-1].Close()
			cs = cs[:len(cs)-1]
		}
		waitActive(t, tp, len(cs))
	}
	count := func() (n int) {
		for {
			select {
			case e := <-sub.C:
				if e.Kind == events.TarpitPressure {
					n++
				}
			case <-time.After(100 * time.Millisecond):
				return n
			}
		}
	}

	open(4)
	if n := count(); n != 0 {
		t.Fatalf("pressure fired below threshold (%d)", n)
	}
	open(6)
	if n := count(); n != 1 {
		t.Fatalf("want exactly one pressure event on the way up, got %d", n)
	}
	closeLast(6)
	open(1)
	if n := count(); n != 0 {
		t.Fatalf("pressure re-fired inside the hysteresis band (%d)", n)
	}
	closeLast(2)
	open(2)
	if n := count(); n != 1 {
		t.Fatalf("want one pressure event after re-arming, got %d", n)
	}
}

func TestPeerCloseRemoved(t *testing.T) {
	tp, ports := start(t, baseCfg(), nil)
	t.Run("fin before any data", func(t *testing.T) {
		c := dial(t, ports[0], "")
		waitActive(t, tp, 1)
		c.Close()
		waitActive(t, tp, 0)
	})
	t.Run("reset", func(t *testing.T) {
		c := dial(t, ports[0], "").(*net.TCPConn)
		waitActive(t, tp, 1)
		time.Sleep(60 * time.Millisecond)
		_ = c.SetLinger(0)
		c.Close()
		waitActive(t, tp, 0)
	})
}

func TestNonReaderDoesNotStallOthers(t *testing.T) {
	cfg := baseCfg()
	cfg.Interval = config.Duration(2 * time.Millisecond)
	tp, ports := start(t, cfg, nil)
	d := net.Dialer{
		LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")},
		Control: func(_, _ string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) { _ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_RCVBUF, 1) })
		},
	}
	idle, err := d.Dial("tcp4", "127.0.0.1:"+strconv.Itoa(ports[0]))
	if err != nil {
		t.Fatal(err)
	}
	defer idle.Close()
	waitActive(t, tp, 1)

	var last uint64
	stalled := false
	for range 40 {
		time.Sleep(250 * time.Millisecond)
		cs := tp.Conns()
		if len(cs) == 1 && cs[0].BytesSent == last && last > 0 {
			stalled = true
			break
		}
		last = cs[0].BytesSent
	}
	t.Logf("non-reading peer stalled after %d bytes (stalled=%v)", last, stalled)
	if !stalled {
		t.Fatalf("expected the tiny buffers to fill up")
	}

	reader := dial(t, ports[0], "127.0.0.3")
	data := readFor(reader, 400*time.Millisecond)
	if len(data) < 40*17/2 {
		t.Fatalf("reader starved: %d bytes in 400ms", len(data))
	}
}

func TestShutdownNoLeak(t *testing.T) {
	runtime.GC()
	before := runtime.NumGoroutine()

	tp := New(baseCfg(config.ModeSSH, config.ModeHTTP), nil, quiet())
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- tp.Run(ctx) }()
	<-tp.Ready()
	port := tp.Addrs()[0].(*net.TCPAddr).Port
	var cs []net.Conn
	for range 20 {
		cs = append(cs, dial(t, port, ""))
	}
	waitActive(t, tp, 20)

	start := time.Now()
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not return")
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("shutdown took %v", d)
	}
	if tp.Stats().Active != 0 {
		t.Fatal("connections left after shutdown")
	}
	for _, c := range cs {
		_ = c.SetReadDeadline(time.Now().Add(time.Second))
		for {
			if _, err := c.Read(make([]byte, 256)); err != nil {
				if errors.Is(err, os.ErrDeadlineExceeded) {
					t.Fatal("peer not disconnected at shutdown")
				}
				break
			}
		}
	}
	if c, err := net.DialTimeout("tcp4", "127.0.0.1:"+strconv.Itoa(port), 200*time.Millisecond); err == nil {
		c.Close()
		t.Fatal("listener still accepting")
	}
	for _, c := range cs {
		c.Close()
	}
	waitFor(t, "goroutines to exit", 2*time.Second, func() bool { return runtime.NumGoroutine() <= before })
	if err := tp.Run(context.Background()); err == nil {
		t.Fatal("second Run must fail")
	}
}

func TestBindFailure(t *testing.T) {
	ln, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	cfg := baseCfg(config.ModeSSH, config.ModeSSH)
	cfg.Traps[0].Port = 0
	cfg.Traps[1].Port = uint16(port)
	tp := New(cfg, nil, quiet())
	err = tp.Run(context.Background())
	if err == nil {
		t.Fatal("expected bind error")
	}
	if !strings.Contains(err.Error(), "tcp/"+strconv.Itoa(port)) || !strings.Contains(err.Error(), "already in use") {
		t.Fatalf("unhelpful error: %v", err)
	}
	if n := len(tp.Addrs()); n != 0 {
		t.Fatalf("Addrs should be empty after failed bind, got %d", n)
	}
	select {
	case <-tp.Ready():
		t.Fatal("Ready must stay open after a failed Run")
	default:
	}
}

func TestBindErrorHints(t *testing.T) {
	e := fmt.Errorf("listen: %w", os.NewSyscallError("bind", syscall.EACCES))
	if s := bindError(22, e).Error(); !strings.Contains(s, "CAP_NET_BIND_SERVICE") || !strings.Contains(s, "tcp/22") {
		t.Fatal(s)
	}
	if s := bindError(2222, e).Error(); strings.Contains(s, "CAP_NET_BIND_SERVICE") {
		t.Fatal(s)
	}
}

func TestInvalidConfigRejected(t *testing.T) {
	cases := map[string]func(*config.Tarpit){
		"mode":      func(c *config.Tarpit) { c.Traps[0].Mode = "bogus" },
		"max_conns": func(c *config.Tarpit) { c.MaxConns = 0 },
		"per_ip":    func(c *config.Tarpit) { c.MaxPerIP = 0 },
		"interval":  func(c *config.Tarpit) { c.Interval = 0 },
		"max_hold":  func(c *config.Tarpit) { c.MaxHold = config.Duration(-time.Second) },
		"pressure":  func(c *config.Tarpit) { c.PressureRatio = 0 },
		"pressure2": func(c *config.Tarpit) { c.PressureRatio = 1.5 },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			cfg := baseCfg(config.ModeSSH)
			mutate(&cfg)
			tp := New(cfg, nil, quiet())
			if err := tp.Run(context.Background()); err == nil {
				t.Fatal("expected an error")
			}
			select {
			case <-tp.Ready():
				t.Fatal("Ready must stay open")
			default:
			}
		})
	}
}

func rssBytes() uint64 {
	b, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		return 0
	}
	f := strings.Fields(string(b))
	if len(f) < 2 {
		return 0
	}
	pages, _ := strconv.ParseUint(f[1], 10, 64)
	return pages * uint64(os.Getpagesize())
}

func TestScale2000(t *testing.T) {
	if testing.Short() {
		t.Skip("short")
	}
	const n = 2000
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &rl); err != nil {
		t.Skipf("getrlimit: %v", err)
	}
	need := uint64(2*n + 256)
	if rl.Cur < need {
		if rl.Max < need {
			t.Skipf("RLIMIT_NOFILE hard limit %d < %d", rl.Max, need)
		}
		rl.Cur = need
		if err := unix.Setrlimit(unix.RLIMIT_NOFILE, &rl); err != nil {
			t.Skipf("setrlimit: %v", err)
		}
	}

	cfg := baseCfg(config.ModeSSH)
	cfg.MaxConns, cfg.MaxPerIP = n+100, n+100
	cfg.Interval = config.Duration(time.Second)
	tp, ports := start(t, cfg, nil)
	time.Sleep(50 * time.Millisecond)

	var m0, m1 runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m0)
	g0, rss0 := runtime.NumGoroutine(), rssBytes()

	fds := make([]int, 0, n)
	t.Cleanup(func() {
		for _, fd := range fds {
			unix.Close(fd)
		}
	})
	for range n {
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		if err != nil {
			t.Fatal(err)
		}
		fds = append(fds, fd)
		if err := unix.Connect(fd, &unix.SockaddrInet4{Port: ports[0], Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			t.Fatalf("connect %d: %v", len(fds), err)
		}
	}
	waitFor(t, "2000 held", 15*time.Second, func() bool { return tp.Stats().Active == n })
	time.Sleep(2500 * time.Millisecond)

	runtime.GC()
	runtime.ReadMemStats(&m1)
	g1, rss1 := runtime.NumGoroutine(), rssBytes()
	st := tp.Stats()
	t.Logf("goroutines: %d before, %d with %d conns (delta %d)", g0, g1, n, g1-g0)
	t.Logf("heap: %.0f B/conn (HeapAlloc %d -> %d), RSS %.0f B/conn (%d -> %d), HeapSys %+d KiB",
		float64(m1.HeapAlloc-m0.HeapAlloc)/n, m0.HeapAlloc, m1.HeapAlloc,
		float64(rss1-rss0)/n, rss0, rss1, (int64(m1.HeapSys)-int64(m0.HeapSys))/1024)
	t.Logf("stats: %+v", st)
	if g1-g0 > 2 {
		t.Errorf("goroutines grew by %d with %d connections", g1-g0, n)
	}
	if st.BytesSent == 0 {
		t.Error("no drips sent")
	}
}
