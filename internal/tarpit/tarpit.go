// Package tarpit holds unauthorised TCP connections open at minimal cost: one scheduler
// goroutine, no goroutine per connection and tiny kernel buffers.
package tarpit

import (
	"container/heap"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/efefdev/kapand/internal/config"
	"github.com/efefdev/kapand/internal/events"
	"github.com/efefdev/kapand/internal/model"
)

const (
	// pressureRearm is the fill ratio below which another pressure event may fire.
	pressureRearm = 0.8

	batchMax = 512

	// ipv6LimitBits is the prefix an IPv6 source is counted under; one host commonly controls a whole /64.
	ipv6LimitBits = 64
)

const (
	modeSSH uint8 = iota
	modeHTTP
	modeDrip
)

var modeNames = [...]string{modeSSH: config.ModeSSH, modeHTTP: config.ModeHTTP, modeDrip: config.ModeDrip}

// Stats is a snapshot of the tarpit's counters.
type Stats struct {
	Active      int    // connections currently held
	Accepted    uint64 // connections taken into the tarpit
	Refused     uint64 // connections closed at once because a limit was hit
	BytesSent   uint64 // bytes dripped, all connections
	HeldSeconds uint64 // total hold time of connections that have closed
}

// Tarpit is the set of trap listeners and the connections they hold.
type Tarpit struct {
	cfg  config.Tarpit
	bus  *events.Bus
	log  *slog.Logger
	opts options

	epoch time.Time
	wake  chan struct{} // capacity 1: tells the scheduler the heap head changed

	running   atomic.Bool
	readyOnce sync.Once
	ready     chan struct{}

	accepted, refused, bytesSent, heldNanos atomic.Uint64

	mu        sync.Mutex // guards everything below
	addrs     []net.Addr
	conns     map[*conn]struct{}
	perIP     map[netip.Addr]int
	due       dueHeap
	pressured bool
}

type options struct {
	maxConns, maxPerIP int
	interval, maxHold  time.Duration
	pressure           float64
}

// Fields without a comment are immutable after admission or touched only by the scheduler.
type conn struct {
	tc    *net.TCPConn
	rc    syscall.RawConn
	addr  netip.Addr
	key   netip.Addr // per-IP accounting key: the address, or its /64
	since time.Time
	lport uint16
	mode  uint8

	next     int64 // nanoseconds since Tarpit.epoch of the next drip; guarded by mu while in the heap
	deadline int64 // MaxHold expiry on the same clock; 0 = none
	idx      int   // position in the heap; guarded by mu

	sent       atomic.Uint64 // read by Conns() concurrently
	headerSent bool          // http: status line already delivered
	pending    []byte        // unsent tail of a partially written drip
}

// New builds a Tarpit; bus may be nil. Run reports invalid limits or trap modes.
func New(cfg config.Tarpit, bus *events.Bus, log *slog.Logger) *Tarpit {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	o := options{
		maxConns: cfg.MaxConns,
		maxPerIP: cfg.MaxPerIP,
		interval: cfg.Interval.D(),
		maxHold:  cfg.MaxHold.D(),
		pressure: cfg.PressureRatio,
	}
	return &Tarpit{
		cfg:   cfg,
		bus:   bus,
		log:   log,
		opts:  o,
		epoch: time.Now(),
		wake:  make(chan struct{}, 1),
		ready: make(chan struct{}),
		conns: make(map[*conn]struct{}),
		perIP: make(map[netip.Addr]int),
	}
}

// Ready is closed once Run has bound every listener; if Run fails it returns the error and Ready stays open.
func (t *Tarpit) Ready() <-chan struct{} { return t.ready }

// Addrs returns the bound listener addresses in trap order; it is empty until Ready is closed.
func (t *Tarpit) Addrs() []net.Addr {
	t.mu.Lock()
	defer t.mu.Unlock()
	return append([]net.Addr(nil), t.addrs...)
}

// Stats returns the current counters.
func (t *Tarpit) Stats() Stats {
	t.mu.Lock()
	active := len(t.conns)
	t.mu.Unlock()
	return Stats{
		Active:      active,
		Accepted:    t.accepted.Load(),
		Refused:     t.refused.Load(),
		BytesSent:   t.bytesSent.Load(),
		HeldSeconds: t.heldNanos.Load() / uint64(time.Second),
	}
}

// Conns returns a snapshot of the held connections, oldest first.
func (t *Tarpit) Conns() []model.TarpitConn {
	t.mu.Lock()
	out := make([]model.TarpitConn, 0, len(t.conns))
	for c := range t.conns {
		out = append(out, model.TarpitConn{
			Addr:      c.addr,
			LocalPort: c.lport,
			Mode:      modeNames[c.mode],
			Since:     c.since,
			BytesSent: c.sent.Load(),
		})
	}
	t.mu.Unlock()
	slices.SortFunc(out, func(a, b model.TarpitConn) int { return a.Since.Compare(b.Since) })
	return out
}

// now returns monotonic nanoseconds since New, starting at 1 so that 0 means unset.
func (t *Tarpit) now() int64 { return int64(time.Since(t.epoch)) + 1 }

type listener struct {
	ln    *net.TCPListener
	lport uint16
	mode  uint8
}

// Run binds every trap, serves until ctx is cancelled, then closes everything and returns nil. A bind failure is fatal.
func (t *Tarpit) Run(ctx context.Context) error {
	if !t.running.CompareAndSwap(false, true) {
		return errors.New("tarpit: Run called more than once")
	}
	if err := t.opts.validate(); err != nil {
		return err
	}
	lns, err := t.bind(ctx)
	if err != nil {
		return err
	}
	addrs := make([]net.Addr, len(lns))
	for i, l := range lns {
		addrs[i] = l.ln.Addr()
	}
	t.mu.Lock()
	t.addrs = addrs
	t.mu.Unlock()
	t.readyOnce.Do(func() { close(t.ready) })

	var wg sync.WaitGroup
	for _, l := range lns {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t.acceptLoop(ctx, l)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		t.schedule(ctx)
	}()

	<-ctx.Done()
	for _, l := range lns {
		_ = l.ln.Close()
	}
	wg.Wait()
	t.closeAll()
	return nil
}

func (o options) validate() error {
	switch {
	case o.maxConns < 1:
		return fmt.Errorf("tarpit: max_conns must be at least 1 (got %d)", o.maxConns)
	case o.maxPerIP < 1:
		return fmt.Errorf("tarpit: max_per_ip must be at least 1 (got %d)", o.maxPerIP)
	case o.interval <= 0:
		return fmt.Errorf("tarpit: interval must be positive (got %s)", o.interval)
	case o.maxHold < 0:
		return fmt.Errorf("tarpit: max_hold must not be negative (got %s)", o.maxHold)
	case !(o.pressure > 0 && o.pressure <= 1):
		return fmt.Errorf("tarpit: pressure_ratio must be in (0, 1] (got %v)", o.pressure)
	}
	return nil
}

func (t *Tarpit) bind(ctx context.Context) ([]listener, error) {
	lc := net.ListenConfig{
		Control:   listenControl,
		KeepAlive: -1, // the drips themselves are the keepalive; no timers wanted
	}
	var lns []listener
	closeAll := func() {
		for _, l := range lns {
			_ = l.ln.Close()
		}
	}
	for _, trap := range t.cfg.Traps {
		mode, ok := parseMode(trap.Mode)
		if !ok {
			closeAll()
			return nil, fmt.Errorf("tarpit: tcp/%d: unknown trap mode %q", trap.Port, trap.Mode)
		}
		// An empty Listen yields one dual-stack socket on [::], falling back to 0.0.0.0 without IPv6.
		addr := net.JoinHostPort(t.cfg.Listen, strconv.Itoa(int(trap.Port)))
		l, err := lc.Listen(ctx, "tcp", addr)
		if err != nil {
			closeAll()
			return nil, bindError(trap.Port, err)
		}
		ln := l.(*net.TCPListener)
		lport := uint16(ln.Addr().(*net.TCPAddr).Port)
		lns = append(lns, listener{ln: ln, lport: lport, mode: mode})
		t.log.Info("tarpit listening", "addr", ln.Addr().String(), "mode", modeNames[mode])
	}
	return lns, nil
}

func parseMode(s string) (uint8, bool) {
	switch s {
	case config.ModeSSH:
		return modeSSH, true
	case config.ModeHTTP:
		return modeHTTP, true
	case config.ModeDrip:
		return modeDrip, true
	}
	return 0, false
}

func bindError(port uint16, err error) error {
	hint := ""
	switch {
	case errors.Is(err, syscall.EADDRINUSE):
		hint = " (address already in use: another process, or another trap, holds this port)"
	case errors.Is(err, syscall.EACCES):
		if port < 1024 {
			hint = " (permission denied: ports below 1024 need root or CAP_NET_BIND_SERVICE)"
		} else {
			hint = " (permission denied)"
		}
	}
	return fmt.Errorf("tarpit: cannot listen on tcp/%d: %w%s", port, err, hint)
}

func (t *Tarpit) acceptLoop(ctx context.Context, l listener) {
	var backoff time.Duration
	for {
		tc, err := l.ln.AcceptTCP()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			// Typically EMFILE/ENFILE under a flood: back off rather than spin.
			if backoff == 0 {
				backoff = 5 * time.Millisecond
			} else if backoff *= 2; backoff > time.Second {
				backoff = time.Second
			}
			t.log.Warn("tarpit: accept failed", "port", l.lport, "err", err, "retry_in", backoff)
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return
			}
			continue
		}
		backoff = 0
		t.admit(tc, l)
	}
}

func limitKey(a netip.Addr) netip.Addr {
	if a.Is4() {
		return a
	}
	if p, err := a.Prefix(ipv6LimitBits); err == nil {
		return p.Addr()
	}
	return a
}

// hardClose sends RST instead of FIN so no TIME_WAIT state is kept for unwanted connections.
func hardClose(tc *net.TCPConn) {
	_ = tc.SetLinger(0)
	_ = tc.Close()
}

func (t *Tarpit) admit(tc *net.TCPConn, l listener) {
	ta, ok := tc.RemoteAddr().(*net.TCPAddr)
	if !ok {
		hardClose(tc)
		return
	}
	addr := ta.AddrPort().Addr().Unmap().WithZone("")
	c := &conn{tc: tc, addr: addr, key: limitKey(addr), since: time.Now(), lport: l.lport, mode: l.mode, idx: -1}

	// Reserve the slot first so concurrent accept loops cannot overshoot the limits.
	t.mu.Lock()
	if len(t.conns) >= t.opts.maxConns || t.perIP[c.key] >= t.opts.maxPerIP {
		t.mu.Unlock()
		t.refused.Add(1)
		hardClose(tc) // no event: one per refusal would be a log-flood vector
		return
	}
	t.conns[c] = struct{}{}
	t.perIP[c.key]++
	firePressure := t.updatePressureLocked()
	t.mu.Unlock()

	// A small send buffer makes a peer that never reads fill up after a few drips.
	_ = tc.SetWriteBuffer(1)
	rc, err := tc.SyscallConn()
	if err != nil {
		t.release(c)
		hardClose(tc)
		return
	}
	c.rc = rc

	now := t.now()
	// Randomise the first drip so connections arriving together do not wake the scheduler in lockstep.
	c.next = now + rand.Int64N(int64(t.opts.interval))
	if t.opts.maxHold > 0 {
		c.deadline = now + int64(t.opts.maxHold)
		c.next = min(c.next, c.deadline)
	}
	t.accepted.Add(1)

	t.mu.Lock()
	t.push(c)
	t.mu.Unlock()

	if firePressure {
		t.emitPressure()
	}
	t.emit(events.Event{Kind: events.TarpitOpened, Addr: c.addr, Port: tcpPort(c.lport), Detail: modeNames[c.mode]})
}

func tcpPort(p uint16) model.PortSpec { return model.PortSpec{Proto: model.TCP, Port: p} }

// push inserts c and wakes the scheduler if it is the earliest entry. t.mu must be held.
func (t *Tarpit) push(c *conn) {
	first := len(t.due) == 0 || c.next < t.due[0].next
	heap.Push(&t.due, c)
	if first {
		select {
		case t.wake <- struct{}{}:
		default:
		}
	}
}

func (t *Tarpit) updatePressureLocked() bool {
	ratio := float64(len(t.conns)) / float64(t.opts.maxConns)
	switch {
	case !t.pressured && ratio >= t.opts.pressure:
		t.pressured = true
		return true
	case t.pressured && ratio < t.opts.pressure*pressureRearm:
		t.pressured = false
	}
	return false
}

func (t *Tarpit) emitPressure() {
	t.mu.Lock()
	n := len(t.conns)
	t.mu.Unlock()
	t.emit(events.Event{
		Kind:   events.TarpitPressure,
		Detail: fmt.Sprintf("%d of %d slots in use (%.0f%%)", n, t.opts.maxConns, 100*float64(n)/float64(t.opts.maxConns)),
	})
}

func (t *Tarpit) emit(e events.Event) {
	if t.bus != nil {
		t.bus.Publish(e)
	}
}

func (t *Tarpit) release(c *conn) {
	t.mu.Lock()
	t.removeLocked(c)
	t.mu.Unlock()
}

func (t *Tarpit) removeLocked(c *conn) {
	if _, ok := t.conns[c]; !ok {
		return
	}
	delete(t.conns, c)
	if t.perIP[c.key]--; t.perIP[c.key] <= 0 {
		delete(t.perIP, c.key)
	}
	if c.idx >= 0 {
		heap.Remove(&t.due, c.idx)
	}
	t.updatePressureLocked()
}

func (t *Tarpit) finish(c *conn) {
	hardClose(c.tc)
	t.release(c)
	held := time.Since(c.since)
	t.heldNanos.Add(uint64(held))
	t.emit(events.Event{
		Kind:   events.TarpitClosed,
		Addr:   c.addr,
		Port:   tcpPort(c.lport),
		Detail: fmt.Sprintf("held %s, %d bytes", held.Round(time.Second), c.sent.Load()),
	})
}

// closeAll runs after the accept loops and scheduler exit, so nothing else touches the registry.
func (t *Tarpit) closeAll() {
	t.mu.Lock()
	all := make([]*conn, 0, len(t.conns))
	for c := range t.conns {
		all = append(all, c)
	}
	t.mu.Unlock()
	for _, c := range all {
		t.finish(c)
	}
}

func (t *Tarpit) schedule(ctx context.Context) {
	timer := time.NewTimer(time.Hour)
	timer.Stop()
	defer timer.Stop()
	batch := make([]*conn, 0, batchMax)
	alive := make([]*conn, 0, batchMax)
	scratch := make([]byte, 0, 64)

	for ctx.Err() == nil {
		now := t.now()
		batch = batch[:0]
		var wait time.Duration = -1
		t.mu.Lock()
		for len(t.due) > 0 && t.due[0].next <= now && len(batch) < batchMax {
			batch = append(batch, heap.Pop(&t.due).(*conn))
		}
		if len(batch) == 0 && len(t.due) > 0 {
			wait = time.Duration(t.due[0].next - now)
		}
		t.mu.Unlock()

		if len(batch) == 0 {
			var fire <-chan time.Time
			if wait >= 0 {
				timer.Reset(wait)
				fire = timer.C
			}
			select {
			case <-ctx.Done():
				return
			case <-t.wake:
			case <-fire:
			}
			timer.Stop()
			continue
		}

		alive = alive[:0]
		for _, c := range batch {
			if t.drip(c, now, &scratch) {
				alive = append(alive, c)
			} else {
				t.finish(c)
			}
		}
		t.mu.Lock()
		for _, c := range alive {
			c.next = now + int64(t.opts.interval)
			if c.deadline != 0 {
				c.next = min(c.next, c.deadline)
			}
			heap.Push(&t.due, c)
		}
		t.mu.Unlock()
	}
}

func (t *Tarpit) drip(c *conn, now int64, scratch *[]byte) bool {
	if c.deadline != 0 && now >= c.deadline {
		return false
	}
	buf := (*scratch)[:0]
	if peerGone(c.rc, buf[:1:cap(buf)]) {
		return false
	}

	p, status := c.pending, false
	if len(p) == 0 {
		switch c.mode {
		case modeSSH:
			p = appendSSHLine(buf)
		case modeHTTP:
			if !c.headerSent {
				p, status = appendHTTPStatus(buf), true
			} else {
				p = appendHTTPHeader(buf)
			}
		default:
			p = appendDripByte(buf)
		}
		*scratch = p[:0] // keep any growth
	}

	n, res := rawWrite(c.rc, p)
	switch res {
	case writeDead:
		return false
	case writeBlocked:
		// Window full: drop a fresh payload, keep a stalled tail pending.
		return true
	}
	if n > 0 {
		c.sent.Add(uint64(n))
		t.bytesSent.Add(uint64(n))
		if status {
			c.headerSent = true
		}
	}
	// Send a half-written tail before anything new, or the stream would be corrupted.
	if n < len(p) {
		c.pending = append([]byte(nil), p[n:]...)
	} else {
		c.pending = nil
	}
	return true
}

type dueHeap []*conn

func (h dueHeap) Len() int           { return len(h) }
func (h dueHeap) Less(i, j int) bool { return h[i].next < h[j].next }
func (h dueHeap) Swap(i, j int) {
	h[i], h[j] = h[j], h[i]
	h[i].idx, h[j].idx = i, j
}
func (h *dueHeap) Push(x any) {
	c := x.(*conn)
	c.idx = len(*h)
	*h = append(*h, c)
}
func (h *dueHeap) Pop() any {
	old := *h
	n := len(old)
	c := old[n-1]
	old[n-1] = nil
	c.idx = -1
	*h = old[:n-1]
	return c
}
