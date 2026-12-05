package loop

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/charmbracelet/x/term"
)

type fakeTerm struct {
	mu       sync.Mutex
	out      strings.Builder
	writes   int
	raw      bool
	w, h     int
	in       chan []byte
	readErr  chan error
	readers  int
	stopped  bool
	writeErr error
}

func newFakeTerm(w, h int) *fakeTerm {
	return &fakeTerm{w: w, h: h, in: make(chan []byte), readErr: make(chan error, 1)}
}

func (f *fakeTerm) Write(b []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.writeErr != nil {
		return 0, f.writeErr
	}
	f.writes++
	f.out.Write(b)
	return len(b), nil
}

func (f *fakeTerm) makeRaw() error { f.mu.Lock(); f.raw = true; f.mu.Unlock(); return nil }
func (f *fakeTerm) restore() error { f.mu.Lock(); f.raw = false; f.mu.Unlock(); return nil }

func (f *fakeTerm) size() (int, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.w, f.h, nil
}

func (f *fakeTerm) setSize(w, h int) { f.mu.Lock(); f.w, f.h = w, h; f.mu.Unlock() }

func (f *fakeTerm) startInput(out chan<- []byte, errc chan<- error) (func(), error) {
	quit, done := make(chan struct{}), make(chan struct{})
	f.mu.Lock()
	f.readers++
	f.mu.Unlock()
	go func() {
		defer close(done)
		for {
			select {
			case b := <-f.in:
				select {
				case out <- b:
				case <-quit:
					return
				}
			case err := <-f.readErr:
				errc <- err
				return
			case <-quit:
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(quit)
			<-done
			f.mu.Lock()
			f.stopped = true
			f.mu.Unlock()
		})
	}, nil
}

func (f *fakeTerm) output() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.out.String()
}

// checkRestored asserts the terminal is back in its original state.
func (f *fakeTerm) checkRestored(t *testing.T) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.raw {
		t.Error("terminal left in raw mode")
	}
	if f.readers > 0 && !f.stopped {
		t.Error("input reader still running")
	}
	out := f.out.String()
	if !strings.HasPrefix(out, enterScreen) {
		t.Errorf("first write is not the alternate screen switch: %.40q", out)
	}
	if !strings.HasSuffix(out, leaveScreen) {
		t.Errorf("alternate screen not left: ...%q", out[max(0, len(out)-40):])
	}
}

// testModel records what it receives; behaviour is plugged in per test.
type testModel struct {
	mu     *sync.Mutex
	got    *[]Msg
	init   Cmd
	update func(Msg) Cmd
	view   func() string
}

func newTestModel() testModel {
	return testModel{mu: &sync.Mutex{}, got: &[]Msg{}}
}

func (m testModel) Init() Cmd { return m.init }

func (m testModel) Update(msg Msg) (Model, Cmd) {
	m.mu.Lock()
	*m.got = append(*m.got, msg)
	m.mu.Unlock()
	if km, ok := msg.(KeyMsg); ok && km.String() == "q" {
		return m, Quit
	}
	if m.update != nil {
		return m, m.update(msg)
	}
	return m, nil
}

func (m testModel) View() string {
	if m.view != nil {
		return m.view()
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return fmt.Sprintf("messages: %d", len(*m.got))
}

func (m testModel) messages() []Msg {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]Msg(nil), *m.got...)
}

type runResult struct {
	err   error
	panic any
}

func start(ctx context.Context, ft *fakeTerm, sigs chan os.Signal, m Model) <-chan runResult {
	res := make(chan runResult, 1)
	go func() {
		var r runResult
		defer func() {
			r.panic = recover()
			res <- r
		}()
		r.err = newProgram(ft, sigs).run(ctx, m)
	}()
	return res
}

func wait(t *testing.T, res <-chan runResult) runResult {
	t.Helper()
	select {
	case r := <-res:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal("program did not exit")
	}
	return runResult{}
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestQuitKeyRestoresTerminal(t *testing.T) {
	ft := newFakeTerm(40, 10)
	m := newTestModel()
	res := start(context.Background(), ft, nil, m)
	ft.in <- []byte("x")
	ft.in <- []byte("q")
	if r := wait(t, res); r.err != nil || r.panic != nil {
		t.Fatalf("run: %+v", r)
	}
	ft.checkRestored(t)
	msgs := m.messages()
	if ws, ok := msgs[0].(WindowSizeMsg); !ok || ws.Width != 40 || ws.Height != 10 {
		t.Errorf("first message = %#v, want the window size", msgs[0])
	}
	if !strings.Contains(ft.output(), "messages: 1") {
		t.Errorf("no frame drawn: %q", ft.output())
	}
}

func TestLoneEscDeliveredAfterTimeout(t *testing.T) {
	ft := newFakeTerm(40, 10)
	m := newTestModel()
	res := start(context.Background(), ft, nil, m)
	sent := time.Now()
	ft.in <- []byte("\x1b")
	eventually(t, "esc", func() bool {
		for _, msg := range m.messages() {
			if k, ok := msg.(KeyMsg); ok && k.Type == KeyEsc {
				return true
			}
		}
		return false
	})
	if el := time.Since(sent); el < escTimeout/2 {
		t.Errorf("esc delivered after %v, before the sequence timeout", el)
	}
	ft.in <- []byte("\x1b[")
	ft.in <- []byte("Aq")
	wait(t, res)
	var keys []string
	for _, msg := range m.messages() {
		if k, ok := msg.(KeyMsg); ok {
			keys = append(keys, k.String())
		}
	}
	if strings.Join(keys, " ") != "esc up q" {
		t.Errorf("keys = %q", keys)
	}
}

func TestContextCancelRestores(t *testing.T) {
	ft := newFakeTerm(40, 10)
	ctx, cancel := context.WithCancel(context.Background())
	res := start(ctx, ft, nil, newTestModel())
	cancel()
	if r := wait(t, res); !errors.Is(r.err, context.Canceled) {
		t.Errorf("err = %v", r.err)
	}
	ft.checkRestored(t)
}

func TestSignals(t *testing.T) {
	ft := newFakeTerm(40, 10)
	sigs := make(chan os.Signal, 1)
	m := newTestModel()
	res := start(context.Background(), ft, sigs, m)
	ft.setSize(100, 30)
	sigs <- resizeSignal
	eventually(t, "resize", func() bool {
		for _, msg := range m.messages() {
			if ws, ok := msg.(WindowSizeMsg); ok && ws.Width == 100 && ws.Height == 30 {
				return true
			}
		}
		return false
	})
	sigs <- syscall.SIGTERM
	if r := wait(t, res); !errors.Is(r.err, ErrInterrupted) {
		t.Errorf("err = %v", r.err)
	}
	ft.checkRestored(t)
}

func TestZeroSizeFallsBack(t *testing.T) {
	ft := newFakeTerm(0, 0)
	m := newTestModel()
	res := start(context.Background(), ft, nil, m)
	ft.in <- []byte("q")
	wait(t, res)
	if ws := m.messages()[0].(WindowSizeMsg); ws.Width != fallbackW || ws.Height != fallbackH {
		t.Errorf("size = %+v", ws)
	}
}

func TestInputEOFEndsProgram(t *testing.T) {
	ft := newFakeTerm(40, 10)
	res := start(context.Background(), ft, nil, newTestModel())
	ft.readErr <- io.EOF
	if r := wait(t, res); r.err != nil {
		t.Errorf("err = %v", r.err)
	}
	ft.checkRestored(t)
}

type msgA struct{}
type msgB struct{}
type tickAt time.Time

func TestBatchAndTick(t *testing.T) {
	ft := newFakeTerm(40, 10)
	m := newTestModel()
	start0 := time.Now()
	m.init = Batch(
		nil,
		func() Msg { return msgA{} },
		Tick(30*time.Millisecond, func(t time.Time) Msg { return tickAt(t) }),
		Batch(func() Msg { return msgB{} }, nil),
	)
	m.update = func(msg Msg) Cmd {
		if _, ok := msg.(tickAt); ok {
			return Quit
		}
		return nil
	}
	res := start(context.Background(), ft, nil, m)
	if r := wait(t, res); r.err != nil {
		t.Fatal(r.err)
	}
	var a, b, tick int
	for _, msg := range m.messages() {
		switch v := msg.(type) {
		case msgA:
			a++
		case msgB:
			b++
		case tickAt:
			tick++
			if d := time.Time(v).Sub(start0); d < 30*time.Millisecond {
				t.Errorf("tick fired after %v", d)
			}
		case batchMsg, tickMsg:
			t.Errorf("internal message %T reached Update", v)
		}
	}
	if a != 1 || b != 1 || tick != 1 {
		t.Errorf("a=%d b=%d tick=%d", a, b, tick)
	}
}

func TestBatchCompaction(t *testing.T) {
	if Batch() != nil || Batch(nil, nil) != nil {
		t.Error("empty batch must be nil")
	}
	c := func() Msg { return msgA{} }
	if _, ok := Batch(nil, c)().(msgA); !ok {
		t.Error("single command must be returned as is")
	}
}

func TestFramesCoalesced(t *testing.T) {
	ft := newFakeTerm(40, 10)
	m := newTestModel()
	const n = 300
	cmds := make([]Cmd, n)
	for i := range cmds {
		cmds[i] = func() Msg { return msgA{} }
	}
	m.init = Batch(cmds...)
	res := start(context.Background(), ft, nil, m)
	eventually(t, "all messages", func() bool { return len(m.messages()) >= n+1 })
	eventually(t, "final frame", func() bool { return strings.Contains(ft.output(), fmt.Sprintf("messages: %d", n+1)) })
	ft.mu.Lock()
	frames := ft.writes - 1
	ft.mu.Unlock()
	ft.in <- []byte("q")
	wait(t, res)
	if frames > 30 {
		t.Errorf("%d frames written for a burst of %d messages", frames, n)
	}
}

func TestUnchangedViewNotRewritten(t *testing.T) {
	ft := newFakeTerm(40, 10)
	m := newTestModel()
	m.view = func() string { return "static" }
	res := start(context.Background(), ft, nil, m)
	for i := 0; i < 5; i++ {
		ft.in <- []byte("x")
		time.Sleep(2 * frameInterval)
	}
	ft.mu.Lock()
	writes := ft.writes
	ft.mu.Unlock()
	ft.in <- []byte("q")
	wait(t, res)
	if writes != 2 {
		t.Errorf("%d writes, want the screen switch and one frame", writes)
	}
}

func TestPanicInUpdateRestoresAndRepanics(t *testing.T) {
	ft := newFakeTerm(40, 10)
	m := newTestModel()
	m.update = func(msg Msg) Cmd {
		if k, ok := msg.(KeyMsg); ok && k.String() == "p" {
			panic("boom")
		}
		return nil
	}
	res := start(context.Background(), ft, nil, m)
	ft.in <- []byte("p")
	r := wait(t, res)
	if r.panic != "boom" {
		t.Errorf("panic = %v", r.panic)
	}
	ft.checkRestored(t)
}

func TestPanicInViewRestoresAndRepanics(t *testing.T) {
	ft := newFakeTerm(40, 10)
	m := newTestModel()
	m.view = func() string { panic("view") }
	r := wait(t, start(context.Background(), ft, nil, m))
	if r.panic != "view" {
		t.Errorf("panic = %v", r.panic)
	}
	ft.checkRestored(t)
}

func TestPanicInCommandReturnsError(t *testing.T) {
	ft := newFakeTerm(40, 10)
	m := newTestModel()
	m.init = func() Msg { panic("cmd") }
	r := wait(t, start(context.Background(), ft, nil, m))
	if r.panic != nil || r.err == nil || !strings.Contains(r.err.Error(), "panic in command: cmd") {
		t.Errorf("result = %+v", r)
	}
	ft.checkRestored(t)
}

func TestWriteErrorRestores(t *testing.T) {
	ft := newFakeTerm(40, 10)
	ft.writeErr = errors.New("gone")
	r := wait(t, start(context.Background(), ft, nil, newTestModel()))
	if r.err == nil {
		t.Error("write error not reported")
	}
	if ft.raw {
		t.Error("terminal left in raw mode")
	}
}

func TestNoGoroutinesLeft(t *testing.T) {
	before := runtime.NumGoroutine()
	ctx, cancel := context.WithCancel(context.Background())
	ft := newFakeTerm(40, 10)
	m := newTestModel()
	m.init = Batch(
		Tick(time.Hour, func(time.Time) Msg { return msgA{} }),
		func() Msg { <-ctx.Done(); return msgB{} },
		func() Msg { return msgA{} },
	)
	res := start(context.Background(), ft, nil, m)
	eventually(t, "first message", func() bool { return len(m.messages()) >= 2 })
	ft.in <- []byte("q")
	wait(t, res)
	cancel()
	eventually(t, "goroutines to finish", func() bool { return runtime.NumGoroutine() <= before })
}

func TestRunRefusesNonTerminal(t *testing.T) {
	if term.IsTerminal(os.Stdin.Fd()) && term.IsTerminal(os.Stdout.Fd()) {
		t.Skip("stdin and stdout are a terminal")
	}
	err := Run(context.Background(), newTestModel())
	if !errors.Is(err, ErrNotTerminal) {
		t.Errorf("err = %v", err)
	}
}
