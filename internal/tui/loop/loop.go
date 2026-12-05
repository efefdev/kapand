// Package loop runs a full-screen terminal program in the Elm style (Init, Update, View): it owns raw
// mode, the alternate screen, key input, resize signals and frame output. It never queries the
// terminal, so it starts instantly on consoles that do not answer escape-sequence queries.
package loop

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime/debug"
	"sync"
	"time"
)

// Msg is any event delivered to Update.
type Msg any

// Cmd produces a message in its own goroutine; a nil Cmd does nothing.
type Cmd func() Msg

// Model is the program state.
type Model interface {
	Init() Cmd
	Update(Msg) (Model, Cmd)
	View() string
}

// WindowSizeMsg reports the terminal size, at start and after every resize.
type WindowSizeMsg struct {
	Width, Height int
}

// QuitMsg ends the program.
type QuitMsg struct{}

// Quit is a Cmd that ends the program.
func Quit() Msg { return QuitMsg{} }

type batchMsg []Cmd

// Batch runs the commands concurrently.
func Batch(cmds ...Cmd) Cmd {
	var valid []Cmd
	for _, c := range cmds {
		if c != nil {
			valid = append(valid, c)
		}
	}
	switch len(valid) {
	case 0:
		return nil
	case 1:
		return valid[0]
	}
	return func() Msg { return batchMsg(valid) }
}

type tickMsg struct {
	d  time.Duration
	fn func(time.Time) Msg
}

// Tick delivers fn(t) once, after d; the timer is dropped when the program ends.
func Tick(d time.Duration, fn func(time.Time) Msg) Cmd {
	return func() Msg { return tickMsg{d: d, fn: fn} }
}

var (
	// ErrNotTerminal is returned when stdin or stdout is not a terminal.
	ErrNotTerminal = errors.New("not a terminal")
	// ErrInterrupted is returned when SIGINT, SIGTERM or SIGHUP ends the program.
	ErrInterrupted = errors.New("interrupted")
)

// escTimeout separates a lone esc key from the first byte of an escape sequence.
const escTimeout = 50 * time.Millisecond

const fallbackW, fallbackH = 80, 24

type terminal interface {
	io.Writer
	makeRaw() error
	restore() error
	size() (w, h int, err error)
	// startInput delivers input chunks to out until stop is called; a read error is sent to errc
	// and ends the reader. stop waits for the reader to finish.
	startInput(out chan<- []byte, errc chan<- error) (stop func(), err error)
}

type program struct {
	term terminal
	sigs <-chan os.Signal

	done   chan struct{}
	msgs   chan Msg
	panics chan error
	timers sync.WaitGroup

	model  Model
	scr    screen
	dirty  bool
	frameT *time.Timer
	frameC <-chan time.Time
}

func newProgram(t terminal, sigs <-chan os.Signal) *program {
	return &program{
		term:   t,
		sigs:   sigs,
		done:   make(chan struct{}),
		msgs:   make(chan Msg),
		panics: make(chan error, 1),
	}
}

func (p *program) run(ctx context.Context, m Model) (err error) {
	if err := p.term.makeRaw(); err != nil {
		return fmt.Errorf("raw mode: %w", err)
	}
	var stopInput func()
	defer func() {
		r := recover()
		close(p.done)
		if stopInput != nil {
			stopInput()
		}
		p.timers.Wait()
		if p.frameT != nil {
			p.frameT.Stop()
		}
		_, werr := io.WriteString(p.term, leaveScreen)
		rerr := p.term.restore()
		if r != nil {
			panic(r)
		}
		if err == nil {
			err = errors.Join(werr, rerr)
		}
	}()

	if _, err := io.WriteString(p.term, enterScreen); err != nil {
		return err
	}
	input := make(chan []byte)
	inputErr := make(chan error, 1)
	if stopInput, err = p.term.startInput(input, inputErr); err != nil {
		return err
	}

	p.model = m
	p.exec(m.Init())
	p.resize()

	var dec decoder
	escT := time.NewTimer(time.Hour)
	escT.Stop()
	defer escT.Stop()
	var escC <-chan time.Time

	for {
		if p.dirty && p.frameC == nil {
			if d := p.scr.delay(time.Now()); d > 0 {
				if p.frameT == nil {
					p.frameT = time.NewTimer(d)
				} else {
					p.frameT.Reset(d)
				}
				p.frameC = p.frameT.C
			} else if err := p.render(); err != nil {
				return err
			}
		}

		var quit bool
		select {
		case <-ctx.Done():
			return ctx.Err()
		case sig := <-p.sigs:
			if sig == resizeSignal {
				p.resize()
				continue
			}
			return ErrInterrupted
		case b := <-input:
			quit = p.keys(dec.feed(b))
			if dec.pending() {
				escT.Reset(escTimeout)
				escC = escT.C
			} else {
				escT.Stop()
				escC = nil
			}
		case <-escC:
			escC = nil
			quit = p.keys(dec.flush())
		case err := <-inputErr:
			if errors.Is(err, io.EOF) {
				return nil
			}
			return fmt.Errorf("reading terminal: %w", err)
		case msg := <-p.msgs:
			quit = p.handle(msg)
		case <-p.frameC:
			p.frameC = nil
			if err := p.render(); err != nil {
				return err
			}
		case err := <-p.panics:
			return err
		}
		if quit {
			return nil
		}
	}
}

func (p *program) keys(ks []KeyMsg) bool {
	for _, k := range ks {
		if p.handle(k) {
			return true
		}
	}
	return false
}

func (p *program) handle(msg Msg) (quit bool) {
	switch msg := msg.(type) {
	case nil:
	case QuitMsg:
		return true
	case batchMsg:
		for _, c := range msg {
			p.exec(c)
		}
	case tickMsg:
		p.startTimer(msg)
	default:
		var cmd Cmd
		p.model, cmd = p.model.Update(msg)
		p.dirty = true
		p.exec(cmd)
	}
	return false
}

func (p *program) resize() {
	w, h, err := p.term.size()
	// Serial consoles often report 0x0.
	if err != nil || w <= 0 || h <= 0 {
		w, h = fallbackW, fallbackH
	}
	p.scr.resize(w, h)
	p.handle(WindowSizeMsg{Width: w, Height: h})
}

func (p *program) render() error {
	p.dirty = false
	if f := p.scr.next(p.model.View(), time.Now()); f != "" {
		if _, err := io.WriteString(p.term, f); err != nil {
			return err
		}
	}
	return nil
}

func (p *program) exec(cmd Cmd) {
	if cmd == nil {
		return
	}
	go func() {
		defer func() {
			if r := recover(); r != nil {
				select {
				case p.panics <- fmt.Errorf("panic in command: %v\n\n%s", r, debug.Stack()):
				default:
				}
			}
		}()
		p.send(cmd())
	}()
}

func (p *program) send(msg Msg) {
	if msg == nil {
		return
	}
	select {
	case p.msgs <- msg:
	case <-p.done:
	}
}

func (p *program) startTimer(t tickMsg) {
	p.timers.Add(1)
	go func() {
		defer p.timers.Done()
		tm := time.NewTimer(t.d)
		defer tm.Stop()
		select {
		case now := <-tm.C:
			p.exec(func() Msg { return t.fn(now) })
		case <-p.done:
		}
	}()
}
