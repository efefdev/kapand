//go:build unix

package loop

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"

	"github.com/charmbracelet/x/term"
	"golang.org/x/sys/unix"
)

// Run shows m on the terminal attached to stdin and stdout until it quits, ctx is cancelled or a
// termination signal arrives. The terminal is restored on every exit path, including a panic in
// Update or View, which is re-raised afterwards.
func Run(ctx context.Context, m Model) error {
	for _, f := range []*os.File{os.Stdin, os.Stdout} {
		if !term.IsTerminal(f.Fd()) {
			return fmt.Errorf("%s: %w", f.Name(), ErrNotTerminal)
		}
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGWINCH, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigs)
	return newProgram(&tty{in: os.Stdin, out: os.Stdout}, sigs).run(ctx, m)
}

var resizeSignal os.Signal = syscall.SIGWINCH

type tty struct {
	in, out *os.File
	state   *term.State
}

func (t *tty) Write(b []byte) (int, error) { return t.out.Write(b) }

func (t *tty) makeRaw() error {
	s, err := term.MakeRaw(t.in.Fd())
	if err != nil {
		return err
	}
	t.state = s
	return nil
}

func (t *tty) restore() error {
	if t.state == nil {
		return nil
	}
	return term.Restore(t.in.Fd(), t.state)
}

func (t *tty) size() (int, int, error) { return term.GetSize(t.out.Fd()) }

// startInput waits in select(2) on stdin and a wake-up pipe, so stop returns without consuming
// input that belongs to the shell after exit.
func (t *tty) startInput(out chan<- []byte, errc chan<- error) (func(), error) {
	var pfd [2]int
	if err := unix.Pipe(pfd[:]); err != nil {
		return nil, err
	}
	fd, wake := int(t.in.Fd()), pfd[0]
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		fail := func(err error) {
			select {
			case errc <- err:
			case <-quit:
			}
		}
		buf := make([]byte, 1024)
		for {
			var set unix.FdSet
			set.Set(fd)
			set.Set(wake)
			if _, err := unix.Select(max(fd, wake)+1, &set, nil, nil, nil); err != nil {
				if errors.Is(err, unix.EINTR) {
					continue
				}
				fail(err)
				return
			}
			if set.IsSet(wake) {
				return
			}
			if !set.IsSet(fd) {
				continue
			}
			n, err := unix.Read(fd, buf)
			if n > 0 {
				select {
				case out <- append([]byte(nil), buf[:n]...):
				case <-quit:
					return
				}
				continue
			}
			if errors.Is(err, unix.EINTR) || errors.Is(err, unix.EAGAIN) {
				continue
			}
			if err == nil {
				err = io.EOF
			}
			fail(err)
			return
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(quit)
			_, _ = unix.Write(pfd[1], []byte{0})
			<-done
			unix.Close(pfd[0])
			unix.Close(pfd[1])
		})
	}, nil
}
