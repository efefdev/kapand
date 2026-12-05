package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime/debug"
	"sync"
	"syscall"
	"time"

	"github.com/efefdev/kapand/internal/events"
	"github.com/efefdev/kapand/internal/model"
)

const (
	defaultMaxLine        = 64 << 10
	defaultMaxConns       = 32
	defaultIdleTimeout    = 30 * time.Second
	defaultWriteTimeout   = 10 * time.Second
	defaultRequestTimeout = 15 * time.Second
	subscriberBuffer      = 256
)

var errLineTooLong = errors.New("request line too long")

// Server serves the control socket.
type Server struct {
	path    string
	backend Backend
	bus     *events.Bus
	log     *slog.Logger

	// Limits; fields rather than constants so tests can shrink them.
	maxLine        int
	maxConns       int
	maxSubscribers int
	idleTimeout    time.Duration
	writeTimeout   time.Duration
	requestTimeout time.Duration

	ready     chan struct{} // closed once the socket accepts connections
	readyOnce sync.Once

	mu    sync.Mutex
	conns map[net.Conn]struct{}
	subs  int // connections currently streaming events
}

// NewServer returns a server that will listen on path. bus may be nil, in which case "subscribe" answers with an error.
func NewServer(path string, backend Backend, bus *events.Bus, log *slog.Logger) *Server {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Server{
		path: path, backend: backend, bus: bus, log: log,
		maxLine: defaultMaxLine, maxConns: defaultMaxConns, maxSubscribers: defaultMaxConns / 2,
		idleTimeout: defaultIdleTimeout, writeTimeout: defaultWriteTimeout,
		requestTimeout: defaultRequestTimeout,
		ready:          make(chan struct{}),
		conns:          make(map[net.Conn]struct{}),
	}
}

// Ready is closed once the socket accepts connections.
func (s *Server) Ready() <-chan struct{} { return s.ready }

// Run listens and serves until ctx is done, then closes every client, removes the socket file and returns nil.
func (s *Server) Run(ctx context.Context) error {
	ln, err := s.listen()
	if err != nil {
		return err
	}
	// The path is unlinked explicitly: the listener was created under a temporary name, so its own unlink-on-close would hit the wrong path.
	ln.SetUnlinkOnClose(false)
	s.readyOnce.Do(func() { close(s.ready) })
	s.log.Info("control socket listening", "path", s.path)

	var wg sync.WaitGroup
	stop := context.AfterFunc(ctx, func() {
		ln.Close()
		s.closeAll()
	})
	defer func() {
		stop()
		ln.Close()
		s.closeAll()
		wg.Wait()
		if err := os.Remove(s.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
			s.log.Warn("removing control socket", "path", s.path, "err", err)
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) || errors.Is(err, syscall.ECONNABORTED) {
				// Transient (fd exhaustion, aborted handshake): back off instead of dying.
				s.log.Warn("accept failed, retrying", "err", err)
				select {
				case <-time.After(50 * time.Millisecond):
				case <-ctx.Done():
					return nil
				}
				continue
			}
			return fmt.Errorf("ipc accept: %w", err)
		}
		if !s.track(conn) {
			wg.Add(1)
			go func() {
				defer wg.Done()
				s.reject(conn)
			}()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer s.untrack(conn)
			s.serve(ctx, conn)
		}()
	}
}

// listen creates the socket with mode 0660 and never exposes it with wider permissions.
// It binds inside a private 0700 directory, chmods, then hard-links to the final name: umask is process-wide and would race,
// and link(2) fails if the name exists, so racing daemons cannot replace each other.
func (s *Server) listen() (*net.UnixListener, error) {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("ipc: creating %s: %w", dir, err)
	}
	if err := s.clearStale(); err != nil {
		return nil, err
	}
	tmpDir, err := os.MkdirTemp(dir, ".kapand-sock-")
	if err != nil {
		return nil, fmt.Errorf("ipc: %w", err)
	}
	defer os.RemoveAll(tmpDir)
	tmpPath := filepath.Join(tmpDir, "s")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: tmpPath, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("ipc: listen: %w", err)
	}
	ln.SetUnlinkOnClose(false)
	if err := os.Chmod(tmpPath, 0o660); err != nil {
		ln.Close()
		return nil, fmt.Errorf("ipc: chmod socket: %w", err)
	}
	if err := os.Link(tmpPath, s.path); err != nil {
		ln.Close()
		if errors.Is(err, fs.ErrExist) {
			return nil, fmt.Errorf("ipc: %s: kapand already running", s.path)
		}
		return nil, fmt.Errorf("ipc: publishing socket: %w", err)
	}
	return ln, nil
}

// clearStale removes a socket left by a crashed daemon; it refuses anything that is not a socket or still answers.
func (s *Server) clearStale() error {
	fi, err := os.Lstat(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("ipc: %w", err)
	}
	if fi.Mode().Type() != fs.ModeSocket {
		return fmt.Errorf("ipc: %s exists and is not a socket; refusing to remove it", s.path)
	}
	c, err := net.DialTimeout("unix", s.path, 2*time.Second)
	if err == nil {
		c.Close()
		return fmt.Errorf("ipc: %s: kapand already running", s.path)
	}
	if !errors.Is(err, syscall.ECONNREFUSED) && !errors.Is(err, fs.ErrNotExist) {
		// Permission errors or timeouts: we cannot tell the socket is dead.
		return fmt.Errorf("ipc: probing existing socket %s: %w", s.path, err)
	}
	if err := os.Remove(s.path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("ipc: removing stale socket: %w", err)
	}
	s.log.Info("removed stale control socket", "path", s.path)
	return nil
}

func (s *Server) track(conn net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.conns) >= s.maxConns {
		return false
	}
	s.conns[conn] = struct{}{}
	return true
}

func (s *Server) untrack(conn net.Conn) {
	conn.Close()
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()
}

func (s *Server) acquireSub() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.subs >= s.maxSubscribers {
		return false
	}
	s.subs++
	return true
}

func (s *Server) releaseSub() {
	s.mu.Lock()
	s.subs--
	s.mu.Unlock()
}

func (s *Server) closeAll() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for c := range s.conns {
		c.Close()
	}
}

func (s *Server) reject(conn net.Conn) {
	defer conn.Close()
	s.log.Warn("control connection limit reached", "max", s.maxConns)
	s.reply(conn, response{Error: "too many connections"})
}

func (s *Server) reply(conn net.Conn, r response) error {
	r.V = protocolVersion
	return s.writeLine(conn, r)
}

func (s *Server) writeLine(conn net.Conn, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	conn.SetWriteDeadline(time.Now().Add(s.writeTimeout))
	_, err = conn.Write(b)
	return err
}

func (s *Server) serve(ctx context.Context, conn net.Conn) {
	br := bufio.NewReaderSize(conn, 4096)
	for {
		conn.SetReadDeadline(time.Now().Add(s.idleTimeout))
		line, err := readLine(br, s.maxLine)
		if err != nil {
			if errors.Is(err, errLineTooLong) {
				s.reply(conn, response{Error: fmt.Sprintf("request exceeds %d bytes", s.maxLine)})
				s.drain(conn)
			}
			return
		}
		var req request
		if err := json.Unmarshal(line, &req); err != nil {
			if s.reply(conn, response{Error: "malformed request: " + err.Error()}) != nil {
				return
			}
			continue
		}
		if req.Op == opSubscribe {
			if !s.acquireSub() {
				if s.reply(conn, response{Error: "too many subscribers"}) != nil {
					return
				}
				continue
			}
			defer s.releaseSub()
			s.stream(ctx, conn, br)
			return
		}
		if s.reply(conn, s.handle(ctx, req)) != nil {
			return
		}
	}
}

// drain lets a client that sent an oversized line read our error; closing with unread input would reset the connection and could discard it.
func (s *Server) drain(conn net.Conn) {
	if uc, ok := conn.(*net.UnixConn); ok {
		uc.CloseWrite()
	}
	conn.SetReadDeadline(time.Now().Add(time.Second))
	io.Copy(io.Discard, io.LimitReader(conn, 1<<20))
}

func (s *Server) handle(ctx context.Context, req request) response {
	var (
		st  model.Status
		err error
	)
	switch req.Op {
	case opHello:
		return response{OK: true}
	case opStatus:
		err = s.call(ctx, req.Op, func(ctx context.Context) (e error) {
			st, e = s.backend.Status(ctx)
			return e
		})
		if err == nil {
			return response{OK: true, Status: &st}
		}
	case opRevoke:
		addr, perr := netip.ParseAddr(req.Addr)
		if perr != nil {
			return response{Error: fmt.Sprintf("invalid addr %q", req.Addr)}
		}
		// A grant is never keyed on a zone, and ParseAddr accepts arbitrary bytes in one; that text would reach
		// other operators' terminals through the GrantRevoked event.
		if addr.Zone() != "" || addr.IsUnspecified() {
			return response{Error: "invalid addr: zones and unspecified addresses are not allowed"}
		}
		port, perr := model.ParsePortSpec(req.Port)
		if perr != nil {
			return response{Error: perr.Error()}
		}
		err = s.call(ctx, req.Op, func(ctx context.Context) error { return s.backend.Revoke(ctx, addr, port) })
	case opReload:
		err = s.call(ctx, req.Op, s.backend.Reload)
	default:
		return response{Error: fmt.Sprintf("unknown op %q", req.Op)}
	}
	if err != nil {
		return response{Error: err.Error()}
	}
	return response{OK: true}
}

// call runs one backend operation with a timeout; a backend panic becomes an error and a log line, not a crash.
func (s *Server) call(ctx context.Context, op string, f func(context.Context) error) (err error) {
	ctx, cancel := context.WithTimeout(ctx, s.requestTimeout)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("backend panic", "op", op, "panic", r, "stack", string(debug.Stack()))
			err = errors.New("internal error")
		}
	}()
	return f(ctx)
}

func (s *Server) stream(ctx context.Context, conn net.Conn, br *bufio.Reader) {
	if s.bus == nil {
		s.reply(conn, response{Error: "event stream unavailable"})
		return
	}
	// Subscribe before acknowledging so no event after the ack can be missed.
	sub := s.bus.Subscribe(subscriberBuffer)
	defer sub.Close()
	if s.reply(conn, response{OK: true}) != nil {
		return
	}
	// The client sends nothing more; reading only serves to notice it closing.
	conn.SetReadDeadline(time.Time{})
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		io.Copy(io.Discard, br)
	}()
	defer func() {
		conn.Close()
		<-gone
	}()
	type msg struct {
		Event events.Event `json:"event"`
	}
	for {
		select {
		case ev, ok := <-sub.C:
			if !ok {
				return
			}
			if err := s.writeLine(conn, msg{Event: ev}); err != nil {
				s.log.Debug("dropping event subscriber", "err", err)
				return
			}
		case <-gone:
			return
		case <-ctx.Done():
			return
		}
	}
}

// readLine reads one line of at most max bytes without buffering unbounded input.
func readLine(br *bufio.Reader, max int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		buf = append(buf, chunk...)
		switch {
		case err == nil:
			line := buf[:len(buf)-1]
			if len(line) > 0 && line[len(line)-1] == '\r' {
				line = line[:len(line)-1]
			}
			if len(line) > max {
				return nil, errLineTooLong
			}
			return line, nil
		case errors.Is(err, bufio.ErrBufferFull):
			if len(buf) > max {
				return nil, errLineTooLong
			}
		default:
			return nil, err
		}
	}
}
