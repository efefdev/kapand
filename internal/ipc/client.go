package ipc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/efefdev/kapand/internal/events"
	"github.com/efefdev/kapand/internal/model"
)

var errClosed = errors.New("ipc: client closed")

// Client talks to a Server. Calls are serialised; it is safe for concurrent use.
type Client struct {
	path string

	mu     sync.Mutex
	conn   net.Conn
	dec    *json.Decoder
	closed bool
}

// Dial connects to the control socket. Failures wrap ErrNotRunning or ErrPermission where applicable.
func Dial(ctx context.Context, path string) (*Client, error) {
	c := &Client{path: path}
	if err := c.connect(ctx); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Client) connect(ctx context.Context) error {
	conn, err := dialSocket(ctx, c.path)
	if err != nil {
		return err
	}
	c.conn = conn
	c.dec = json.NewDecoder(bufio.NewReader(conn))
	return nil
}

func dialSocket(ctx context.Context, path string) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		return nil, translateError(path, err)
	}
	return conn, nil
}

func translateError(path string, err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED):
		return fmt.Errorf("%w (socket %s)", ErrNotRunning, path)
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("%w (socket %s)", ErrPermission, path)
	}
	return err
}

func (c *Client) roundTrip(ctx context.Context, req request) (*response, error) {
	if c.closed {
		return nil, errClosed
	}
	// A write failure on a kept-open connection means the daemon never saw the request, so one retry is safe for every op.
	for attempt := 0; ; attempt++ {
		reused := c.conn != nil
		if !reused {
			if err := c.connect(ctx); err != nil {
				return nil, err
			}
		}
		resp, wrote, err := c.exchange(ctx, c.conn, req)
		if err == nil {
			return resp, nil
		}
		c.drop()
		if !wrote && reused && attempt == 0 && ctx.Err() == nil {
			continue
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			// The conn deadline may fire slightly before ctx reports it.
			if _, ok := ctx.Deadline(); ok {
				return nil, context.DeadlineExceeded
			}
		}
		return nil, translateError(c.path, err)
	}
}

func (c *Client) exchange(ctx context.Context, conn net.Conn, req request) (resp *response, wrote bool, err error) {
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	} else {
		conn.SetDeadline(time.Time{})
	}
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	defer func() {
		if !stop() && err == nil {
			// The cancel hook ran after we finished; its deadline would poison the next call, so use a fresh connection.
			c.drop()
		}
	}()
	b, err := json.Marshal(req)
	if err != nil {
		return nil, false, err
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return nil, false, err
	}
	var r response
	if err := c.dec.Decode(&r); err != nil {
		return nil, true, err
	}
	return &r, true, nil
}

func (c *Client) drop() {
	if c.conn != nil {
		c.conn.Close()
	}
	c.conn, c.dec = nil, nil
}

func (c *Client) do(ctx context.Context, req request) (*response, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	resp, err := c.roundTrip(ctx, req)
	if err != nil {
		return nil, err
	}
	if !resp.OK {
		return nil, errors.New(resp.Error)
	}
	return resp, nil
}

// Status fetches the daemon's current status.
func (c *Client) Status(ctx context.Context) (model.Status, error) {
	resp, err := c.do(ctx, request{Op: opStatus})
	if err != nil {
		return model.Status{}, err
	}
	if resp.Status == nil {
		return model.Status{}, errors.New("ipc: status response without status")
	}
	return *resp.Status, nil
}

// Revoke removes the grant for addr on port.
func (c *Client) Revoke(ctx context.Context, addr netip.Addr, port model.PortSpec) error {
	_, err := c.do(ctx, request{Op: opRevoke, Addr: addr.String(), Port: port.String()})
	return err
}

// Reload asks the daemon to re-read its configuration.
func (c *Client) Reload(ctx context.Context) error {
	_, err := c.do(ctx, request{Op: opReload})
	return err
}

// Events opens a dedicated connection and streams daemon events until ctx is cancelled or the daemon goes away.
func (c *Client) Events(ctx context.Context) (<-chan events.Event, error) {
	c.mu.Lock()
	closed := c.closed
	c.mu.Unlock()
	if closed {
		return nil, errClosed
	}
	conn, err := dialSocket(ctx, c.path)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	dec := json.NewDecoder(bufio.NewReader(conn))
	fail := func(err error) (<-chan events.Event, error) {
		stop()
		conn.Close()
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, translateError(c.path, err)
	}
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	b, _ := json.Marshal(request{Op: opSubscribe})
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return fail(err)
	}
	var ack response
	if err := dec.Decode(&ack); err != nil {
		return fail(err)
	}
	if !ack.OK {
		stop()
		conn.Close()
		return nil, errors.New(ack.Error)
	}
	conn.SetDeadline(time.Time{})

	out := make(chan events.Event, 64)
	go func() {
		defer close(out)
		defer stop()
		defer conn.Close()
		for {
			var msg struct {
				Event *events.Event `json:"event"`
			}
			if err := dec.Decode(&msg); err != nil {
				return
			}
			if msg.Event == nil {
				continue
			}
			select {
			case out <- *msg.Event:
			case <-ctx.Done():
				return
			}
		}
	}()
	return out, nil
}

// Close closes the request connection. Event streams end with their context.
func (c *Client) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.closed = true
	if c.conn == nil {
		return nil
	}
	err := c.conn.Close()
	c.conn, c.dec = nil, nil
	return err
}
