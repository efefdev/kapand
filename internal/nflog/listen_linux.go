//go:build linux

package nflog

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"strings"
	"sync"
	"syscall"
	"time"

	gonflog "github.com/florianl/go-nflog/v2"
)

const (
	// Largest IP header plus the UDP header.
	maxHeaders = 60 + udpHeader
	// A large receive buffer absorbs knock floods instead of failing with ENOBUFS.
	readBuffer = 4 << 20
	// Overrun log lines are throttled; every overrun still reaches OnError.
	overrunLogInterval = 10 * time.Second
)

// Listen binds NFLOG group opts.Group and calls handle for each well-formed UDP datagram until ctx is
// cancelled. It returns nil on cancellation, or an error if the group cannot be bound or the socket dies.
// handle is called sequentially from one goroutine; Packet.Payload is a private copy.
//
// Malformed, oversized or non-UDP copies are dropped silently, as anyone can reach the knock port.
func Listen(ctx context.Context, opts Options, handle func(Packet)) error {
	maxPayload, err := opts.maxPayload()
	if err != nil {
		return err
	}
	log := opts.logger()

	nf, err := gonflog.Open(&gonflog.Config{
		Group:    opts.Group,
		Copymode: gonflog.CopyPacket,
		Bufsize:  uint32(maxHeaders + maxPayload),
		// Deliver each packet immediately instead of batching.
		QThresh: 1,
	})
	if err != nil {
		return wrapBindError(opts.Group, err)
	}
	// Closing the socket also releases the group binding if go-nflog's own unbind loses the race.
	defer nf.Close()

	// Best effort: the kernel clamps to rmem_max without CAP_NET_ADMIN.
	_ = nf.Con.SetReadBuffer(readBuffer)

	// fatal is written at most once, by the error func, before it stops the receive loop.
	fatal := make(chan error, 1)
	var (
		mu         sync.Mutex
		lastLogged time.Time
		suppressed int
	)

	hook := func(a gonflog.Attribute) int {
		if a.Payload == nil {
			return 0
		}
		pkt, err := parseDatagram(*a.Payload)
		if err != nil {
			log.Debug("dropping unparseable knock copy", "err", err)
			return 0
		}
		if len(pkt.Payload) > maxPayload {
			log.Debug("dropping oversized knock", "payload_len", len(pkt.Payload))
			return 0
		}
		// The payload aliases go-nflog's buffer; copy it.
		pkt.Payload = bytes.Clone(pkt.Payload)
		handle(pkt)
		return 0
	}

	errFn := func(err error) int {
		if ctx.Err() != nil {
			// Cancellation sets a past read deadline to interrupt Receive; the timeout is the expected wake-up.
			return 1
		}
		if errors.Is(err, syscall.ENOBUFS) {
			if opts.OnError != nil {
				opts.OnError(err)
			}
			mu.Lock()
			suppressed++
			if now := time.Now(); now.Sub(lastLogged) >= overrunLogInterval {
				log.Warn("nflog receive buffer overrun, knocks were lost",
					"overruns_since_last_log", suppressed)
				lastLogged, suppressed = now, 0
			}
			mu.Unlock()
			return 0
		}
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return 0 // stray deadline expiry while still running
		}
		fatal <- err
		return 1
	}

	if err := nf.RegisterWithErrorFunc(ctx, hook, errFn); err != nil {
		return wrapBindError(opts.Group, err)
	}
	if opts.OnReady != nil {
		opts.OnReady()
	}

	// RegisterWithErrorFunc returns once the group is bound and runs the receive loop in its own goroutine;
	// the deferred Close waits for go-nflog's helper goroutines.
	select {
	case <-ctx.Done():
		return nil
	case err := <-fatal:
		return fmt.Errorf("nflog: receive failed: %w", err)
	}
}

// wrapBindError makes go-nflog's %v-formatted errors, which lose the errno, actionable.
func wrapBindError(group uint16, err error) error {
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) ||
		strings.Contains(err.Error(), syscall.EPERM.Error()) {
		return fmt.Errorf("binding NFLOG group %d: %w (%v)", group, ErrPermission, err)
	}
	if strings.Contains(err.Error(), syscall.ENOENT.Error()) ||
		strings.Contains(err.Error(), syscall.EPROTONOSUPPORT.Error()) {
		return fmt.Errorf("binding NFLOG group %d: %w (is the nfnetlink_log kernel module available?)", group, err)
	}
	return fmt.Errorf("binding NFLOG group %d: %w", group, err)
}
