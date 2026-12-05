package tarpit

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// listenControl sets minimal buffers before bind; accepted sockets inherit them on Linux, so they apply from the first handshake segment.
func listenControl(network, _ string, c syscall.RawConn) error {
	var serr error
	err := c.Control(func(fd uintptr) {
		f := int(fd)
		if network == "tcp6" {
			// Dual-stack: one socket serves IPv4 (as v4-mapped) and IPv6.
			serr = unix.SetsockoptInt(f, unix.IPPROTO_IPV6, unix.IPV6_V6ONLY, 0)
		}
		// The kernel clamps these to its minimum; failure only costs memory, so it is ignored.
		_ = unix.SetsockoptInt(f, unix.SOL_SOCKET, unix.SO_RCVBUF, 1)
		_ = unix.SetsockoptInt(f, unix.SOL_SOCKET, unix.SO_SNDBUF, 1)
	})
	if err != nil {
		return err
	}
	return serr
}

type writeResult uint8

const (
	writeOK      writeResult = iota // some or all bytes were queued
	writeBlocked                    // peer's window is full; keep holding
	writeDead                       // connection is gone
)

// rawWrite does one non-blocking write bypassing the netpoller: the callback returns true at once, so the scheduler never parks on a peer.
func rawWrite(rc syscall.RawConn, p []byte) (int, writeResult) {
	var n int
	var werr error
	if err := rc.Write(func(fd uintptr) bool {
		for {
			n, werr = unix.Write(int(fd), p)
			if !errors.Is(werr, unix.EINTR) {
				break
			}
		}
		return true
	}); err != nil {
		return 0, writeDead // the descriptor is already closed
	}
	switch {
	case werr == nil:
		return n, writeOK
	case errors.Is(werr, unix.EAGAIN), errors.Is(werr, unix.ENOBUFS), errors.Is(werr, unix.ENOMEM):
		return 0, writeBlocked
	default:
		return 0, writeDead
	}
}

// peerGone reports whether the peer closed or reset, without consuming data.
// It peeks (MSG_PEEK|MSG_DONTWAIT) because after a FIN the first write still succeeds, so write errors alone notice the death an interval late.
func peerGone(rc syscall.RawConn, scratch []byte) bool {
	var n int
	var rerr error
	if err := rc.Read(func(fd uintptr) bool {
		for {
			n, _, rerr = unix.Recvfrom(int(fd), scratch[:1], unix.MSG_PEEK|unix.MSG_DONTWAIT)
			if !errors.Is(rerr, unix.EINTR) {
				break
			}
		}
		return true
	}); err != nil {
		return true
	}
	switch {
	case rerr == nil:
		return n == 0 // 0 bytes without error is end-of-stream
	case errors.Is(rerr, unix.EAGAIN):
		return false
	default:
		return true
	}
}
