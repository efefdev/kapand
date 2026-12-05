//go:build linux

package nflog

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const (
	testGroup = 42
	testPort  = 62201
)

// installLogRule skips the test when the kernel or privileges do not allow it.
func installLogRule(t *testing.T, port, group uint16) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root (CAP_NET_ADMIN) to install an nftables rule and bind NFLOG; run with KAPAND_DOCKER_FLAGS=--privileged")
	}
	c, err := nftables.New()
	if err != nil {
		t.Skipf("cannot open nftables netlink socket: %v", err)
	}
	table := &nftables.Table{Family: nftables.TableFamilyINet, Name: fmt.Sprintf("kapand_nflog_test_%d", os.Getpid())}
	c.AddTable(table)
	chain := c.AddChain(&nftables.Chain{
		Name:     "pre",
		Table:    table,
		Type:     nftables.ChainTypeFilter,
		Hooknum:  nftables.ChainHookPrerouting,
		Priority: nftables.ChainPriorityRaw,
	})
	dport := []byte{byte(port >> 8), byte(port)}
	c.AddRule(&nftables.Rule{
		Table: table,
		Chain: chain,
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyL4PROTO, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{unix.IPPROTO_UDP}},
			&expr.Payload{DestRegister: 1, Base: expr.PayloadBaseTransportHeader, Offset: 2, Len: 2},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: dport},
			&expr.Log{Key: 1 << unix.NFTA_LOG_GROUP, Group: group},
			&expr.Verdict{Kind: expr.VerdictDrop},
		},
	})
	if err := c.Flush(); err != nil {
		if errors.Is(err, unix.EPERM) || errors.Is(err, unix.ENOENT) || errors.Is(err, unix.EOPNOTSUPP) {
			t.Skipf("nftables unavailable in this environment: %v", err)
		}
		t.Fatalf("installing nftables rule: %v", err)
	}
	t.Cleanup(func() {
		c, err := nftables.New()
		if err != nil {
			t.Errorf("cleanup: %v", err)
			return
		}
		c.DelTable(table)
		if err := c.Flush(); err != nil {
			t.Errorf("cleanup: deleting table: %v", err)
		}
	})
}

type startedListener struct {
	got    chan Packet
	done   chan error
	cancel context.CancelFunc
}

func startListener(t *testing.T, opts Options) *startedListener {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	l := &startedListener{got: make(chan Packet, 64), done: make(chan error, 1), cancel: cancel}
	ready := make(chan struct{})
	opts.OnReady = func() { close(ready) }
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(testWriter{t}, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	go func() {
		l.done <- Listen(ctx, opts, func(p Packet) { l.got <- p })
	}()
	select {
	case <-ready:
	case err := <-l.done:
		cancel()
		if errors.Is(err, ErrPermission) || strings.Contains(fmt.Sprint(err), "no such file") {
			t.Skipf("NFLOG unavailable here: %v", err)
		}
		t.Fatalf("Listen failed before ready: %v", err)
	case <-time.After(5 * time.Second):
		cancel()
		t.Fatal("Listen never became ready")
	}
	t.Cleanup(cancel)
	return l
}

type testWriter struct{ t *testing.T }

func (w testWriter) Write(p []byte) (int, error) {
	w.t.Log(strings.TrimRight(string(p), "\n"))
	return len(p), nil
}

func (l *startedListener) expect(t *testing.T, want []byte) Packet {
	t.Helper()
	select {
	case p := <-l.got:
		if string(p.Payload) != string(want) {
			t.Fatalf("payload = %q, want %q", p.Payload, want)
		}
		return p
	case <-time.After(3 * time.Second):
		t.Fatalf("no datagram delivered for %q", want)
		return Packet{}
	}
}

func (l *startedListener) expectNone(t *testing.T) {
	t.Helper()
	select {
	case p := <-l.got:
		t.Fatalf("unexpected datagram: %+v", p)
	case <-time.After(300 * time.Millisecond):
	}
}

func send(t *testing.T, network, addr string, payload []byte) *net.UDPAddr {
	t.Helper()
	c, err := net.Dial(network, addr)
	if err != nil {
		return nil
	}
	defer c.Close()
	if _, err := c.Write(payload); err != nil {
		t.Fatalf("send: %v", err)
	}
	return c.LocalAddr().(*net.UDPAddr)
}

func TestListenIntegration(t *testing.T) {
	installLogRule(t, testPort, testGroup)
	var overruns int
	l := startListener(t, Options{Group: testGroup, MaxPayload: 64, OnError: func(error) { overruns++ }})

	t.Run("ipv4", func(t *testing.T) {
		payload := []byte("knock-v4-\x00\x01\x02")
		from := send(t, "udp4", fmt.Sprintf("127.0.0.1:%d", testPort), payload)
		p := l.expect(t, payload)
		if p.Src != netip.MustParseAddr("127.0.0.1") || p.Dst != netip.MustParseAddr("127.0.0.1") {
			t.Errorf("addrs = %v -> %v", p.Src, p.Dst)
		}
		if p.SrcPort != uint16(from.Port) || p.DstPort != testPort {
			t.Errorf("ports = %d -> %d, want %d -> %d", p.SrcPort, p.DstPort, from.Port, testPort)
		}
	})

	t.Run("ipv6", func(t *testing.T) {
		payload := []byte("knock-v6")
		from := send(t, "udp6", fmt.Sprintf("[::1]:%d", testPort), payload)
		if from == nil {
			t.Skip("IPv6 loopback not available")
		}
		p := l.expect(t, payload)
		if p.Src != netip.IPv6Loopback() || p.Dst != netip.IPv6Loopback() {
			t.Errorf("addrs = %v -> %v", p.Src, p.Dst)
		}
		if p.SrcPort != uint16(from.Port) || p.DstPort != testPort {
			t.Errorf("ports = %d -> %d", p.SrcPort, p.DstPort)
		}
	})

	t.Run("empty and exact-max payload", func(t *testing.T) {
		send(t, "udp4", fmt.Sprintf("127.0.0.1:%d", testPort), nil)
		l.expect(t, []byte{})
		max := make([]byte, 64)
		for i := range max {
			max[i] = byte(i)
		}
		send(t, "udp4", fmt.Sprintf("127.0.0.1:%d", testPort), max)
		l.expect(t, max)
	})

	t.Run("oversized skipped, next still delivered", func(t *testing.T) {
		send(t, "udp4", fmt.Sprintf("127.0.0.1:%d", testPort), make([]byte, 65))
		send(t, "udp4", fmt.Sprintf("127.0.0.1:%d", testPort), make([]byte, 900))
		l.expectNone(t)
		send(t, "udp4", fmt.Sprintf("127.0.0.1:%d", testPort), []byte("after"))
		l.expect(t, []byte("after"))
	})

	t.Run("burst", func(t *testing.T) {
		const n = 50
		for i := 0; i < n; i++ {
			send(t, "udp4", fmt.Sprintf("127.0.0.1:%d", testPort), []byte(fmt.Sprintf("burst-%02d", i)))
		}
		for i := 0; i < n; i++ {
			l.expect(t, []byte(fmt.Sprintf("burst-%02d", i)))
		}
	})

	t.Run("cancellation", func(t *testing.T) {
		start := time.Now()
		l.cancel()
		select {
		case err := <-l.done:
			if err != nil {
				t.Fatalf("Listen returned %v on cancellation, want nil", err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("Listen did not return after cancellation")
		}
		t.Logf("returned %v after cancel", time.Since(start))
	})
}

func TestListenRebindAfterCancel(t *testing.T) {
	installLogRule(t, testPort+1, testGroup+1)
	for i := 0; i < 2; i++ {
		l := startListener(t, Options{Group: testGroup + 1})
		payload := []byte(fmt.Sprintf("round-%d", i))
		send(t, "udp4", fmt.Sprintf("127.0.0.1:%d", testPort+1), payload)
		l.expect(t, payload)
		l.cancel()
		select {
		case err := <-l.done:
			if err != nil {
				t.Fatalf("round %d: %v", i, err)
			}
		case <-time.After(3 * time.Second):
			t.Fatalf("round %d: Listen did not return", i)
		}
	}
}

func TestListenInvalidMaxPayload(t *testing.T) {
	for _, n := range []int{-1, 70000} {
		if err := Listen(context.Background(), Options{MaxPayload: n}, func(Packet) {}); err == nil {
			t.Errorf("MaxPayload %d accepted", n)
		}
	}
}

func TestListenWithoutPrivilege(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root; the permission error cannot be provoked")
	}
	err := Listen(context.Background(), Options{Group: 1}, func(Packet) {})
	if !errors.Is(err, ErrPermission) {
		t.Fatalf("err = %v, want ErrPermission", err)
	}
}
