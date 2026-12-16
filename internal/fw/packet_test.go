//go:build linux

// Packet-level test through a veth pair into a second namespace. Needs root and iproute2; run with:
//
//	docker run --rm --privileged -v "$PWD":/src -v kapand-gomod:/go/pkg/mod \
//	  -v kapand-gocache:/root/.cache/go-build -w /src golang:1.26 sh -c \
//	  'apt-get update -qq && apt-get install -y -qq iproute2 nftables >/dev/null && go test ./internal/fw/ -run Packet -v'

package fw

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/mdlayher/netlink"
	"golang.org/x/sys/unix"

	"github.com/efefdev/kapand/internal/model"
)

const (
	pktTable     = "kapandpkt"
	portProtTCP  = 2222
	portOpenTCP  = 8080
	portProtUDP  = 5000
	portOpenUDP  = 5001
	portClosed   = 9999
	portKnock    = 62201
	probeTimeout = time.Second
)

var (
	hostV4    = netip.MustParseAddr("10.99.0.1")
	peerV4    = netip.MustParseAddr("10.99.0.2")
	staticV4  = netip.MustParseAddr("10.99.0.3")
	otherV4   = netip.MustParseAddr("10.99.0.4")
	hostTrust = netip.MustParseAddr("10.98.0.1")
	peerTrust = netip.MustParseAddr("10.98.0.2")
	hostV6    = netip.MustParseAddr("fd99::1")
	peerV6    = netip.MustParseAddr("fd99::2")
	staticV6  = netip.MustParseAddr("fd99::3")

	protTCP = model.PortSpec{Proto: model.TCP, Port: portProtTCP}
	protUDP = model.PortSpec{Proto: model.UDP, Port: portProtUDP}
)

type peerNS struct {
	name string
	fd   int
}

func (p *peerNS) do(fn func() error) error {
	errc := make(chan error, 1)
	go func() {
		runtime.LockOSThread()
		orig, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err != nil {
			runtime.UnlockOSThread()
			errc <- err
			return
		}
		defer unix.Close(orig)
		if err := unix.Setns(p.fd, unix.CLONE_NEWNET); err != nil {
			runtime.UnlockOSThread()
			errc <- fmt.Errorf("setns peer: %w", err)
			return
		}
		ferr := fn()
		if err := unix.Setns(orig, unix.CLONE_NEWNET); err != nil {
			// Leave the thread locked: the runtime then discards it instead of reusing it in the wrong netns.
			errc <- fmt.Errorf("setns back: %w", err)
			return
		}
		runtime.UnlockOSThread()
		errc <- ferr
	}()
	return <-errc
}

func ipCmd(t *testing.T, args ...string) {
	t.Helper()
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %s: %v\n%s", strings.Join(args, " "), err, out)
	}
}

func setupPeer(t *testing.T) (*peerNS, bool) {
	t.Helper()
	name := fmt.Sprintf("kapandpeer%d", os.Getpid())
	ipCmd(t, "netns", "add", name)
	t.Cleanup(func() {
		_ = exec.Command("ip", "link", "del", "kv0").Run()
		_ = exec.Command("ip", "link", "del", "kt0").Run()
		_ = exec.Command("ip", "netns", "del", name).Run()
	})
	fd, err := unix.Open("/run/netns/"+name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	p := &peerNS{name: name, fd: fd}

	ipCmd(t, "link", "add", "kv0", "type", "veth", "peer", "name", "kv1", "netns", name)
	ipCmd(t, "link", "add", "kt0", "type", "veth", "peer", "name", "kt1", "netns", name)
	ipCmd(t, "addr", "add", "10.99.0.1/24", "brd", "+", "dev", "kv0")
	ipCmd(t, "addr", "add", "10.98.0.1/24", "dev", "kt0")
	for _, a := range []string{"10.99.0.2/24", "10.99.0.3/24", "10.99.0.4/24"} {
		ipCmd(t, "-n", name, "addr", "add", a, "brd", "+", "dev", "kv1")
	}
	ipCmd(t, "-n", name, "addr", "add", "10.98.0.2/24", "dev", "kt1")

	enable := func(iface string) error {
		for _, f := range []string{"all", iface} {
			if err := os.WriteFile("/proc/sys/net/ipv6/conf/"+f+"/disable_ipv6", []byte("0"), 0); err != nil {
				return err
			}
		}
		return nil
	}
	v6 := enable("kv0") == nil && p.do(func() error { return enable("kv1") }) == nil
	if v6 {
		v6 = exec.Command("ip", "-6", "addr", "add", "fd99::1/64", "dev", "kv0", "nodad").Run() == nil &&
			exec.Command("ip", "-n", name, "-6", "addr", "add", "fd99::2/64", "dev", "kv1", "nodad").Run() == nil &&
			exec.Command("ip", "-n", name, "-6", "addr", "add", "fd99::3/64", "dev", "kv1", "nodad").Run() == nil
	}

	ipCmd(t, "link", "set", "kv0", "up")
	ipCmd(t, "link", "set", "kt0", "up")
	ipCmd(t, "-n", name, "link", "set", "lo", "up")
	ipCmd(t, "-n", name, "link", "set", "kv1", "up")
	ipCmd(t, "-n", name, "link", "set", "kt1", "up")
	ipCmd(t, "-n", name, "route", "add", "224.0.0.0/4", "dev", "kv1")
	return p, v6
}

func startServers(t *testing.T) {
	t.Helper()
	for _, port := range []int{portProtTCP, portOpenTCP} {
		l, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				go func() { defer c.Close(); _, _ = io.Copy(c, c) }()
			}
		}()
	}
	for _, port := range []int{portProtUDP, portOpenUDP} {
		pc, err := net.ListenPacket("udp", fmt.Sprintf(":%d", port))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { pc.Close() })
		go func() {
			buf := make([]byte, 65536)
			for {
				n, from, err := pc.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = pc.WriteTo(buf[:n], from)
			}
		}()
	}
}

type outcome string

const (
	open    outcome = "open"
	refused outcome = "refused"
	silent  outcome = "silent"
)

func (p *peerNS) dialTCP(t *testing.T, src, dst netip.Addr, port uint16) (outcome, net.Conn) {
	t.Helper()
	var conn net.Conn
	err := p.do(func() error {
		d := net.Dialer{Timeout: probeTimeout, LocalAddr: &net.TCPAddr{IP: src.AsSlice()}}
		c, err := d.Dial("tcp", netip.AddrPortFrom(dst, port).String())
		conn = c
		return err
	})
	switch {
	case err == nil:
		if !echoes(conn) {
			conn.Close()
			t.Fatalf("tcp %v -> %v:%d connected but did not echo", src, dst, port)
		}
		return open, conn
	case errors.Is(err, unix.ECONNREFUSED):
		return refused, nil
	case isTimeout(err):
		return silent, nil
	}
	t.Fatalf("tcp %v -> %v:%d: %v", src, dst, port, err)
	return "", nil
}

func echoes(c net.Conn) bool {
	_ = c.SetDeadline(time.Now().Add(probeTimeout))
	defer func() { _ = c.SetDeadline(time.Time{}) }()
	if _, err := c.Write([]byte("kapand")); err != nil {
		return false
	}
	buf := make([]byte, 6)
	_, err := io.ReadFull(c, buf)
	return err == nil && string(buf) == "kapand"
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (p *peerNS) sendUDP(t *testing.T, src, dst netip.Addr, port uint16, size int) outcome {
	t.Helper()
	var conn *net.UDPConn
	err := p.do(func() error {
		c, err := net.DialUDP("udp", &net.UDPAddr{IP: src.AsSlice()}, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, port)))
		conn = c
		return err
	})
	if err != nil {
		t.Fatalf("udp socket: %v", err)
	}
	defer conn.Close()
	msg := make([]byte, size)
	copy(msg, "kapand")
	if _, err := conn.Write(msg); err != nil {
		t.Fatalf("udp write: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(probeTimeout))
	buf := make([]byte, 65536)
	n, err := conn.Read(buf)
	switch {
	case err == nil && n == size:
		return open
	case err == nil:
		t.Fatalf("udp %v -> %v:%d: echoed %d of %d bytes", src, dst, port, n, size)
	case errors.Is(err, unix.ECONNREFUSED):
		return refused
	case isTimeout(err):
		return silent
	}
	t.Fatalf("udp %v -> %v:%d: %v", src, dst, port, err)
	return ""
}

// countBySource counts logged datagrams by their IP source address.
func countBySource(pkts [][]byte) map[netip.Addr]int {
	out := map[netip.Addr]int{}
	for _, b := range pkts {
		switch {
		case len(b) >= 20 && b[0]>>4 == 4:
			out[netip.AddrFrom4([4]byte(b[12:16]))]++
		case len(b) >= 40 && b[0]>>4 == 6:
			out[netip.AddrFrom16([16]byte(b[8:24]))]++
		}
	}
	return out
}

// floodUDP sends n small datagrams from src without waiting for replies.
func (p *peerNS) floodUDP(t *testing.T, src, dst netip.Addr, port uint16, n int) {
	t.Helper()
	var c *net.UDPConn
	if err := p.do(func() error {
		var err error
		c, err = net.DialUDP("udp", &net.UDPAddr{IP: src.AsSlice()}, net.UDPAddrFromAddrPort(netip.AddrPortFrom(dst, port)))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	for range n {
		_, _ = c.Write([]byte("kapand flood"))
	}
}

func checksum(b []byte) uint16 {
	var s uint32
	for i := 0; i+1 < len(b); i += 2 {
		s += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		s += uint32(b[len(b)-1]) << 8
	}
	for s > 0xffff {
		s = s>>16 + s&0xffff
	}
	return ^uint16(s)
}

func (p *peerNS) ping(t *testing.T, src, dst netip.Addr) bool {
	t.Helper()
	network, reqType, replyType := "ip4:icmp", byte(8), byte(0)
	if dst.Is6() {
		network, reqType, replyType = "ip6:ipv6-icmp", 128, 129
	}
	var pc net.PacketConn
	err := p.do(func() error {
		c, err := net.ListenPacket(network, src.String())
		pc = c
		return err
	})
	if err != nil {
		t.Fatalf("raw socket: %v", err)
	}
	defer pc.Close()
	const id, seq = 0x6b61, 1
	msg := []byte{reqType, 0, 0, 0, id >> 8, id & 0xff, 0, seq, 'k', 'a', 'p', 'a', 'n', 'd'}
	if dst.Is4() {
		cs := checksum(msg)
		msg[2], msg[3] = byte(cs>>8), byte(cs)
	}
	if _, err := pc.WriteTo(msg, &net.IPAddr{IP: dst.AsSlice()}); err != nil {
		t.Fatalf("ping write: %v", err)
	}
	deadline := time.Now().Add(probeTimeout)
	buf := make([]byte, 1500)
	for {
		_ = pc.SetReadDeadline(deadline)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			return false
		}
		if n >= 8 && buf[0] == replyType && buf[4] == id>>8 && buf[5] == id&0xff {
			return true
		}
	}
}

const (
	nfulnlMsgPacket   = 0
	nfulnlMsgConfig   = 1
	nfulaCfgCmd       = 1
	nfulaCfgMode      = 2
	nfulnlCfgCmdBind  = 1
	nfulnlCopyPacket  = 2
	nfulaPayload      = 9
	nflogTestDeadline = 2 * time.Second
)

type nflogListener struct {
	conn *netlink.Conn
}

func listenNFLOG(t *testing.T, group uint16) *nflogListener {
	t.Helper()
	c, err := netlink.Dial(unix.NETLINK_NETFILTER, nil)
	if err != nil {
		t.Fatalf("nflog dial: %v", err)
	}
	t.Cleanup(func() { c.Close() })
	cfg := func(attr uint16, data []byte) {
		ae := netlink.NewAttributeEncoder()
		ae.Bytes(attr, data)
		b, err := ae.Encode()
		if err != nil {
			t.Fatal(err)
		}
		hdr := []byte{unix.AF_UNSPEC, 0, byte(group >> 8), byte(group)}
		_, err = c.Execute(netlink.Message{
			Header: netlink.Header{Type: netlink.HeaderType(unix.NFNL_SUBSYS_ULOG<<8 | nfulnlMsgConfig), Flags: netlink.Request | netlink.Acknowledge},
			Data:   append(hdr, b...),
		})
		if err != nil {
			t.Fatalf("nflog config attr %d: %v", attr, err)
		}
	}
	cfg(nfulaCfgCmd, []byte{nfulnlCfgCmdBind})
	mode := binary.BigEndian.AppendUint32(nil, 0xffff)
	cfg(nfulaCfgMode, append(mode, nfulnlCopyPacket, 0))
	return &nflogListener{conn: c}
}

func (l *nflogListener) collect(t *testing.T) [][]byte {
	t.Helper()
	var out [][]byte
	for {
		_ = l.conn.SetReadDeadline(time.Now().Add(nflogTestDeadline))
		msgs, err := l.conn.Receive()
		if err != nil {
			if isTimeout(err) {
				return out
			}
			t.Fatalf("nflog receive: %v", err)
		}
		for _, m := range msgs {
			if m.Header.Type != netlink.HeaderType(unix.NFNL_SUBSYS_ULOG<<8|nfulnlMsgPacket) || len(m.Data) < 4 {
				continue
			}
			ad, err := netlink.NewAttributeDecoder(m.Data[4:])
			if err != nil {
				t.Fatal(err)
			}
			for ad.Next() {
				if ad.Type() == nfulaPayload {
					out = append(out, ad.Bytes())
				}
			}
		}
	}
}

func expect(t *testing.T, what string, got, want outcome) {
	t.Helper()
	if got != want {
		t.Errorf("%s: %s, want %s", what, got, want)
	} else {
		t.Logf("ok  %s: %s", what, got)
	}
}

func TestPacketPath(t *testing.T) {
	requireNFT(t)
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs the `ip` tool (iproute2); see the docker command at the top of packet_test.go")
	}
	p, v6 := setupPeer(t)
	startServers(t)

	ready := time.Now().Add(5 * time.Second)
	for {
		if o, c := p.dialTCP(t, peerV4, hostV4, portOpenTCP); o == open {
			c.Close()
			break
		}
		if time.Now().After(ready) {
			t.Fatal("veth link never came up")
		}
		time.Sleep(100 * time.Millisecond)
	}
	if o, c := p.dialTCP(t, peerV4, hostV4, portProtTCP); o != open {
		t.Fatalf("protected port unreachable before Apply: %s", o)
	} else {
		c.Close()
	}

	spec := Spec{
		Table:             pktTable,
		SPAPort:           portKnock,
		NFLogGroup:        42,
		RateLimit:         20,
		RateLimitPerSrc:   5,
		Protected:         []model.PortSpec{protTCP, protUDP},
		TrustedInterfaces: []string{"kt0"},
		StaticAllow:       []netip.Prefix{netip.PrefixFrom(staticV4, 32), netip.PrefixFrom(staticV6, 128)},
	}
	f, err := New(spec, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = RemoveTable(pktTable) })
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}
	logNFT(t, pktTable)

	t.Run("ipv4", func(t *testing.T) {
		o, _ := p.dialTCP(t, peerV4, hostV4, portProtTCP)
		expect(t, "protected tcp before grant", o, silent)
		if d, err := f.Dropped(); err != nil || d == 0 {
			t.Errorf("Dropped = %d, %v after a dropped SYN", d, err)
		}
		o, c := p.dialTCP(t, peerV4, hostV4, portOpenTCP)
		expect(t, "unprotected tcp", o, open)
		if c != nil {
			c.Close()
		}
		o, c = p.dialTCP(t, staticV4, hostV4, portProtTCP)
		expect(t, "protected tcp from static-allow source", o, open)
		if c != nil {
			c.Close()
		}
		o, c = p.dialTCP(t, peerTrust, hostTrust, portProtTCP)
		expect(t, "protected tcp via trusted interface", o, open)
		if c != nil {
			c.Close()
		}
		if !p.ping(t, peerV4, hostV4) {
			t.Error("ping: no reply")
		} else {
			t.Log("ok  ping")
		}
		expect(t, "control: closed udp port answers with port unreachable", p.sendUDP(t, peerV4, hostV4, portClosed, 16), refused)
		nflog := listenNFLOG(t, spec.NFLogGroup)
		expect(t, "knock to SPA port", p.sendUDP(t, peerV4, hostV4, portKnock, 64), silent)
		logged := nflog.collect(t)
		if len(logged) != 1 || !bytes.Contains(logged[0], []byte("kapand")) {
			t.Errorf("NFLOG group %d got %d packets, want the one knock", spec.NFLogGroup, len(logged))
		} else if pkt := logged[0]; len(pkt) < 28 || !bytes.Equal(pkt[12:16], peerV4.AsSlice()) || binary.BigEndian.Uint16(pkt[22:24]) != portKnock {
			t.Errorf("NFLOG payload is not the knock datagram: % x", pkt[:min(len(pkt), 28)])
		} else {
			t.Log("ok  knock copied to NFLOG with source address and payload")
		}
		p.floodUDP(t, peerV4, hostV4, portKnock, 200)
		expect(t, "knock from another source right after the flood", p.sendUDP(t, otherV4, hostV4, portKnock, 64), silent)
		bySrc := countBySource(nflog.collect(t))
		if n := bySrc[peerV4]; n < 8 || n > 16 {
			t.Errorf("NFLOG got %d of 200 knocks flooded from one source, want about its burst of 10", n)
		} else {
			t.Logf("ok  per-source limit: %d of 200 knocks from one source reached NFLOG", n)
		}
		if bySrc[otherV4] != 1 {
			t.Errorf("NFLOG got %d knocks from a second source during a flood from the first, want 1", bySrc[otherV4])
		} else {
			t.Log("ok  a flood from one source does not crowd out another")
		}
		for i := range 8 {
			src := netip.AddrFrom4([4]byte{10, 99, 0, byte(10 + i)})
			ipCmd(t, "-n", p.name, "addr", "add", src.String()+"/24", "dev", "kv1")
			p.floodUDP(t, src, hostV4, portKnock, 30)
		}
		if n := len(nflog.collect(t)); n < 20 || n > 60 {
			t.Errorf("NFLOG got %d of 240 knocks from 8 sources, want about the global burst of 40", n)
		} else {
			t.Logf("ok  global limit: %d of 240 knocks from 8 sources reached NFLOG", n)
		}
		expect(t, "protected udp before grant", p.sendUDP(t, peerV4, hostV4, portProtUDP, 16), silent)
		expect(t, "unprotected udp", p.sendUDP(t, peerV4, hostV4, portOpenUDP, 16), open)
		expect(t, "fragmented datagram to unprotected udp", p.sendUDP(t, peerV4, hostV4, portOpenUDP, 3000), open)
		expect(t, "fragmented datagram to protected udp before grant", p.sendUDP(t, peerV4, hostV4, portProtUDP, 3000), silent)

		const ttl = 2 * time.Second
		granted := time.Now()
		if err := f.Grant(peerV4, protTCP, ttl); err != nil {
			t.Fatal(err)
		}
		if err := f.Grant(netip.AddrFrom16(peerV4.As16()), protUDP, ttl); err != nil {
			t.Fatal(err)
		}
		o, live := p.dialTCP(t, peerV4, hostV4, portProtTCP)
		expect(t, "protected tcp after grant", o, open)
		if live == nil {
			t.FailNow()
		}
		defer live.Close()
		o, _ = p.dialTCP(t, otherV4, hostV4, portProtTCP)
		expect(t, "protected tcp from a different, ungranted source", o, silent)
		expect(t, "protected udp after grant", p.sendUDP(t, peerV4, hostV4, portProtUDP, 16), open)
		expect(t, "fragmented datagram to protected udp after grant", p.sendUDP(t, peerV4, hostV4, portProtUDP, 3000), open)

		time.Sleep(time.Until(granted.Add(ttl + 300*time.Millisecond)))
		if gs, _ := f.Grants(); len(gs) != 0 {
			t.Errorf("grants after expiry: %v", gs)
		}
		o, _ = p.dialTCP(t, peerV4, hostV4, portProtTCP)
		expect(t, "new tcp connection after expiry", o, silent)
		if echoes(live) {
			t.Log("ok  connection opened during the grant still works after expiry")
		} else {
			t.Error("connection opened during the grant died after expiry")
		}
		expect(t, "protected udp after expiry", p.sendUDP(t, peerV4, hostV4, portProtUDP, 16), silent)
	})

	t.Run("ipv6", func(t *testing.T) {
		if !v6 {
			t.Skip("IPv6 could not be enabled in this container")
		}
		if !p.ping(t, peerV6, hostV6) {
			t.Error("ping6: no reply")
		} else {
			t.Log("ok  ping6 (and neighbour discovery)")
		}
		o, c := p.dialTCP(t, peerV6, hostV6, portOpenTCP)
		expect(t, "unprotected tcp", o, open)
		if c != nil {
			c.Close()
		}
		o, _ = p.dialTCP(t, peerV6, hostV6, portProtTCP)
		expect(t, "protected tcp before grant", o, silent)
		o, c = p.dialTCP(t, staticV6, hostV6, portProtTCP)
		expect(t, "protected tcp from static-allow source", o, open)
		if c != nil {
			c.Close()
		}
		expect(t, "control: closed udp port answers with port unreachable", p.sendUDP(t, peerV6, hostV6, portClosed, 16), refused)
		nflog := listenNFLOG(t, spec.NFLogGroup)
		expect(t, "knock to SPA port", p.sendUDP(t, peerV6, hostV6, portKnock, 64), silent)
		p.floodUDP(t, peerV6, hostV6, portKnock, 100)
		expect(t, "knock from another address in the same /64", p.sendUDP(t, staticV6, hostV6, portKnock, 64), silent)
		bySrc := countBySource(nflog.collect(t))
		if n := bySrc[peerV6]; n < 8 || n > 17 {
			t.Errorf("NFLOG got %d of 101 knocks from one IPv6 source, want about its burst of 10", n)
		}
		if bySrc[staticV6] != 0 {
			t.Errorf("a knock from the same /64 reached NFLOG while the prefix was over its rate")
		} else {
			t.Log("ok  IPv6 sources share one limit per /64")
		}
		expect(t, "protected udp before grant", p.sendUDP(t, peerV6, hostV6, portProtUDP, 16), silent)
		expect(t, "fragmented datagram to unprotected udp", p.sendUDP(t, peerV6, hostV6, portOpenUDP, 3000), open)

		if err := f.Grant(peerV6, protTCP, 2*time.Second); err != nil {
			t.Fatal(err)
		}
		o, c = p.dialTCP(t, peerV6, hostV6, portProtTCP)
		expect(t, "protected tcp after grant", o, open)
		if c != nil {
			c.Close()
		}
		if _, err := f.RevokeGrant(peerV6, protTCP); err != nil {
			t.Fatal(err)
		}
		o, _ = p.dialTCP(t, peerV6, hostV6, portProtTCP)
		expect(t, "protected tcp after revoke", o, silent)
	})

	t.Run("nothing protected", func(t *testing.T) {
		s := spec
		s.Protected = nil
		f2, err := New(s, nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := f2.Apply(); err != nil {
			t.Fatal(err)
		}
		o, c := p.dialTCP(t, otherV4, hostV4, portProtTCP)
		expect(t, "former protected tcp with an empty protected set", o, open)
		if c != nil {
			c.Close()
		}
		expect(t, "knock still dropped", p.sendUDP(t, otherV4, hostV4, portKnock, 64), silent)
	})
}
