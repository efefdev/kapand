//go:build linux

package fw

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/efefdev/kapand/internal/model"
)

// udpFrom sends one datagram from laddr to raddr (which may carry a zone) and reports whether a reply came back.
// SO_BROADCAST lets it reach broadcast addresses; SO_REUSEADDR lets a follow-up reuse the source port.
func (p *peerNS) udpFrom(t *testing.T, laddr netip.AddrPort, raddr *net.UDPAddr) outcome {
	t.Helper()
	var pc net.PacketConn
	err := p.do(func() error {
		lc := net.ListenConfig{Control: func(_, _ string, rc syscall.RawConn) error {
			return rc.Control(func(fd uintptr) {
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1)
				_ = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1)
			})
		}}
		c, err := lc.ListenPacket(context.Background(), "udp", laddr.String())
		pc = c
		return err
	})
	if err != nil {
		t.Fatalf("udp socket %v: %v", laddr, err)
	}
	defer pc.Close()
	if _, err := pc.WriteTo([]byte("kapand"), raddr); err != nil {
		t.Fatalf("udp %v -> %v: %v", laddr, raddr, err)
	}
	_ = pc.SetReadDeadline(time.Now().Add(probeTimeout))
	buf := make([]byte, 64)
	if _, _, err := pc.ReadFrom(buf); err != nil {
		if isTimeout(err) {
			return silent
		}
		t.Fatalf("udp %v -> %v: %v", laddr, raddr, err)
	}
	return open
}

const (
	portProtUDP4 = 5002
	portOpenUDP4 = 5003
)

func echoUDP(t *testing.T, network string, port int) {
	t.Helper()
	pc, err := net.ListenPacket(network, fmt.Sprintf(":%d", port))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = pc.WriteTo(buf[:n], from)
		}
	}()
}

// joinGroup makes the host a member of an IPv4 multicast group; wildcard sockets then receive datagrams sent to it.
func joinGroup(t *testing.T, group netip.Addr, ifname string) {
	t.Helper()
	ifi, err := net.InterfaceByName(ifname)
	if err != nil {
		t.Fatal(err)
	}
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { unix.Close(fd) })
	mreq := &unix.IPMreqn{Multiaddr: group.As4(), Ifindex: int32(ifi.Index)}
	if err := unix.SetsockoptIPMreqn(fd, unix.IPPROTO_IP, unix.IP_ADD_MEMBERSHIP, mreq); err != nil {
		t.Fatalf("join %v on %s: %v", group, ifname, err)
	}
}

func sysctl(t *testing.T, key, value string) {
	t.Helper()
	path := "/proc/sys/" + strings.ReplaceAll(key, ".", "/")
	old, err := os.ReadFile(path)
	if err != nil {
		t.Skipf("sysctl %s: %v", key, err)
	}
	if err := os.WriteFile(path, []byte(value), 0); err != nil {
		t.Skipf("sysctl %s: %v", key, err)
	}
	t.Cleanup(func() { _ = os.WriteFile(path, old, 0) })
}

// TestPacketDestinationTypes covers datagrams that reach a wildcard socket without a unicast address of this host:
// broadcast, multicast and anycast, and local addresses whose route is outside the main routing table.
func TestPacketDestinationTypes(t *testing.T) {
	requireNFT(t)
	if _, err := exec.LookPath("ip"); err != nil {
		t.Skip("needs the `ip` tool (iproute2)")
	}
	p, v6 := setupPeer(t)
	startServers(t)
	time.Sleep(time.Second)

	f, err := New(Spec{
		Table:           pktTable,
		SPAPort:         portKnock,
		NFLogGroup:      42,
		RateLimit:       20,
		RateLimitPerSrc: 5,
		Protected:       []model.PortSpec{protTCP, protUDP, {Proto: model.UDP, Port: portProtUDP4}},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = RemoveTable(pktTable) })
	if err := f.Apply(); err != nil {
		t.Fatal(err)
	}

	udp := func(a netip.Addr, port uint16, zone string) *net.UDPAddr {
		return &net.UDPAddr{IP: a.AsSlice(), Port: int(port), Zone: zone}
	}
	// IPv4 multicast is not delivered to dual-stack sockets, so those checks use IPv4-only servers.
	echoUDP(t, "udp4", portProtUDP4)
	echoUDP(t, "udp4", portOpenUDP4)
	srcPort := uint16(40000)
	checkPorts := func(t *testing.T, what string, src, dst netip.Addr, zone string, unicast netip.Addr, prot, unprot uint16) {
		t.Helper()
		srcPort++
		from := netip.AddrPortFrom(src, srcPort)
		expect(t, what+" to an unprotected port", p.udpFrom(t, from, udp(dst, unprot, zone)), open)
		srcPort++
		from = netip.AddrPortFrom(src, srcPort)
		expect(t, what+" to a protected port", p.udpFrom(t, from, udp(dst, prot, zone)), silent)
		expect(t, what+": unicast follow-up from the same source port", p.udpFrom(t, from, udp(unicast, prot, "")), silent)
	}
	check := func(t *testing.T, what string, src, dst netip.Addr, zone string, unicast netip.Addr) {
		t.Helper()
		checkPorts(t, what, src, dst, zone, unicast, portProtUDP, portOpenUDP)
	}

	t.Run("ipv4 broadcast and multicast", func(t *testing.T) {
		check(t, "directed broadcast", peerV4, netip.MustParseAddr("10.99.0.255"), "", hostV4)
		check(t, "limited broadcast", peerV4, netip.MustParseAddr("255.255.255.255"), "", hostV4)
		joinGroup(t, netip.MustParseAddr("239.1.2.3"), "kv0")
		checkPorts(t, "multicast", peerV4, netip.MustParseAddr("239.1.2.3"), "", hostV4, portProtUDP4, portOpenUDP4)
	})

	t.Run("ipv6 multicast and anycast", func(t *testing.T) {
		if !v6 {
			t.Skip("IPv6 could not be enabled in this container")
		}
		check(t, "multicast to all nodes", peerV6, netip.MustParseAddr("ff02::1"), "kv1", hostV6)
		sysctl(t, "net.ipv6.conf.all.forwarding", "1")
		anycast := netip.MustParseAddr("fd99::")
		deadline := time.Now().Add(3 * time.Second)
		for {
			out, _ := exec.Command("ip", "-6", "route", "show", "table", "local").Output()
			if strings.Contains(string(out), "anycast fd99:: ") {
				break
			}
			if time.Now().After(deadline) {
				t.Skip("no subnet-router anycast route appeared")
			}
			time.Sleep(100 * time.Millisecond)
		}
		check(t, "subnet-router anycast", peerV6, anycast, "", hostV6)
		o, _ := p.dialTCP(t, peerV6, anycast, portProtTCP)
		expect(t, "tcp to subnet-router anycast", o, silent)
		if !p.ping(t, peerV6, hostV6) {
			t.Error("ping6 (neighbour discovery) broke")
		}
	})

	t.Run("icmp error for an established flow", func(t *testing.T) {
		if err := f.Grant(peerV4, protUDP, 10*time.Second); err != nil {
			t.Fatal(err)
		}
		from := netip.AddrPortFrom(peerV4, 40999)
		expect(t, "granted udp exchange", p.udpFrom(t, from, udp(hostV4, portProtUDP, "")), open)
		_ = exec.Command("ip", "route", "flush", "cache").Run()
		p.sendFragNeeded(t, hostV4, peerV4, portProtUDP, from.Port(), 1280)
		time.Sleep(200 * time.Millisecond)
		out, err := exec.Command("ip", "route", "get", peerV4.String()).CombinedOutput()
		if err != nil {
			t.Fatalf("ip route get: %v\n%s", err, out)
		}
		if !strings.Contains(string(out), "mtu 1280") {
			t.Errorf("fragmentation-needed for an established flow was not applied:\n%s", out)
		} else {
			t.Log("ok  ICMP fragmentation-needed reached the established flow (path MTU 1280)")
		}
		_, _ = f.RevokeGrant(peerV4, protUDP)
	})

	t.Run("local address outside the main routing table", func(t *testing.T) {
		// The layout a VRF or `ip rule iif ... lookup N` produces: the local route lives in another table.
		t.Cleanup(func() {
			_ = exec.Command("ip", "rule", "del", "pref", "50").Run()
			_ = exec.Command("ip", "route", "flush", "table", "10").Run()
			_ = exec.Command("ip", "addr", "del", "10.99.0.1/24", "dev", "kv0").Run()
			_ = exec.Command("ip", "addr", "add", "10.99.0.1/24", "brd", "+", "dev", "kv0").Run()
		})
		ipCmd(t, "route", "del", "local", "10.99.0.1", "table", "local")
		ipCmd(t, "route", "add", "local", "10.99.0.1", "dev", "kv0", "table", "10")
		ipCmd(t, "route", "add", "10.99.0.0/24", "dev", "kv0", "table", "10")
		ipCmd(t, "rule", "add", "iif", "kv0", "lookup", "10", "pref", "50")
		o, c := p.dialTCP(t, peerV4, hostV4, portOpenTCP)
		expect(t, "unprotected tcp (layout works)", o, open)
		if c != nil {
			c.Close()
		}
		o, _ = p.dialTCP(t, peerV4, hostV4, portProtTCP)
		expect(t, "protected tcp before grant", o, silent)
		expect(t, "protected udp before grant", p.sendUDP(t, peerV4, hostV4, portProtUDP, 16), silent)
		if err := f.Grant(peerV4, protTCP, 5*time.Second); err != nil {
			t.Fatal(err)
		}
		o, c = p.dialTCP(t, peerV4, hostV4, portProtTCP)
		expect(t, "protected tcp after grant", o, open)
		if c != nil {
			c.Close()
		}
	})
}

// sendFragNeeded makes the peer report that a datagram from host:hostPort to peer:peerPort needed fragmentation.
func (p *peerNS) sendFragNeeded(t *testing.T, host, peer netip.Addr, hostPort, peerPort uint16, mtu uint16) {
	t.Helper()
	quoted := make([]byte, 28)
	quoted[0], quoted[8], quoted[9] = 0x45, 64, unix.IPPROTO_UDP
	binary.BigEndian.PutUint16(quoted[2:], 1400)
	binary.BigEndian.PutUint16(quoted[6:], 0x4000)
	copy(quoted[12:16], host.AsSlice())
	copy(quoted[16:20], peer.AsSlice())
	binary.BigEndian.PutUint16(quoted[10:], checksum(quoted[:20]))
	binary.BigEndian.PutUint16(quoted[20:], hostPort)
	binary.BigEndian.PutUint16(quoted[22:], peerPort)
	binary.BigEndian.PutUint16(quoted[24:], 1380)
	msg := append([]byte{3, 4, 0, 0, 0, 0, byte(mtu >> 8), byte(mtu)}, quoted...)
	binary.BigEndian.PutUint16(msg[2:], checksum(msg))
	if err := p.do(func() error {
		c, err := net.ListenPacket("ip4:icmp", peer.String())
		if err != nil {
			return err
		}
		defer c.Close()
		_, err = c.WriteTo(msg, &net.IPAddr{IP: host.AsSlice()})
		return err
	}); err != nil {
		t.Fatalf("send fragmentation-needed: %v", err)
	}
}
