// Command flood sends 128-byte junk UDP datagrams with forged IPv4 source addresses, for the end-to-end flood test.
//
//	flood -dst 10.99.0.1 -port 62201 -pps 1000 -for 20s -src 10.99.0.50,10.99.0.51
package main

import (
	"crypto/rand"
	"encoding/binary"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func main() {
	dst := flag.String("dst", "", "destination IPv4 address")
	port := flag.Uint("port", 62201, "destination UDP port")
	pps := flag.Int("pps", 1000, "datagrams per second, spread over the sources")
	dur := flag.Duration("for", 10*time.Second, "how long to send")
	srcs := flag.String("src", "", "comma-separated forged source addresses")
	flag.Parse()

	to, err := netip.ParseAddr(*dst)
	if err != nil || !to.Is4() {
		log.Fatalf("-dst: %v", *dst)
	}
	var from []netip.Addr
	for _, s := range strings.Split(*srcs, ",") {
		a, err := netip.ParseAddr(s)
		if err != nil || !a.Is4() {
			log.Fatalf("-src: %q", s)
		}
		from = append(from, a)
	}
	// IPPROTO_RAW implies IP_HDRINCL: the kernel sends the header as written and fills in the checksum.
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_RAW, unix.IPPROTO_RAW)
	if err != nil {
		log.Fatal(err)
	}
	sa := &unix.SockaddrInet4{Addr: to.As4()}

	pkt := make([]byte, 20+8+128)
	pkt[0], pkt[8], pkt[9] = 0x45, 64, unix.IPPROTO_UDP
	binary.BigEndian.PutUint16(pkt[2:], uint16(len(pkt)))
	d4 := to.As4()
	copy(pkt[16:20], d4[:])
	binary.BigEndian.PutUint16(pkt[22:], uint16(*port))
	binary.BigEndian.PutUint16(pkt[24:], 8+128)

	const tick = 10 * time.Millisecond
	perTick := max(*pps*int(tick)/int(time.Second), 1)
	t := time.NewTicker(tick)
	defer t.Stop()
	end := time.Now().Add(*dur)
	sent, failed, n := 0, 0, 0
	for time.Now().Before(end) {
		for range perTick {
			s4 := from[n%len(from)].As4()
			n++
			copy(pkt[12:16], s4[:])
			binary.BigEndian.PutUint16(pkt[20:], uint16(1024+n%60000))
			_, _ = rand.Read(pkt[28:])
			if err := unix.Sendto(fd, pkt, 0, sa); err != nil {
				failed++
			} else {
				sent++
			}
		}
		<-t.C
	}
	fmt.Printf("flood: sent %d datagrams (%d failed) from %d sources in %s\n", sent, failed, len(from), *dur)
}
