// Command listener accepts TCP connections on each port given and holds them open.
// It stands in for a service in the e2e test; nc -lk serves one connection at a time and is flaky.
package main

import (
	"io"
	"log"
	"net"
	"os"
)

func main() {
	for _, port := range os.Args[1:] {
		ln, err := net.Listen("tcp", ":"+port)
		if err != nil {
			log.Fatal(err)
		}
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					log.Fatal(err)
				}
				go func() { io.Copy(io.Discard, c); c.Close() }()
			}
		}()
	}
	select {}
}
