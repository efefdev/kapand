package tarpit

import (
	"bytes"
	"math/rand/v2"
)

// Payload generators append to dst and reuse its capacity, so the scheduler's scratch buffer does not reallocate.
// The randomness only defeats fingerprinting and compression, so math/rand suffices.

const alnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

var sshPrefix = []byte("SSH-")

func appendAlnum(dst []byte, n int) []byte {
	for range n {
		dst = append(dst, alnum[rand.IntN(len(alnum))])
	}
	return dst
}

// appendSSHLine appends one pre-banner line (RFC 4253 section 4.2). It must never start with "SSH-", or the client would take it for the real banner.
func appendSSHLine(dst []byte) []byte {
	start := len(dst)
	for {
		dst = dst[:start]
		n := 3 + rand.IntN(30)
		for range n {
			dst = append(dst, byte(0x20+rand.IntN(0x7f-0x20))) // printable ASCII
		}
		if !bytes.HasPrefix(dst[start:], sshPrefix) {
			break
		}
	}
	return append(dst, '\r', '\n')
}

const httpStatusLine = "HTTP/1.1 200 OK\r\n"

func appendHTTPStatus(dst []byte) []byte { return append(dst, httpStatusLine...) }

// appendHTTPHeader appends one header line. The blank line ending the header block is never sent, so the client keeps waiting.
func appendHTTPHeader(dst []byte) []byte {
	dst = append(dst, 'X', '-')
	dst = appendAlnum(dst, 8)
	dst = append(dst, ':', ' ')
	dst = appendAlnum(dst, 16)
	return append(dst, '\r', '\n')
}

func appendDripByte(dst []byte) []byte { return append(dst, byte(rand.Uint32())) }
