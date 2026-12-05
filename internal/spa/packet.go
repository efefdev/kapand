// Package spa implements kapand's Single Packet Authorization protocol: a client
// seals a port-open request into one UDP datagram with Noise X.
// docs/PROTOCOL.md is the normative description.
package spa

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net/netip"
	"time"

	"github.com/flynn/noise"

	"github.com/efefdev/kapand/internal/keys"
	"github.com/efefdev/kapand/internal/model"
)

// Prologue is mixed into the Noise handshake hash, binding packets to this protocol version.
const Prologue = "kapand-spa-v1"

// Version is the payload format version.
const Version = 1

const (
	ephemeralSize = 32
	staticSize    = keys.KeySize + 16
	payloadSize   = 32
	sealedPayload = payloadSize + 16
	maxDuration   = math.MaxUint16 * time.Second
)

// PacketSize is the exact length of every SPA datagram.
const PacketSize = ephemeralSize + staticSize + sealedPayload

const flagBind = 0x01

var cipherSuite = noise.NewCipherSuite(noise.DH25519, noise.CipherChaChaPoly, noise.HashBLAKE2s)

// Request is what a client asks for.
type Request struct {
	Port     model.PortSpec
	Duration time.Duration // 0 = server default; whole seconds, at most 65535s
	Time     time.Time     // zero = now when sealing
	BindAddr netip.Addr    // zero value = not bound to a source address
}

// Opened is an authenticated, well-formed packet.
type Opened struct {
	Request
	Client    keys.PublicKey // the sender's static key, authenticated by the handshake
	Ephemeral [32]byte       // first 32 bytes of the packet; the replay identifier
}

// Seal builds a knock packet from client to server.
func Seal(client keys.PrivateKey, server keys.PublicKey, req Request) ([]byte, error) {
	return seal(rand.Reader, client, server, req)
}

func seal(rng io.Reader, client keys.PrivateKey, server keys.PublicKey, req Request) ([]byte, error) {
	if err := server.Validate(); err != nil {
		return nil, fmt.Errorf("spa: server key: %w", err)
	}
	if req.Time.IsZero() {
		req.Time = time.Now()
	}
	payload, err := encodePayload(req)
	if err != nil {
		return nil, err
	}
	pub := client.Public()
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite,
		Random:        rng,
		Pattern:       noise.HandshakeX,
		Initiator:     true,
		Prologue:      []byte(Prologue),
		StaticKeypair: noise.DHKey{Private: client[:], Public: pub[:]},
		PeerStatic:    server[:],
	})
	if err != nil {
		return nil, fmt.Errorf("spa: %w", err)
	}
	pkt, _, _, err := hs.WriteMessage(make([]byte, 0, PacketSize), payload[:])
	if err != nil {
		return nil, fmt.Errorf("spa: sealing: %w", err)
	}
	if len(pkt) != PacketSize {
		return nil, fmt.Errorf("spa: sealed packet is %d bytes, want %d", len(pkt), PacketSize)
	}
	return pkt, nil
}

// Open authenticates and decodes a packet addressed to server. It does not
// check freshness, replay or authorisation; Verifier does.
func Open(server keys.PrivateKey, packet []byte) (Opened, error) {
	serverPub := server.Public()
	client, eph, payload, err := openNoise(server, serverPub, packet)
	if err != nil {
		return Opened{}, err
	}
	req, err := decodePayload(payload)
	if err != nil {
		return Opened{}, err
	}
	return Opened{Request: req, Client: client, Ephemeral: eph}, nil
}

// openNoise reports every failure as ErrDecrypt so handshake stages are indistinguishable.
func openNoise(server keys.PrivateKey, serverPub keys.PublicKey, packet []byte) (client keys.PublicKey, eph [32]byte, payload []byte, err error) {
	if len(packet) != PacketSize {
		return client, eph, nil, verr(ErrMalformed, "packet is %d bytes, want %d", len(packet), PacketSize)
	}
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite,
		Pattern:       noise.HandshakeX,
		Initiator:     false,
		Prologue:      []byte(Prologue),
		StaticKeypair: noise.DHKey{Private: server[:], Public: serverPub[:]},
	})
	if err != nil {
		return client, eph, nil, verr(ErrDecrypt, "%v", err)
	}
	payload, _, _, err = hs.ReadMessage(make([]byte, 0, payloadSize), packet)
	if err != nil {
		return client, eph, nil, verr(ErrDecrypt, "%v", err)
	}
	peer := hs.PeerStatic()
	if len(peer) != keys.KeySize || len(payload) != payloadSize {
		return client, eph, nil, verr(ErrDecrypt, "unexpected handshake output sizes")
	}
	copy(client[:], peer)
	copy(eph[:], packet[:ephemeralSize])
	return client, eph, payload, nil
}

func encodePayload(req Request) ([payloadSize]byte, error) {
	var b [payloadSize]byte
	if !req.Port.Proto.Valid() {
		return b, fmt.Errorf("spa: unsupported protocol %v", req.Port.Proto)
	}
	if req.Port.Port == 0 {
		return b, errors.New("spa: port must not be 0")
	}
	if req.Duration < 0 || req.Duration > maxDuration || req.Duration%time.Second != 0 {
		return b, fmt.Errorf("spa: duration %v must be whole seconds between 0 and %v", req.Duration, maxDuration)
	}
	ts := req.Time.Unix()
	if ts < 0 {
		return b, fmt.Errorf("spa: time %v is before 1970", req.Time)
	}
	b[0] = Version
	b[2] = byte(req.Port.Proto)
	binary.BigEndian.PutUint16(b[4:6], req.Port.Port)
	binary.BigEndian.PutUint16(b[6:8], uint16(req.Duration/time.Second))
	binary.BigEndian.PutUint64(b[8:16], uint64(ts))
	if req.BindAddr.IsValid() {
		if req.BindAddr.Zone() != "" {
			return b, fmt.Errorf("spa: bind address %v must not have a zone", req.BindAddr)
		}
		a := req.BindAddr.Unmap()
		if a.IsUnspecified() {
			return b, fmt.Errorf("spa: bind address %v is unspecified", req.BindAddr)
		}
		b[1] |= flagBind
		a16 := a.As16() // IPv4 becomes v4-mapped
		copy(b[16:32], a16[:])
	}
	return b, nil
}

func decodePayload(b []byte) (Request, error) {
	if len(b) != payloadSize {
		return Request{}, verr(ErrMalformed, "payload is %d bytes", len(b))
	}
	if b[0] != Version {
		return Request{}, verr(ErrMalformed, "unsupported version %d", b[0])
	}
	flags := b[1]
	if flags&^flagBind != 0 {
		return Request{}, verr(ErrMalformed, "unknown flags %#02x", flags)
	}
	proto := model.Proto(b[2])
	if !proto.Valid() {
		return Request{}, verr(ErrMalformed, "unsupported protocol %d", b[2])
	}
	if b[3] != 0 {
		return Request{}, verr(ErrMalformed, "reserved byte is %#02x", b[3])
	}
	port := binary.BigEndian.Uint16(b[4:6])
	if port == 0 {
		return Request{}, verr(ErrMalformed, "port 0")
	}
	ts := binary.BigEndian.Uint64(b[8:16])
	if ts > math.MaxInt64 {
		return Request{}, verr(ErrMalformed, "timestamp out of range")
	}
	req := Request{
		Port:     model.PortSpec{Proto: proto, Port: port},
		Duration: time.Duration(binary.BigEndian.Uint16(b[6:8])) * time.Second,
		Time:     time.Unix(int64(ts), 0),
	}
	addr := netip.AddrFrom16([16]byte(b[16:32]))
	if flags&flagBind == 0 {
		if !addr.IsUnspecified() {
			return Request{}, verr(ErrMalformed, "bind address set without the bind flag")
		}
		return req, nil
	}
	addr = addr.Unmap()
	if addr.IsUnspecified() {
		return Request{}, verr(ErrMalformed, "bind flag set with an unspecified address")
	}
	req.BindAddr = addr
	return req, nil
}
