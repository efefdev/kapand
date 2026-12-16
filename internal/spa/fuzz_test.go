package spa

import (
	"bytes"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/efefdev/kapand/internal/keys"
	"github.com/efefdev/kapand/internal/model"
)

var (
	fuzzServer = keys.PrivateKey(fill(0x5a))
	fuzzClient = keys.PrivateKey(fill(0xa5))
)

func fuzzSeeds(f *testing.F) [][]byte {
	reqs := []Request{
		{Port: ssh, Time: testTime},
		{Port: wireguard, Duration: 600 * time.Second, Time: testTime, BindAddr: netip.MustParseAddr("192.0.2.1")},
		{Port: ssh, Time: testTime, BindAddr: netip.MustParseAddr("2001:db8::1")},
	}
	var seeds [][]byte
	for _, r := range reqs {
		p, err := Seal(fuzzClient, fuzzServer.Public(), r)
		if err != nil {
			f.Fatal(err)
		}
		seeds = append(seeds, p)
	}
	seeds = append(seeds, nil, make([]byte, PacketSize), bytes.Repeat([]byte{0xff}, PacketSize), make([]byte, PacketSize+1))
	return seeds
}

func FuzzOpen(f *testing.F) {
	for _, s := range fuzzSeeds(f) {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, pkt []byte) {
		o, err := Open(fuzzServer, pkt)
		if err != nil {
			if !errors.Is(err, ErrMalformed) && !errors.Is(err, ErrDecrypt) {
				t.Fatalf("unexpected error class: %v", err)
			}
			return
		}
		if len(pkt) != PacketSize || !o.Port.Proto.Valid() || o.Port.Port == 0 {
			t.Fatalf("opened invalid request %+v", o)
		}
		if !bytes.Equal(o.Ephemeral[:], pkt[:32]) {
			t.Fatal("ephemeral mismatch")
		}
		if _, err := encodePayload(o.Request); err != nil {
			t.Fatalf("opened request does not re-encode: %v", err)
		}
	})
}

func FuzzVerify(f *testing.F) {
	store := writeStore(f, map[string]string{
		"c": `public_key = "` + fuzzClient.Public().String() + `"
allow = ["tcp/22", "udp/51820"]
max_grant = "5m"`,
	})
	for _, s := range fuzzSeeds(f) {
		f.Add(s, []byte{192, 0, 2, 1})
		f.Add(s, netip.MustParseAddr("2001:db8::1").AsSlice())
		f.Add(s, []byte{})
	}
	f.Fuzz(func(t *testing.T, pkt []byte, srcBytes []byte) {
		v := fuzzVerifier(store, len(srcBytes)%2 == 1)
		src, _ := netip.AddrFromSlice(srcBytes)
		d, err := v.Verify(src, pkt)
		if err != nil {
			var ve *VerifyError
			if !errors.As(err, &ve) || ve.Err == nil {
				t.Fatalf("error is not a *VerifyError with a sentinel: %v", err)
			}
			return
		}
		if d.Client != "c" || d.TTL < time.Second || d.TTL > 5*time.Minute || !d.Addr.IsValid() || d.Addr.Is4In6() {
			t.Fatalf("bad decision %+v", d)
		}
		if _, err := v.Verify(src, pkt); !errors.Is(err, ErrReplay) {
			t.Fatalf("second verify: %v", err)
		}
	})
}

func fuzzVerifier(store *keys.Store, requireBind bool) *Verifier {
	now := testTime.Add(-time.Hour)
	v := NewVerifier(fuzzServer, store, Options{
		TimeWindow:    30 * time.Second,
		DefaultGrant:  30 * time.Second,
		MaxGrant:      time.Hour,
		Protected:     []model.PortSpec{ssh, wireguard},
		RequireBindIP: requireBind,
		Now:           func() time.Time { return now },
	})
	now = testTime
	return v
}

// FuzzVerifyPayload seals fuzzed payload bytes with valid keys, so the payload decoder and the policy checks see them.
func FuzzVerifyPayload(f *testing.F) {
	store := writeStore(f, map[string]string{
		"c": `public_key = "` + fuzzClient.Public().String() + `"
allow = ["tcp/22", "udp/51820"]
max_grant = "5m"`,
	})
	for _, r := range []Request{
		{Port: ssh, Time: testTime},
		{Port: wireguard, Duration: 600 * time.Second, Time: testTime, BindAddr: netip.MustParseAddr("192.0.2.1")},
		{Port: ssh, Time: testTime, BindAddr: netip.MustParseAddr("2001:db8::1")},
	} {
		p, err := encodePayload(r)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(p[:], []byte{192, 0, 2, 1})
		f.Add(p[:], netip.MustParseAddr("2001:db8::1").AsSlice())
	}
	f.Fuzz(func(t *testing.T, payload []byte, srcBytes []byte) {
		var p [payloadSize]byte
		copy(p[:], payload)
		pkt := sealRaw(t, fuzzClient, fuzzServer.Public(), p[:])
		o, oerr := Open(fuzzServer, pkt)
		if oerr != nil {
			if !errors.Is(oerr, ErrMalformed) {
				t.Fatalf("Open of a sealed payload: %v", oerr)
			}
		} else if re, err := encodePayload(o.Request); err != nil || re != p {
			t.Fatalf("opened request %+v does not re-encode to the payload: %v", o.Request, err)
		}
		v := fuzzVerifier(store, len(srcBytes)%2 == 1)
		src, _ := netip.AddrFromSlice(srcBytes)
		d, err := v.Verify(src, pkt)
		if err != nil {
			var ve *VerifyError
			if !errors.As(err, &ve) || ve.Err == nil {
				t.Fatalf("error is not a *VerifyError with a sentinel: %v", err)
			}
			if oerr == nil && errors.Is(err, ErrMalformed) && src.IsValid() {
				t.Fatalf("Open accepted what Verify calls malformed: %v", err)
			}
			return
		}
		if oerr != nil {
			t.Fatalf("Verify accepted a payload Open rejects: %v", oerr)
		}
		if d.Client != "c" || d.Port != o.Port || d.TTL < time.Second || d.TTL > 5*time.Minute || d.Addr != src.Unmap().WithZone("") {
			t.Fatalf("bad decision %+v for %+v", d, o.Request)
		}
	})
}
