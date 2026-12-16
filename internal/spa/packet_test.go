package spa

import (
	"bytes"
	"crypto/hmac"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"net/netip"
	"testing"
	"time"

	"github.com/flynn/noise"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"

	"github.com/efefdev/kapand/internal/keys"
	"github.com/efefdev/kapand/internal/model"
)

func genKey(t testing.TB) keys.PrivateKey {
	t.Helper()
	k, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

var (
	ssh       = model.PortSpec{Proto: model.TCP, Port: 22}
	wireguard = model.PortSpec{Proto: model.UDP, Port: 51820}
	testTime  = time.Unix(1_800_000_000, 0)
)

func TestPacketSizeConstant(t *testing.T) {
	if PacketSize != 128 {
		t.Fatalf("PacketSize = %d, want 128", PacketSize)
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	client, server := genKey(t), genKey(t)
	tests := []struct {
		name string
		req  Request
	}{
		{"no bind", Request{Port: ssh, Time: testTime}},
		{"v4 bind", Request{Port: ssh, Duration: 90 * time.Second, Time: testTime, BindAddr: netip.MustParseAddr("203.0.113.7")}},
		{"v4-mapped bind", Request{Port: ssh, Time: testTime, BindAddr: netip.MustParseAddr("::ffff:203.0.113.7")}},
		{"v6 bind", Request{Port: wireguard, Duration: 65535 * time.Second, Time: testTime, BindAddr: netip.MustParseAddr("2001:db8::1")}},
		{"max port", Request{Port: model.PortSpec{Proto: model.UDP, Port: 65535}, Time: testTime}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pkt, err := Seal(client, server.Public(), tt.req)
			if err != nil {
				t.Fatal(err)
			}
			if len(pkt) != PacketSize {
				t.Fatalf("len = %d", len(pkt))
			}
			got, err := Open(server, pkt)
			if err != nil {
				t.Fatal(err)
			}
			want := tt.req
			want.BindAddr = want.BindAddr.Unmap()
			if got.Request != want {
				t.Fatalf("request = %+v, want %+v", got.Request, want)
			}
			if got.Client != client.Public() {
				t.Fatal("client key mismatch")
			}
			if !bytes.Equal(got.Ephemeral[:], pkt[:32]) {
				t.Fatal("ephemeral is not the packet prefix")
			}
		})
	}
}

func TestSealZeroTimeMeansNow(t *testing.T) {
	client, server := genKey(t), genKey(t)
	before := time.Now().Unix()
	pkt, err := Seal(client, server.Public(), Request{Port: ssh})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Open(server, pkt)
	if err != nil {
		t.Fatal(err)
	}
	if ts := got.Time.Unix(); ts < before || ts > time.Now().Unix() {
		t.Fatalf("timestamp %d not now", ts)
	}
}

func TestSealProducesFreshEphemerals(t *testing.T) {
	client, server := genKey(t), genKey(t)
	req := Request{Port: ssh, Time: testTime}
	a, _ := Seal(client, server.Public(), req)
	b, _ := Seal(client, server.Public(), req)
	if bytes.Equal(a[:32], b[:32]) || bytes.Equal(a, b) {
		t.Fatal("two packets share an ephemeral key")
	}
}

func TestSealRejects(t *testing.T) {
	client, server := genKey(t), genKey(t)
	tests := []struct {
		name   string
		server keys.PublicKey
		req    Request
	}{
		{"bad proto", server.Public(), Request{Port: model.PortSpec{Proto: 1, Port: 22}, Time: testTime}},
		{"port 0", server.Public(), Request{Port: model.PortSpec{Proto: model.TCP}, Time: testTime}},
		{"negative duration", server.Public(), Request{Port: ssh, Duration: -time.Second, Time: testTime}},
		{"fractional duration", server.Public(), Request{Port: ssh, Duration: 1500 * time.Millisecond, Time: testTime}},
		{"duration too long", server.Public(), Request{Port: ssh, Duration: 65536 * time.Second, Time: testTime}},
		{"before 1970", server.Public(), Request{Port: ssh, Time: time.Unix(-1, 0)}},
		{"unspecified v4 bind", server.Public(), Request{Port: ssh, Time: testTime, BindAddr: netip.IPv4Unspecified()}},
		{"unspecified v6 bind", server.Public(), Request{Port: ssh, Time: testTime, BindAddr: netip.IPv6Unspecified()}},
		{"zoned bind", server.Public(), Request{Port: ssh, Time: testTime, BindAddr: netip.MustParseAddr("fe80::1%eth0")}},
		{"zero server key", keys.PublicKey{}, Request{Port: ssh, Time: testTime}},
		{"low-order server key", keys.PublicKey{1}, Request{Port: ssh, Time: testTime}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Seal(client, tt.server, tt.req); err == nil {
				t.Fatal("Seal succeeded")
			}
		})
	}
}

func TestOpenEveryByteFlipFails(t *testing.T) {
	client, server := genKey(t), genKey(t)
	pkt, err := Seal(client, server.Public(), Request{Port: ssh, Time: testTime, BindAddr: netip.MustParseAddr("192.0.2.1")})
	if err != nil {
		t.Fatal(err)
	}
	for _, mask := range []byte{0x01, 0x80, 0xff} {
		for i := range pkt {
			bad := bytes.Clone(pkt)
			bad[i] ^= mask
			if _, err := Open(server, bad); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("flip %#02x at byte %d: err = %v, want ErrDecrypt", mask, i, err)
			}
		}
	}
}

func TestOpenRejects(t *testing.T) {
	client, server := genKey(t), genKey(t)
	pkt, _ := Seal(client, server.Public(), Request{Port: ssh, Time: testTime})
	tests := []struct {
		name   string
		server keys.PrivateKey
		pkt    []byte
		want   error
	}{
		{"wrong server key", genKey(t), pkt, ErrDecrypt},
		{"client key as server", client, pkt, ErrDecrypt},
		{"empty", server, nil, ErrMalformed},
		{"truncated by one", server, pkt[:PacketSize-1], ErrMalformed},
		{"ephemeral only", server, pkt[:32], ErrMalformed},
		{"oversized by one", server, append(bytes.Clone(pkt), 0), ErrMalformed},
		{"double", server, append(bytes.Clone(pkt), pkt...), ErrMalformed},
		{"all zero", server, make([]byte, PacketSize), ErrDecrypt},
		{"all ones", server, bytes.Repeat([]byte{0xff}, PacketSize), ErrDecrypt},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := Open(tt.server, tt.pkt); !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
		})
	}
}

var lowOrderPoints = []string{
	"0000000000000000000000000000000000000000000000000000000000000000",
	"0100000000000000000000000000000000000000000000000000000000000000",
	"e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
	"5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157",
	"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
}

func TestOpenRejectsLowOrderKeys(t *testing.T) {
	server := genKey(t)
	serverPub := server.Public()
	for _, h := range lowOrderPoints {
		point, _ := hex.DecodeString(h)
		t.Run("ephemeral "+h[:8], func(t *testing.T) {
			pkt, err := Seal(genKey(t), serverPub, Request{Port: ssh, Time: testTime})
			if err != nil {
				t.Fatal(err)
			}
			copy(pkt, point)
			if _, err := Open(server, pkt); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("err = %v", err)
			}
		})
		t.Run("static "+h[:8], func(t *testing.T) {
			real := genKey(t)
			hs, err := noise.NewHandshakeState(noise.Config{
				CipherSuite:   cipherSuite,
				Pattern:       noise.HandshakeX,
				Initiator:     true,
				Prologue:      []byte(Prologue),
				StaticKeypair: noise.DHKey{Private: real[:], Public: point},
				PeerStatic:    serverPub[:],
			})
			if err != nil {
				t.Fatal(err)
			}
			payload, _ := encodePayload(Request{Port: ssh, Time: testTime})
			pkt, _, _, err := hs.WriteMessage(nil, payload[:])
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Open(server, pkt); !errors.Is(err, ErrDecrypt) {
				t.Fatalf("err = %v", err)
			}
		})
	}
}

func TestOpenRejectsMalformedPayloads(t *testing.T) {
	client, server := genKey(t), genKey(t)
	valid, _ := encodePayload(Request{Port: ssh, Time: testTime})
	validBound, _ := encodePayload(Request{Port: ssh, Time: testTime, BindAddr: netip.MustParseAddr("192.0.2.1")})
	tests := []struct {
		name  string
		base  [32]byte
		patch func(b []byte)
	}{
		{"version 0", valid, func(b []byte) { b[0] = 0 }},
		{"version 2", valid, func(b []byte) { b[0] = 2 }},
		{"unknown flag", valid, func(b []byte) { b[1] = 0x02 }},
		{"high flag", validBound, func(b []byte) { b[1] = 0x81 }},
		{"proto icmp", valid, func(b []byte) { b[2] = 1 }},
		{"proto 0", valid, func(b []byte) { b[2] = 0 }},
		{"reserved", valid, func(b []byte) { b[3] = 1 }},
		{"port 0", valid, func(b []byte) { b[4], b[5] = 0, 0 }},
		{"timestamp overflow", valid, func(b []byte) { binary.BigEndian.PutUint64(b[8:16], 1<<63) }},
		{"address without flag", valid, func(b []byte) { b[31] = 1 }},
		{"flag without address", valid, func(b []byte) { b[1] = flagBind }},
		{"flag with v4-mapped zero", valid, func(b []byte) { b[1] = flagBind; b[26], b[27] = 0xff, 0xff }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			payload := tt.base
			tt.patch(payload[:])
			pkt := sealRaw(t, client, server.Public(), payload[:])
			if _, err := Open(server, pkt); !errors.Is(err, ErrMalformed) {
				t.Fatalf("err = %v, want ErrMalformed", err)
			}
		})
	}
}

func sealRaw(t testing.TB, client keys.PrivateKey, server keys.PublicKey, payload []byte) []byte {
	t.Helper()
	pub := client.Public()
	hs, err := noise.NewHandshakeState(noise.Config{
		CipherSuite:   cipherSuite,
		Pattern:       noise.HandshakeX,
		Initiator:     true,
		Prologue:      []byte(Prologue),
		StaticKeypair: noise.DHKey{Private: client[:], Public: pub[:]},
		PeerStatic:    server[:],
	})
	if err != nil {
		t.Fatal(err)
	}
	pkt, _, _, err := hs.WriteMessage(nil, payload)
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

func TestPayloadLayout(t *testing.T) {
	b, err := encodePayload(Request{
		Port:     model.PortSpec{Proto: model.UDP, Port: 0x1234},
		Duration: 0x0102 * time.Second,
		Time:     time.Unix(0x0102030405060708, 0),
		BindAddr: netip.MustParseAddr("192.0.2.9"),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := "01011100" + "1234" + "0102" + "0102030405060708" + "00000000000000000000ffffc0000209"
	if got := hex.EncodeToString(b[:]); got != want {
		t.Fatalf("payload\n got %s\nwant %s", got, want)
	}
}

func TestInteropIndependentNoise(t *testing.T) {
	clientPriv := keys.PrivateKey(fill(0x11))
	serverPriv := keys.PrivateKey(fill(0x22))
	ephPriv := fill(0x33)
	req := Request{Port: ssh, Duration: 300 * time.Second, Time: testTime, BindAddr: netip.MustParseAddr("2001:db8::42")}

	got, err := seal(bytes.NewReader(ephPriv[:]), clientPriv, serverPriv.Public(), req)
	if err != nil {
		t.Fatal(err)
	}
	payload, _ := encodePayload(req)
	if hex.EncodeToString(payload[:]) != "010106000016012c000000006b49d20020010db8000000000000000000000042" {
		t.Fatalf("payload differs from Appendix A: %x", payload)
	}
	want := referenceNoiseX(t, []byte(Prologue), clientPriv, serverPriv.Public(), ephPriv, payload[:])
	if !bytes.Equal(got, want) {
		t.Fatalf("packet differs from reference implementation\n got %x\nwant %x", got, want)
	}
	// Appendix A of docs/PROTOCOL.md.
	const vector = "7b0d47d93427f8311160781c7c733fd89f88970aef490d8aa0ee19a4cb8a1b14fbbd420f8cf9be04ebb4774c10626e613de36e3bca873328d343233bd7d70e38267d19a51285f5de1d9113f3e58fda63640c7dc99817df52febe2b489c43f26143ff8e12d35e458fedc803ab502acc4cfd1d64d09a45e5029f883bf16b1d1279"
	if hex.EncodeToString(got) != vector {
		t.Fatalf("packet differs from the published test vector\n got %x", got)
	}

	ephPub, _ := curve25519.X25519(ephPriv[:], curve25519.Basepoint)
	if !bytes.Equal(got[:32], ephPub) {
		t.Fatal("bytes 0..31 are not the ephemeral public key")
	}
	if len(got[32:80]) != 48 || len(got[80:]) != 48 {
		t.Fatal("layout is not 32+48+48")
	}
	opened, err := Open(serverPriv, got)
	if err != nil || opened.Request != req {
		t.Fatalf("Open: %+v %v", opened, err)
	}
}

func fill(b byte) [32]byte { return [32]byte(bytes.Repeat([]byte{b}, 32)) }

// TestReferenceNoiseXVectors checks the reference implementation against flynn/noise's published vectors for Noise_X_25519_ChaChaPoly_BLAKE2s.
func TestReferenceNoiseXVectors(t *testing.T) {
	seq := func(start byte) [32]byte {
		var b [32]byte
		for i := range b {
			b[i] = start + byte(i)
		}
		return b
	}
	s, rsPriv, e := keys.PrivateKey(seq(0x00)), keys.PrivateKey(seq(0x01)), seq(0x20)
	for _, v := range []struct{ prologue, payload, want string }{
		{"", "test_msg_0", "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254e933e249a2b9389d67db3718637dd177b70511492d1f0476ab4d5fd966c29305593cce12ffb7e757e59f61a6cf8b004c77e13ebf8bab668da83118e92ef7ef36200c950d49677914286b"},
		{"notsecret", "", "358072d6365880d1aeea329adf9121383851ed21a28e3b75e965d0d2cd166254e933e249a2b9389d67db3718637dd177b70511492d1f0476ab4d5fd966c29305587cfc935e18d8203d1bf8063842077af6b082f7be8dcc45df8cc97a3c73aec6"},
	} {
		got := referenceNoiseX(t, []byte(v.prologue), s, rsPriv.Public(), e, []byte(v.payload))
		if hex.EncodeToString(got) != v.want {
			t.Errorf("prologue %q payload %q:\n got %x\nwant %s", v.prologue, v.payload, got, v.want)
		}
	}
}

func referenceNoiseX(t *testing.T, prologue []byte, s keys.PrivateKey, rs keys.PublicKey, e [32]byte, payload []byte) []byte {
	t.Helper()
	newHash := func() hash.Hash { h, _ := blake2s.New256(nil); return h }
	hashOf := func(parts ...[]byte) []byte {
		h := newHash()
		for _, p := range parts {
			h.Write(p)
		}
		return h.Sum(nil)
	}
	hmacOf := func(key []byte, parts ...[]byte) []byte {
		m := hmac.New(newHash, key)
		for _, p := range parts {
			m.Write(p)
		}
		return m.Sum(nil)
	}
	hkdf2 := func(ck, ikm []byte) ([]byte, []byte) {
		temp := hmacOf(ck, ikm)
		o1 := hmacOf(temp, []byte{1})
		o2 := hmacOf(temp, o1, []byte{2})
		return o1, o2
	}
	encrypt := func(k []byte, n uint64, ad, pt []byte) []byte {
		aead, err := chacha20poly1305.New(k)
		if err != nil {
			t.Fatal(err)
		}
		var nonce [12]byte
		binary.LittleEndian.PutUint64(nonce[4:], n)
		return aead.Seal(nil, nonce[:], pt, ad)
	}
	dh := func(priv, pub []byte) []byte {
		out, err := curve25519.X25519(priv, pub)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	name := []byte("Noise_X_25519_ChaChaPoly_BLAKE2s")
	h := bytes.Clone(name)
	ck := bytes.Clone(name)
	h = hashOf(h, prologue)
	h = hashOf(h, rs[:])

	ePub := dh(e[:], curve25519.Basepoint)
	out := bytes.Clone(ePub)
	h = hashOf(h, ePub)

	var k []byte
	ck, k = hkdf2(ck, dh(e[:], rs[:]))

	sPub := s.Public()
	c := encrypt(k, 0, h, sPub[:])
	out = append(out, c...)
	h = hashOf(h, c)

	ck, k = hkdf2(ck, dh(s[:], rs[:]))
	_ = ck

	c = encrypt(k, 0, h, payload)
	return append(out, c...)
}
