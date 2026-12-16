package spa

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/efefdev/kapand/internal/keys"
	"github.com/efefdev/kapand/internal/model"
)

type fixture struct {
	server  keys.PrivateKey
	laptop  keys.PrivateKey
	phone   keys.PrivateKey
	store   *keys.Store
	opts    Options
	now     time.Time
	verifer *Verifier
}

var src4 = netip.MustParseAddr("198.51.100.20")

func writeStore(t testing.TB, clients map[string]string) *keys.Store {
	t.Helper()
	dir := t.TempDir()
	os.Chmod(dir, 0o755)
	for name, body := range clients {
		p := filepath.Join(dir, name+".toml")
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, 0o644)
	}
	s, err := keys.LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func newFixture(t testing.TB) *fixture {
	t.Helper()
	f := &fixture{server: genKey(t), laptop: genKey(t), phone: genKey(t), now: testTime}
	f.store = writeStore(t, map[string]string{
		"laptop": `public_key = "` + f.laptop.Public().String() + `"
allow = ["tcp/22", "udp/51820"]
max_grant = "10m"`,
		"phone": `public_key = "` + f.phone.Public().String() + `"
allow = ["tcp/22"]`,
	})
	f.opts = Options{
		TimeWindow:   30 * time.Second,
		DefaultGrant: 30 * time.Second,
		MaxGrant:     time.Hour,
		Protected:    []model.PortSpec{ssh, wireguard, {Proto: model.TCP, Port: 443}},
		Now:          func() time.Time { return f.now },
	}
	// Created an hour earlier, so the start guard does not refuse packets stamped testTime.
	f.now = testTime.Add(-time.Hour)
	f.verifer = NewVerifier(f.server, f.store, f.opts)
	f.now = testTime
	return f
}

func (f *fixture) seal(t testing.TB, k keys.PrivateKey, req Request) []byte {
	t.Helper()
	if req.Time.IsZero() {
		req.Time = f.now
	}
	pkt, err := Seal(k, f.server.Public(), req)
	if err != nil {
		t.Fatal(err)
	}
	return pkt
}

func TestVerifyAccepts(t *testing.T) {
	f := newFixture(t)
	tests := []struct {
		name string
		key  keys.PrivateKey
		src  netip.Addr
		req  Request
		want Decision
	}{
		{"default grant", f.phone, src4, Request{Port: ssh},
			Decision{Client: "phone", Addr: src4, Port: ssh, TTL: 30 * time.Second}},
		{"v4-mapped source unmapped", f.phone, netip.MustParseAddr("::ffff:198.51.100.20"), Request{Port: ssh},
			Decision{Client: "phone", Addr: src4, Port: ssh, TTL: 30 * time.Second}},
		{"bound v4", f.laptop, src4, Request{Port: wireguard, Duration: 2 * time.Minute, BindAddr: src4},
			Decision{Client: "laptop", Addr: src4, Port: wireguard, TTL: 2 * time.Minute}},
		{"bound v4 from mapped source", f.laptop, netip.MustParseAddr("::ffff:198.51.100.20"), Request{Port: ssh, BindAddr: src4},
			Decision{Client: "laptop", Addr: src4, Port: ssh, TTL: 30 * time.Second}},
		{"bound v6", f.laptop, netip.MustParseAddr("2001:db8::7"), Request{Port: ssh, BindAddr: netip.MustParseAddr("2001:db8::7")},
			Decision{Client: "laptop", Addr: netip.MustParseAddr("2001:db8::7"), Port: ssh, TTL: 30 * time.Second}},
		{"zone stripped", f.phone, netip.MustParseAddr("fe80::1%eth0"), Request{Port: ssh},
			Decision{Client: "phone", Addr: netip.MustParseAddr("fe80::1"), Port: ssh, TTL: 30 * time.Second}},
		{"edge of window, past", f.phone, src4, Request{Port: ssh, Time: testTime.Add(-30 * time.Second)},
			Decision{Client: "phone", Addr: src4, Port: ssh, TTL: 30 * time.Second}},
		{"edge of window, future", f.phone, src4, Request{Port: ssh, Time: testTime.Add(30 * time.Second)},
			Decision{Client: "phone", Addr: src4, Port: ssh, TTL: 30 * time.Second}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := f.verifer.Verify(tt.src, f.seal(t, tt.key, tt.req))
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("got %+v, want %+v", got, tt.want)
			}
		})
	}
}

func TestVerifyRejects(t *testing.T) {
	f := newFixture(t)
	stranger := genKey(t)
	good := func() []byte { return f.seal(t, f.laptop, Request{Port: ssh}) }
	tests := []struct {
		name       string
		src        netip.Addr
		pkt        func() []byte
		opts       func(o *Options)
		want       error
		wantClient string
	}{
		{"invalid source", netip.Addr{}, good, nil, ErrMalformed, ""},
		{"short", src4, func() []byte { return good()[:100] }, nil, ErrMalformed, ""},
		{"long", src4, func() []byte { return append(good(), 0) }, nil, ErrMalformed, ""},
		{"garbage", src4, func() []byte { return make([]byte, PacketSize) }, nil, ErrDecrypt, ""},
		{"other server", src4, func() []byte {
			p, _ := Seal(f.laptop, genKey(t).Public(), Request{Port: ssh, Time: f.now})
			return p
		}, nil, ErrDecrypt, ""},
		{"unknown client", src4, func() []byte { return f.seal(t, stranger, Request{Port: ssh}) }, nil, ErrUnknownClient, ""},
		{"malformed payload from known client", src4, func() []byte {
			p, _ := encodePayload(Request{Port: ssh, Time: f.now})
			p[0] = 9
			return sealRaw(t, f.laptop, f.server.Public(), p[:])
		}, nil, ErrMalformed, "laptop"},
		{"stale", src4, func() []byte { return f.seal(t, f.laptop, Request{Port: ssh, Time: f.now.Add(-31 * time.Second)}) }, nil, ErrStale, "laptop"},
		{"future", src4, func() []byte { return f.seal(t, f.laptop, Request{Port: ssh, Time: f.now.Add(31 * time.Second)}) }, nil, ErrStale, "laptop"},
		{"epoch", src4, func() []byte { return f.seal(t, f.laptop, Request{Port: ssh, Time: time.Unix(0, 0)}) }, nil, ErrStale, "laptop"},
		{"far future", src4, func() []byte {
			p, _ := encodePayload(Request{Port: ssh, Time: f.now})
			for i := 8; i < 16; i++ {
				p[i] = 0x7f
			}
			return sealRaw(t, f.laptop, f.server.Public(), p[:])
		}, nil, ErrStale, "laptop"},
		{"not protected", src4, func() []byte { return f.seal(t, f.laptop, Request{Port: model.PortSpec{Proto: model.TCP, Port: 8080}}) }, nil, ErrNotProtected, "laptop"},
		{"protected but other proto", src4, func() []byte { return f.seal(t, f.laptop, Request{Port: model.PortSpec{Proto: model.UDP, Port: 22}}) }, nil, ErrNotProtected, "laptop"},
		{"not permitted", src4, func() []byte { return f.seal(t, f.phone, Request{Port: wireguard}) }, nil, ErrNotPermitted, "phone"},
		{"protected, allowed by nobody", src4, func() []byte { return f.seal(t, f.laptop, Request{Port: model.PortSpec{Proto: model.TCP, Port: 443}}) }, nil, ErrNotPermitted, "laptop"},
		{"bind mismatch", src4, func() []byte {
			return f.seal(t, f.laptop, Request{Port: ssh, BindAddr: netip.MustParseAddr("198.51.100.21")})
		}, nil, ErrBindMismatch, "laptop"},
		{"bind family mismatch", src4, func() []byte {
			return f.seal(t, f.laptop, Request{Port: ssh, BindAddr: netip.MustParseAddr("2001:db8::1")})
		}, nil, ErrBindMismatch, "laptop"},
		{"bind required", src4, good, func(o *Options) { o.RequireBindIP = true }, ErrBindRequired, "laptop"},
		{"zero time window", src4, func() []byte { return f.seal(t, f.laptop, Request{Port: ssh, Time: f.now.Add(-time.Second)}) }, func(o *Options) { o.TimeWindow = 0 }, ErrStale, "laptop"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := f.opts
			if tt.opts != nil {
				tt.opts(&o)
			}
			f.verifer.SetOptions(o)
			defer f.verifer.SetOptions(f.opts)
			_, err := f.verifer.Verify(tt.src, tt.pkt())
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			var ve *VerifyError
			if !errors.As(err, &ve) {
				t.Fatalf("err %T is not a *VerifyError", err)
			}
			if ve.Client != tt.wantClient {
				t.Fatalf("Client = %q, want %q", ve.Client, tt.wantClient)
			}
		})
	}
}

func TestVerifyReplay(t *testing.T) {
	f := newFixture(t)
	pkt := f.seal(t, f.laptop, Request{Port: ssh, BindAddr: src4})
	if _, err := f.verifer.Verify(src4, pkt); err != nil {
		t.Fatal(err)
	}
	_, err := f.verifer.Verify(src4, pkt)
	var ve *VerifyError
	if !errors.Is(err, ErrReplay) || !errors.As(err, &ve) || ve.Client != "laptop" || ve.Port != ssh {
		t.Fatalf("second Verify: %v", err)
	}
	f.now = f.now.Add(f.opts.TimeWindow)
	if _, err := f.verifer.Verify(src4, pkt); !errors.Is(err, ErrReplay) {
		t.Fatalf("replay at window edge: %v", err)
	}
	f.now = f.now.Add(time.Second)
	if _, err := f.verifer.Verify(src4, pkt); !errors.Is(err, ErrStale) {
		t.Fatalf("after window: %v", err)
	}
}

func TestVerifyStaleNotRecorded(t *testing.T) {
	f := newFixture(t)
	pkt := f.seal(t, f.laptop, Request{Port: ssh, Time: f.now.Add(40 * time.Second)})
	if _, err := f.verifer.Verify(src4, pkt); !errors.Is(err, ErrStale) {
		t.Fatalf("early: %v", err)
	}
	if n := f.verifer.replay.Len(); n != 0 {
		t.Fatalf("stale packet recorded, cache len %d", n)
	}
	f.now = f.now.Add(10 * time.Second)
	if _, err := f.verifer.Verify(src4, pkt); err != nil {
		t.Fatalf("in window: %v", err)
	}
	f.now = f.now.Add(69 * time.Second)
	if _, err := f.verifer.Verify(src4, pkt); !errors.Is(err, ErrStale) {
		t.Fatalf("late: %v", err)
	}
}

func TestVerifyReplayAcrossRefusals(t *testing.T) {
	f := newFixture(t)
	pkt := f.seal(t, f.phone, Request{Port: wireguard})
	for range 2 {
		if _, err := f.verifer.Verify(src4, pkt); !errors.Is(err, ErrNotPermitted) {
			t.Fatal(err)
		}
	}
	if n := f.verifer.replay.Len(); n != 0 {
		t.Fatalf("a refused packet used up a replay entry (len %d)", n)
	}
}

// An observer who injects a copy of a bound knock from its own address first must not burn the client's packet.
func TestVerifyInjectedBoundCopyDoesNotBurnEntry(t *testing.T) {
	f := newFixture(t)
	pkt := f.seal(t, f.laptop, Request{Port: ssh, BindAddr: src4})
	if _, err := f.verifer.Verify(netip.MustParseAddr("203.0.113.66"), pkt); !errors.Is(err, ErrBindMismatch) {
		t.Fatalf("injected copy: %v", err)
	}
	d, err := f.verifer.Verify(src4, pkt)
	if err != nil || d.Addr != src4 {
		t.Fatalf("original after the injected copy: %+v, %v", d, err)
	}
	if _, err := f.verifer.Verify(src4, pkt); !errors.Is(err, ErrReplay) {
		t.Fatalf("second original: %v", err)
	}
}

func TestVerifyClockStepBack(t *testing.T) {
	f := newFixture(t)
	pkt := f.seal(t, f.laptop, Request{Port: ssh})
	if _, err := f.verifer.Verify(src4, pkt); err != nil {
		t.Fatal(err)
	}
	// Two minutes later the entry is gone; then the clock steps back so the packet is fresh by its timestamp again.
	f.now = testTime.Add(2 * time.Minute)
	if _, err := f.verifer.Verify(src4, f.seal(t, f.laptop, Request{Port: ssh})); err != nil {
		t.Fatal(err)
	}
	f.now = testTime.Add(10 * time.Second)
	if _, err := f.verifer.Verify(src4, pkt); !errors.Is(err, ErrStale) {
		t.Fatalf("replay after a backwards clock step: %v, want ErrStale", err)
	}
	if _, err := f.verifer.Verify(src4, f.seal(t, f.laptop, Request{Port: ssh})); err != nil {
		t.Fatalf("new knock after the step: %v", err)
	}
}

func TestVerifyWindowShrink(t *testing.T) {
	f := newFixture(t)
	pkt := f.seal(t, f.laptop, Request{Port: ssh})
	if _, err := f.verifer.Verify(src4, pkt); err != nil {
		t.Fatal(err)
	}
	narrow := f.opts
	narrow.TimeWindow = 5 * time.Second
	f.verifer.SetOptions(narrow)
	f.now = testTime.Add(20 * time.Second)
	if _, err := f.verifer.Verify(src4, f.seal(t, f.laptop, Request{Port: ssh})); err != nil {
		t.Fatal(err)
	}
	f.verifer.SetOptions(f.opts)
	if _, err := f.verifer.Verify(src4, pkt); !errors.Is(err, ErrStale) {
		t.Fatalf("replay after shrinking and widening the window: %v, want ErrStale", err)
	}
}

func TestVerifyRestartGuard(t *testing.T) {
	f := newFixture(t)
	pkt := f.seal(t, f.laptop, Request{Port: ssh, Time: testTime.Add(-2 * time.Second)})
	restarted := NewVerifier(f.server, f.store, f.opts)
	if _, err := restarted.Verify(src4, pkt); !errors.Is(err, ErrStale) {
		t.Fatalf("knock stamped before the start: %v, want ErrStale", err)
	}
	f.now = testTime.Add(time.Second)
	if _, err := restarted.Verify(src4, f.seal(t, f.laptop, Request{Port: ssh})); err != nil {
		t.Fatalf("knock after the start: %v", err)
	}
}

func TestVerifierNeverPrintsPrivateKey(t *testing.T) {
	f := newFixture(t)
	secrets := []string{hex.EncodeToString(f.server[:]), f.server.Encode(), fmt.Sprintf("%v", [32]byte(f.server)), fmt.Sprintf("%#v", [32]byte(f.server))}
	var outs []string
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		outs = append(outs, fmt.Sprintf(verb, f.verifer))
	}
	type holder struct{ v *Verifier }
	outs = append(outs, fmt.Sprintf("%+v", holder{f.verifer}), fmt.Sprintf("%#v", holder{f.verifer}))
	var buf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&buf, nil), slog.NewJSONHandler(&buf, nil)} {
		slog.New(h).Info("x", "verifier", f.verifer)
	}
	outs = append(outs, buf.String())
	for _, out := range outs {
		for _, s := range secrets {
			if strings.Contains(out, s) {
				t.Fatalf("private key leaked in %q", out)
			}
		}
	}
	t.Log(outs[0])
}

func TestVerifyWindowIncreaseKeepsReplayEntries(t *testing.T) {
	f := newFixture(t)
	pkt := f.seal(t, f.laptop, Request{Port: ssh, Time: f.now.Add(30 * time.Second)})
	if _, err := f.verifer.Verify(src4, pkt); err != nil {
		t.Fatal(err)
	}
	wide := f.opts
	wide.TimeWindow = 10 * time.Minute
	f.verifer.SetOptions(wide)
	f.now = f.now.Add(9 * time.Minute)
	if _, err := f.verifer.Verify(src4, pkt); !errors.Is(err, ErrReplay) {
		t.Fatalf("err = %v, want ErrReplay", err)
	}
}

func TestVerifySetStore(t *testing.T) {
	f := newFixture(t)
	if _, err := f.verifer.Verify(src4, f.seal(t, f.phone, Request{Port: ssh})); err != nil {
		t.Fatal(err)
	}
	f.verifer.SetStore(writeStore(t, map[string]string{
		"laptop": `public_key = "` + f.laptop.Public().String() + `"
allow = ["tcp/22"]`,
	}))
	if _, err := f.verifer.Verify(src4, f.seal(t, f.phone, Request{Port: ssh})); !errors.Is(err, ErrUnknownClient) {
		t.Fatalf("removed client: %v", err)
	}
	if _, err := f.verifer.Verify(src4, f.seal(t, f.laptop, Request{Port: wireguard})); !errors.Is(err, ErrNotPermitted) {
		t.Fatalf("narrowed client: %v", err)
	}
	f.verifer.SetStore(nil)
	if _, err := f.verifer.Verify(src4, f.seal(t, f.laptop, Request{Port: ssh})); !errors.Is(err, ErrUnknownClient) {
		t.Fatalf("nil store: %v", err)
	}
}

func TestVerifySetOptionsCopiesProtected(t *testing.T) {
	f := newFixture(t)
	o := f.opts
	o.Protected = []model.PortSpec{ssh}
	f.verifer.SetOptions(o)
	o.Protected[0] = wireguard
	if _, err := f.verifer.Verify(src4, f.seal(t, f.laptop, Request{Port: ssh})); err != nil {
		t.Fatalf("caller's slice changed the verifier: %v", err)
	}
}

func TestGrantTTL(t *testing.T) {
	const s, m, h = time.Second, time.Minute, time.Hour
	tests := []struct {
		name                                  string
		requested, clientMax, deflt, globalMx time.Duration
		want                                  time.Duration
	}{
		{"requested", 5 * m, 0, 30 * s, h, 5 * m},
		{"default", 0, 0, 30 * s, h, 30 * s},
		{"client cap", 20 * m, 10 * m, 30 * s, h, 10 * m},
		{"global cap", 2 * h, 0, 30 * s, h, h},
		{"both caps, client lower", 2 * h, 10 * m, 30 * s, h, 10 * m},
		{"both caps, global lower", 2 * h, 3 * h, 30 * s, h, h},
		{"default capped by client", 0, 10 * s, 30 * s, h, 10 * s},
		{"default capped by global", 0, 0, 2 * h, h, h},
		{"no caps", 65535 * s, 0, 30 * s, 0, 65535 * s},
		{"minimum when default zero", 0, 0, 0, h, s},
		{"minimum when caps tiny", 30 * s, 100 * time.Millisecond, 30 * s, h, s},
		{"minimum when global tiny", 30 * s, 0, 30 * s, time.Millisecond, s},
		{"exactly one second", s, 0, 30 * s, h, s},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := grantTTL(tt.requested, tt.clientMax, tt.deflt, tt.globalMx); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestVerifyTTLFromPacket(t *testing.T) {
	f := newFixture(t)
	tests := []struct {
		name string
		key  keys.PrivateKey
		dur  time.Duration
		want time.Duration
	}{
		{"laptop capped at 10m", f.laptop, 30 * time.Minute, 10 * time.Minute},
		{"phone capped at 1h", f.phone, 65535 * time.Second, time.Hour},
		{"phone asks 1s", f.phone, time.Second, time.Second},
		{"phone default", f.phone, 0, 30 * time.Second},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := f.verifer.Verify(src4, f.seal(t, tt.key, Request{Port: ssh, Duration: tt.dur}))
			if err != nil {
				t.Fatal(err)
			}
			if d.TTL != tt.want {
				t.Fatalf("TTL = %v, want %v", d.TTL, tt.want)
			}
		})
	}
}

func TestVerifyConcurrent(t *testing.T) {
	f := newFixture(t)
	var now atomic.Int64
	now.Store(testTime.UnixNano())
	f.opts.Now = func() time.Time { return time.Unix(0, now.Load()) }
	f.verifer.SetOptions(f.opts)

	const workers, perWorker = 8, 40
	pkts := make([][]byte, workers*perWorker)
	for i := range pkts {
		pkts[i] = f.seal(t, f.laptop, Request{Port: ssh})
	}
	var accepted, replayed atomic.Int64
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := range pkts {
				p := pkts[(i+w*perWorker)%len(pkts)]
				_, err := f.verifer.Verify(src4, p)
				switch {
				case err == nil:
					accepted.Add(1)
				case errors.Is(err, ErrReplay):
					replayed.Add(1)
				default:
					t.Errorf("unexpected error: %v", err)
				}
				if i%50 == 0 {
					f.verifer.SetStore(f.store)
					f.verifer.SetOptions(f.opts)
				}
			}
		}(w)
	}
	wg.Wait()
	if accepted.Load() != int64(len(pkts)) || replayed.Load() != int64(len(pkts)*(workers-1)) {
		t.Fatalf("accepted %d replayed %d", accepted.Load(), replayed.Load())
	}
}

func BenchmarkVerify(b *testing.B) {
	f := newFixture(b)
	junk := make([]byte, PacketSize)
	for i := range junk {
		junk[i] = byte(i * 7)
	}
	stranger := f.seal(b, genKey(b), Request{Port: ssh})
	b.Run("junk", func(b *testing.B) {
		for b.Loop() {
			f.verifer.Verify(src4, junk)
		}
	})
	b.Run("unknown key", func(b *testing.B) {
		for b.Loop() {
			f.verifer.Verify(src4, stranger)
		}
	})
}
