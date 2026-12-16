package spa

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/efefdev/kapand/internal/keys"
	"github.com/efefdev/kapand/internal/model"
)

// replaySlack pads the replay retention to absorb timestamp rounding and clock skew between concurrent Verify calls.
const replaySlack = 5 * time.Second

// ReplayCapacity bounds the replay cache, about 34 MiB when full (135 bytes per entry). Reaching it means a registered key is being abused,
// so insertion fails closed. It is exported so the config validator can reject rate_limit/time_window combinations that reach it.
const ReplayCapacity = 1 << 18

// Options are the verification policy. Verifier applies no defaults: a zero TimeWindow rejects practically every packet.
type Options struct {
	TimeWindow    time.Duration    // accepted clock difference either way
	DefaultGrant  time.Duration    // grant length when the client asks for 0
	MaxGrant      time.Duration    // hard cap on every grant; 0 = no cap
	RequireBindIP bool             // reject packets without a bind address
	Protected     []model.PortSpec // ports SPA may open
	Now           func() time.Time // nil = time.Now
}

// Decision is the outcome of a successful verification.
type Decision struct {
	Client string         // client name
	Addr   netip.Addr     // address to open the port for: the packet's source, unmapped
	Port   model.PortSpec // port to open
	TTL    time.Duration  // how long to keep it open; at least 1s
}

// Verifier checks knock packets against the registered clients and the policy. It is safe for concurrent use.
type Verifier struct {
	priv   *keys.PrivateKey // a pointer, so formatting a Verifier prints an address, never the key
	pub    keys.PublicKey
	store  atomic.Pointer[keys.Store]
	opts   atomic.Pointer[Options]
	replay *ReplayCache
}

// NewVerifier returns a verifier for packets addressed to server.
func NewVerifier(server keys.PrivateKey, store *keys.Store, opts Options) *Verifier {
	start := time.Now()
	if opts.Now != nil {
		start = opts.Now()
	}
	v := &Verifier{
		priv:   &server,
		pub:    server.Public(),
		replay: NewReplayCache(ReplayCapacity, start),
	}
	v.store.Store(store)
	v.SetOptions(opts)
	return v
}

// Format prints the server's public key only.
func (v *Verifier) Format(f fmt.State, _ rune) { io.WriteString(f, v.String()) }

// String prints the server's public key only.
func (v *Verifier) String() string { return "spa.Verifier{server: " + v.pub.String() + "}" }

// LogValue keeps the private key out of structured logs.
func (v *Verifier) LogValue() slog.Value { return slog.StringValue(v.String()) }

// SetStore replaces the client registry, e.g. after a config reload. A nil
// store rejects every client.
func (v *Verifier) SetStore(s *keys.Store) { v.store.Store(s) }

// SetOptions replaces the policy, e.g. after a config reload.
func (v *Verifier) SetOptions(o Options) {
	o.Protected = slices.Clone(o.Protected)
	v.opts.Store(&o)
}

// ReplayRetention is the longest an accepted knock stays in the replay cache for a given time window
// while the wall clock runs forward: until its timestamp is older than the window plus slack.
func ReplayRetention(window time.Duration) time.Duration { return replayRetention(window) }

func replayRetention(window time.Duration) time.Duration {
	if window < 0 {
		window = 0
	}
	return 2*window + replaySlack
}

// Verify decides whether packet, received from src, grants access. Every failure returns a *VerifyError
// wrapping an Err* sentinel, and nothing is sent back to src.
func (v *Verifier) Verify(src netip.Addr, packet []byte) (Decision, error) {
	o := v.opts.Load()
	now := time.Now()
	if o.Now != nil {
		now = o.Now()
	}
	if !src.IsValid() {
		return Decision{}, verr(ErrMalformed, "invalid source address")
	}
	src = src.Unmap().WithZone("")

	clientKey, eph, payload, err := openNoise(*v.priv, v.pub, packet)
	if err != nil {
		return Decision{}, err
	}

	client, ok := v.store.Load().Lookup(clientKey)
	if !ok {
		return Decision{}, verr(ErrUnknownClient, "key %s", clientKey)
	}
	fail := func(kind error, port model.PortSpec, detail string) (Decision, error) {
		return Decision{}, &VerifyError{Err: kind, Client: client.Name, Port: port, Detail: detail}
	}

	req, err := decodePayload(payload)
	if err != nil {
		var ve *VerifyError
		if errors.As(err, &ve) {
			ve.Client = client.Name
		}
		return Decision{}, err
	}

	skew := now.Sub(req.Time) // saturates instead of overflowing
	if skew > o.TimeWindow || skew < -o.TimeWindow {
		return fail(ErrStale, req.Port, "clock difference "+skew.Round(time.Second).String())
	}

	// Stateless checks first: only a packet that will be granted may use up its replay entry.
	if !slices.Contains(o.Protected, req.Port) {
		return fail(ErrNotProtected, req.Port, req.Port.String())
	}
	if !slices.Contains(client.Allow, req.Port) {
		return fail(ErrNotPermitted, req.Port, req.Port.String())
	}
	if req.BindAddr.IsValid() {
		if req.BindAddr != src {
			return fail(ErrBindMismatch, req.Port, "packet bound to "+req.BindAddr.String()+", received from "+src.String())
		}
	} else if o.RequireBindIP {
		return fail(ErrBindRequired, req.Port, "")
	}

	switch err := v.replay.Add(eph, req.Time, now, o.TimeWindow); {
	case errors.Is(err, ErrStale):
		return fail(ErrStale, req.Port, "sent before the server started, or not newer than knocks it has already forgotten")
	case err != nil:
		return fail(err, req.Port, "")
	}

	return Decision{
		Client: client.Name,
		Addr:   src,
		Port:   req.Port,
		TTL:    grantTTL(req.Duration, client.MaxGrant, o.DefaultGrant, o.MaxGrant),
	}, nil
}

// grantTTL applies the grant policy: requested or default length, capped by per-client and global limits, at least one second.
func grantTTL(requested, clientMax, defaultGrant, globalMax time.Duration) time.Duration {
	ttl := requested
	if ttl == 0 {
		ttl = defaultGrant
	}
	if clientMax > 0 && ttl > clientMax {
		ttl = clientMax
	}
	if globalMax > 0 && ttl > globalMax {
		ttl = globalMax
	}
	if ttl < time.Second {
		ttl = time.Second
	}
	return ttl
}
