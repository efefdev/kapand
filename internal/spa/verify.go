package spa

import (
	"errors"
	"net/netip"
	"slices"
	"sync/atomic"
	"time"

	"github.com/efefdev/kapand/internal/keys"
	"github.com/efefdev/kapand/internal/model"
)

// replaySlack pads the replay retention to absorb timestamp rounding and clock skew between concurrent Verify calls.
const replaySlack = 5 * time.Second

// ReplayCapacity bounds the replay cache. Reaching it means a registered key is being abused, so insertion fails closed.
// It is exported so the config validator can reject rate_limit/time_window combinations that reach it.
const ReplayCapacity = 1 << 16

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
	priv   keys.PrivateKey
	pub    keys.PublicKey
	store  atomic.Pointer[keys.Store]
	opts   atomic.Pointer[Options]
	replay *ReplayCache
}

// NewVerifier returns a verifier for packets addressed to server.
func NewVerifier(server keys.PrivateKey, store *keys.Store, opts Options) *Verifier {
	v := &Verifier{
		priv:   server,
		pub:    server.Public(),
		replay: NewReplayCache(0, ReplayCapacity),
	}
	v.store.Store(store)
	v.SetOptions(opts)
	return v
}

// SetStore replaces the client registry, e.g. after a config reload. A nil
// store rejects every client.
func (v *Verifier) SetStore(s *keys.Store) { v.store.Store(s) }

// SetOptions replaces the policy, e.g. after a config reload.
func (v *Verifier) SetOptions(o Options) {
	o.Protected = slices.Clone(o.Protected)
	// Raise retention before publishing a wider window, so no entry is outlived by a packet it must reject.
	v.replay.raiseRetain(replayRetention(o.TimeWindow))
	v.opts.Store(&o)
}

// ReplayRetention is how long an accepted knock stays in the replay cache for
// a given time window.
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

	clientKey, eph, payload, err := openNoise(v.priv, v.pub, packet)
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

	fresh, err := v.replay.Add(eph, now)
	if err != nil {
		return fail(ErrReplayCacheFull, req.Port, "")
	}
	if !fresh {
		return fail(ErrReplay, req.Port, "")
	}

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
