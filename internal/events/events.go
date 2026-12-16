// Package events is kapand's in-process event bus.
// Publishing never blocks: a slow subscriber loses events.
package events

import (
	"net/netip"
	"slices"
	"sync"
	"time"

	"github.com/efefdev/kapand/internal/model"
)

// Kind identifies an event type.
type Kind string

// Event kinds.
const (
	DaemonStarted  Kind = "daemon_started"
	DaemonStopping Kind = "daemon_stopping"
	GrantIssued    Kind = "grant_issued"  // valid knock
	GrantRevoked   Kind = "grant_revoked" // operator revoked
	SPARejected    Kind = "spa_rejected"  // invalid or refused knock
	SPAReplay      Kind = "spa_replay"    // authentic packet seen twice
	TarpitOpened   Kind = "tarpit_opened"
	TarpitClosed   Kind = "tarpit_closed"
	TarpitPressure Kind = "tarpit_pressure" // fill threshold crossed
	ConfigReloaded Kind = "config_reloaded"
	Error          Kind = "error"
)

var kinds = []Kind{
	DaemonStarted, DaemonStopping, GrantIssued, GrantRevoked, SPARejected, SPAReplay,
	TarpitOpened, TarpitClosed, TarpitPressure, ConfigReloaded, Error,
}

// Kinds returns every event kind.
func Kinds() []Kind { return slices.Clone(kinds) }

// Valid reports whether k is a known event kind.
func (k Kind) Valid() bool { return slices.Contains(kinds, k) }

// Event is one occurrence; only fields relevant to Kind are set.
type Event struct {
	Time   time.Time      `json:"time"`
	Kind   Kind           `json:"kind"`
	Addr   netip.Addr     `json:"addr,omitzero"`
	Port   model.PortSpec `json:"port,omitzero"`
	Client string         `json:"client,omitempty"` // key name
	Detail string         `json:"detail,omitempty"`
}

// Bus fans events out to subscribers; use New to create one.
type Bus struct {
	mu   sync.RWMutex
	subs map[*Subscription]struct{}
}

// New returns an empty bus.
func New() *Bus { return &Bus{subs: make(map[*Subscription]struct{})} }

// Subscription is a buffered view of the bus.
type Subscription struct {
	C    <-chan Event
	ch   chan Event
	bus  *Bus
	once sync.Once
}

// Subscribe returns a subscription buffering up to buf events; overflow is dropped.
func (b *Bus) Subscribe(buf int) *Subscription {
	if buf < 1 {
		buf = 1
	}
	ch := make(chan Event, buf)
	s := &Subscription{C: ch, ch: ch, bus: b}
	b.mu.Lock()
	b.subs[s] = struct{}{}
	b.mu.Unlock()
	return s
}

// Close removes the subscription and closes its channel; it is idempotent.
func (s *Subscription) Close() {
	s.once.Do(func() {
		s.bus.mu.Lock()
		delete(s.bus.subs, s)
		close(s.ch)
		s.bus.mu.Unlock()
	})
}

// Publish delivers e to every subscriber without blocking, stamping a zero Time.
func (b *Bus) Publish(e Event) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	b.mu.RLock()
	for s := range b.subs {
		select {
		case s.ch <- e:
		default:
		}
	}
	b.mu.RUnlock()
}
