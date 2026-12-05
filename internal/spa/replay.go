package spa

import (
	"sync"
	"time"
)

// ReplayCache remembers the ephemeral keys of accepted packets to detect replays.
// Only authenticated packets are added, and Add fails rather than evict entries when full.
type ReplayCache struct {
	mu     sync.Mutex
	retain time.Duration
	max    int
	seen   map[[32]byte]time.Time
	order  []replayEntry
}

type replayEntry struct {
	id [32]byte
	at time.Time
}

// NewReplayCache returns a cache that keeps each id for retain and holds at
// most max unexpired ids. max below 1 is treated as 1.
func NewReplayCache(retain time.Duration, max int) *ReplayCache {
	if max < 1 {
		max = 1
	}
	return &ReplayCache{retain: retain, max: max, seen: make(map[[32]byte]time.Time)}
}

// Add records id as seen at now. fresh is false if id was already present and
// unexpired. err is ErrReplayCacheFull when id is new but there is no room.
func (c *ReplayCache) Add(id [32]byte, now time.Time) (fresh bool, err error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.evictLocked(now)
	if at, ok := c.seen[id]; ok && !c.expiredLocked(at, now) {
		return false, nil
	}
	if _, ok := c.seen[id]; !ok && len(c.seen) >= c.max {
		// Insertion order may differ from time order if the clock stepped back.
		c.sweepLocked(now)
		if len(c.seen) >= c.max {
			return false, ErrReplayCacheFull
		}
	}
	c.seen[id] = now
	c.order = append(c.order, replayEntry{id: id, at: now})
	if len(c.order) > 2*c.max {
		c.compactLocked()
	}
	return true, nil
}

// Len returns the number of ids held, including expired ones not yet evicted.
func (c *ReplayCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

// raiseRetain lengthens the retention period and never shortens it, so earlier entries outlive the packets they could match.
func (c *ReplayCache) raiseRetain(d time.Duration) {
	c.mu.Lock()
	if d > c.retain {
		c.retain = d
	}
	c.mu.Unlock()
}

func (c *ReplayCache) expiredLocked(at, now time.Time) bool { return now.Sub(at) > c.retain }

func (c *ReplayCache) evictLocked(now time.Time) {
	i := 0
	for ; i < len(c.order); i++ {
		e := c.order[i]
		if !c.expiredLocked(e.at, now) {
			break
		}
		if at, ok := c.seen[e.id]; ok && at.Equal(e.at) {
			delete(c.seen, e.id)
		}
	}
	if i > 0 {
		c.order = append(c.order[:0:0], c.order[i:]...)
	}
}

func (c *ReplayCache) sweepLocked(now time.Time) {
	for id, at := range c.seen {
		if c.expiredLocked(at, now) {
			delete(c.seen, id)
		}
	}
	c.compactLocked()
}

func (c *ReplayCache) compactLocked() {
	kept := make([]replayEntry, 0, len(c.seen))
	for _, e := range c.order {
		if at, ok := c.seen[e.id]; ok && at.Equal(e.at) {
			kept = append(kept, e)
		}
	}
	c.order = kept
}
