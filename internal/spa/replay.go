package spa

import (
	"sync"
	"time"
)

// ReplayCache remembers the ephemeral keys of accepted packets to detect replays.
// An entry is kept until its packet's own timestamp is outside the time window by the wall clock,
// so neither a clock step nor a window change can make a forgotten packet fresh again: a packet
// whose timestamp is not newer than every forgotten one is refused. Add fails rather than evict live entries when full.
type ReplayCache struct {
	mu      sync.Mutex
	max     int
	seen    map[[32]byte]int64   // id -> packet timestamp, unix seconds
	buckets map[int64][][32]byte // packet timestamp -> ids
	floor   int64                // packets with a timestamp at or below this are refused
	swept   int64                // wall-clock second of the last sweep
}

// NewReplayCache returns a cache holding at most max ids. Packets with a timestamp at or before start are refused,
// so knocks captured before a restart cannot be replayed after it. max below 1 is treated as 1.
func NewReplayCache(max int, start time.Time) *ReplayCache {
	if max < 1 {
		max = 1
	}
	return &ReplayCache{
		max:     max,
		seen:    make(map[[32]byte]int64),
		buckets: make(map[int64][][32]byte),
		floor:   start.Unix(),
	}
}

// Add records id for a packet stamped ts, received at now with the given time window.
// It returns ErrReplay if id is held, ErrStale if ts is not newer than every forgotten or pre-start packet,
// and ErrReplayCacheFull if there is no room.
func (c *ReplayCache) Add(id [32]byte, ts, now time.Time, window time.Duration) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if s := now.Unix(); s != c.swept {
		c.sweepLocked(now, window)
	}
	if _, ok := c.seen[id]; ok {
		return ErrReplay
	}
	t := ts.Unix()
	if t <= c.floor {
		return ErrStale
	}
	if len(c.seen) >= c.max {
		return ErrReplayCacheFull
	}
	c.seen[id] = t
	c.buckets[t] = append(c.buckets[t], id)
	return nil
}

// Len returns the number of ids held.
func (c *ReplayCache) Len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.seen)
}

// sweepLocked forgets packets that are stale under window at now and raises the floor past them.
func (c *ReplayCache) sweepLocked(now time.Time, window time.Duration) {
	c.swept = now.Unix()
	limit := now.Add(-window - replaySlack).Unix()
	for t, ids := range c.buckets {
		if t >= limit {
			continue
		}
		for _, id := range ids {
			delete(c.seen, id)
		}
		delete(c.buckets, t)
		if t > c.floor {
			c.floor = t
		}
	}
}
