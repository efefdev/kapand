package spa

import (
	"errors"
	"runtime"
	"testing"
	"time"
)

func id(n int) [32]byte {
	var b [32]byte
	b[0], b[1], b[2] = byte(n), byte(n>>8), byte(n>>16)
	return b
}

func TestReplayCache(t *testing.T) {
	t0 := testTime
	const w = 30 * time.Second // entries live until ts + 35s by the wall clock
	type step struct {
		id  int
		ts  time.Duration // packet timestamp
		now time.Duration // server wall clock
		err error
	}
	tests := []struct {
		name  string
		max   int
		steps []step
	}{
		{"fresh then replay", 10, []step{
			{1, 0, 0, nil},
			{1, 0, time.Second, ErrReplay},
			{2, 0, time.Second, nil},
		}},
		{"kept until the timestamp is out of the window", 10, []step{
			{1, 0, 0, nil},
			{1, 0, 35 * time.Second, ErrReplay},
			{1, 0, 36 * time.Second, ErrStale},
		}},
		{"full fails closed", 2, []step{
			{1, 1 * time.Second, 0, nil},
			{2, 1 * time.Second, 0, nil},
			{3, 1 * time.Second, time.Second, ErrReplayCacheFull},
			{1, 1 * time.Second, time.Second, ErrReplay},
		}},
		{"expiry frees room", 2, []step{
			{1, 1 * time.Second, 0, nil},
			{2, 30 * time.Second, 30 * time.Second, nil},
			{3, 61 * time.Second, 61 * time.Second, nil},
			{4, 62 * time.Second, 62 * time.Second, ErrReplayCacheFull},
			{2, 30 * time.Second, 62 * time.Second, ErrReplay},
		}},
		{"clock steps back after expiry", 10, []step{
			{1, 10 * time.Second, 10 * time.Second, nil},
			{2, 100 * time.Second, 100 * time.Second, nil},
			{1, 10 * time.Second, 20 * time.Second, ErrStale},
			{3, 21 * time.Second, 20 * time.Second, nil},
			{4, 101 * time.Second, 20 * time.Second, nil},
		}},
		{"start guard", 10, []step{
			{1, 0, 0, nil},
			{2, -time.Second, 0, ErrStale},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewReplayCache(tt.max, t0.Add(-time.Second))
			for i, s := range tt.steps {
				err := c.Add(id(s.id), t0.Add(s.ts), t0.Add(s.now), w)
				if !errors.Is(err, s.err) || (s.err == nil && err != nil) {
					t.Fatalf("step %d (id %d, ts %v, now %v): err=%v, want %v", i, s.id, s.ts, s.now, err, s.err)
				}
			}
		})
	}
}

func TestReplayCacheWindowShrink(t *testing.T) {
	c := NewReplayCache(10, testTime.Add(-time.Hour))
	if err := c.Add(id(1), testTime, testTime, 5*time.Minute); err != nil {
		t.Fatal(err)
	}
	// Under a 30s window the packet is stale after 35s; the entry goes and the floor keeps it out if the window widens again.
	now := testTime.Add(time.Minute)
	if err := c.Add(id(2), now, now, 30*time.Second); err != nil {
		t.Fatal(err)
	}
	if c.Len() != 1 {
		t.Fatalf("Len = %d, want 1 after the shrink", c.Len())
	}
	if err := c.Add(id(1), testTime, now, 5*time.Minute); !errors.Is(err, ErrStale) {
		t.Fatalf("forgotten packet under a widened window: %v, want ErrStale", err)
	}
}

func TestReplayCacheBoundedMemory(t *testing.T) {
	c := NewReplayCache(100, testTime.Add(-time.Hour))
	now := testTime
	for i := 0; i < 100_000; i++ {
		now = now.Add(100 * time.Millisecond)
		if err := c.Add(id(i), now, now, time.Second); err != nil {
			t.Fatalf("add %d: %v", i, err)
		}
	}
	if n := c.Len(); n > 80 {
		t.Fatalf("Len = %d after steady churn", n)
	}
	if n := len(c.buckets); n > 8 {
		t.Fatalf("%d buckets after steady churn", n)
	}
}

func TestReplayCacheMinimumSize(t *testing.T) {
	c := NewReplayCache(0, testTime.Add(-time.Hour))
	if err := c.Add(id(1), testTime, testTime, time.Minute); err != nil {
		t.Fatal(err)
	}
	if err := c.Add(id(2), testTime, testTime, time.Minute); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatal(err)
	}
}

func TestReplayCacheFullMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("allocates the full cache")
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	c := NewReplayCache(ReplayCapacity, testTime.Add(-time.Hour))
	for i := range ReplayCapacity {
		var k [32]byte
		k[0], k[1], k[2], k[3] = byte(i), byte(i>>8), byte(i>>16), byte(i>>24)
		ts := testTime.Add(time.Duration(i%65) * time.Second)
		if err := c.Add(k, ts, testTime, 30*time.Second); err != nil {
			t.Fatal(err)
		}
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	perEntry := float64(after.HeapAlloc-before.HeapAlloc) / ReplayCapacity
	t.Logf("full replay cache: %d entries, %.1f MiB, %.0f bytes per entry", c.Len(), float64(after.HeapAlloc-before.HeapAlloc)/(1<<20), perEntry)
	if perEntry > 160 {
		t.Errorf("%.0f bytes per entry", perEntry)
	}
	runtime.KeepAlive(c)
}
