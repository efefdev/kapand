package spa

import (
	"errors"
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
	type step struct {
		id        int
		at        time.Duration
		wantFresh bool
		wantErr   error
	}
	tests := []struct {
		name  string
		max   int
		steps []step
	}{
		{"fresh then replay", 10, []step{
			{1, 0, true, nil},
			{1, time.Second, false, nil},
			{2, time.Second, true, nil},
		}},
		{"replay until expiry", 10, []step{
			{1, 0, true, nil},
			{1, time.Minute, false, nil},
			{1, time.Minute + time.Nanosecond, true, nil},
			{1, time.Minute + 2*time.Nanosecond, false, nil},
		}},
		{"full fails closed", 2, []step{
			{1, 0, true, nil},
			{2, 0, true, nil},
			{3, time.Second, false, ErrReplayCacheFull},
			{1, time.Second, false, nil},
		}},
		{"expiry frees room", 2, []step{
			{1, 0, true, nil},
			{2, 30 * time.Second, true, nil},
			{3, 61 * time.Second, true, nil},
			{4, 62 * time.Second, false, ErrReplayCacheFull},
			{2, 62 * time.Second, false, nil},
		}},
		{"clock steps back", 2, []step{
			{1, 2 * time.Minute, true, nil},
			{2, 0, true, nil},
			{1, 0, false, nil},
			{3, 90 * time.Second, true, nil},
			{1, 90 * time.Second, false, nil},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := NewReplayCache(time.Minute, tt.max)
			for i, s := range tt.steps {
				fresh, err := c.Add(id(s.id), t0.Add(s.at))
				if fresh != s.wantFresh || !errors.Is(err, s.wantErr) {
					t.Fatalf("step %d (id %d at %v): fresh=%v err=%v, want %v %v", i, s.id, s.at, fresh, err, s.wantFresh, s.wantErr)
				}
			}
		})
	}
}

func TestReplayCacheBoundedMemory(t *testing.T) {
	c := NewReplayCache(time.Second, 100)
	now := testTime
	for i := 0; i < 100_000; i++ {
		now = now.Add(100 * time.Millisecond)
		if fresh, err := c.Add(id(i), now); !fresh || err != nil {
			t.Fatalf("add %d: %v %v", i, fresh, err)
		}
	}
	if n := c.Len(); n > 11 {
		t.Fatalf("Len = %d after steady churn", n)
	}
	if len(c.order) > 2*c.max {
		t.Fatalf("queue grew to %d", len(c.order))
	}
}

func TestReplayCacheMinimumSize(t *testing.T) {
	c := NewReplayCache(time.Minute, 0)
	if fresh, err := c.Add(id(1), testTime); !fresh || err != nil {
		t.Fatal(fresh, err)
	}
	if _, err := c.Add(id(2), testTime); !errors.Is(err, ErrReplayCacheFull) {
		t.Fatal(err)
	}
}
