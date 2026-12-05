package loop

import (
	"strings"
	"testing"
	"time"
)

func TestBuildFrame(t *testing.T) {
	got := buildFrame("ab\nabcdef\n", 4, 5)
	want := "\x1b[H" + "ab\x1b[K" + "\r\nabcd" + "\r\n\x1b[K" + "\r\n\x1b[J"
	if got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
}

func TestBuildFrameNeverExceedsHeight(t *testing.T) {
	f := buildFrame(strings.Repeat("x\n", 50), 10, 5)
	if n := strings.Count(f, "\r\n"); n != 4 {
		t.Errorf("%d line breaks for a 5-row terminal", n)
	}
	if strings.Contains(f, "\x1b[J") {
		t.Error("a full screen has nothing below to erase")
	}
}

func TestBuildFrameWideRunesAndStyles(t *testing.T) {
	f := buildFrame("\x1b[31m日本語\x1b[0m", 4, 1)
	if !strings.Contains(f, "日本") || strings.Contains(f, "語") {
		t.Errorf("wide runes not cut at the width: %q", f)
	}
	if !strings.Contains(f, "\x1b[m") {
		t.Errorf("styled line must end with a reset: %q", f)
	}
}

func TestScreenSkipsUnchangedFrames(t *testing.T) {
	var s screen
	s.resize(10, 3)
	now := time.Unix(0, 0)
	if s.next("hello", now) == "" {
		t.Fatal("first frame must be written")
	}
	if f := s.next("hello", now.Add(time.Second)); f != "" {
		t.Errorf("unchanged frame written again: %q", f)
	}
	if s.next("world", now.Add(time.Second)) == "" {
		t.Error("changed frame not written")
	}
	s.resize(12, 3)
	if s.next("world", now.Add(2*time.Second)) == "" {
		t.Error("a resize must force a redraw")
	}
}

func TestScreenDelay(t *testing.T) {
	var s screen
	s.resize(10, 3)
	now := time.Unix(100, 0)
	if d := s.delay(now); d != 0 {
		t.Errorf("first frame delayed by %v", d)
	}
	s.next("a", now)
	if d := s.delay(now.Add(5 * time.Millisecond)); d <= 0 || d > frameInterval {
		t.Errorf("delay right after a frame = %v", d)
	}
	if d := s.delay(now.Add(frameInterval)); d != 0 {
		t.Errorf("delay after a full interval = %v", d)
	}
}
