package loop

import (
	"strings"
	"time"

	"github.com/charmbracelet/x/ansi"
)

const (
	frameInterval = time.Second / 60

	enterScreen = "\x1b[?1049h\x1b[?25l\x1b[H\x1b[2J"
	leaveScreen = "\x1b[?25h\x1b[?1049l"
)

// buildFrame renders view as one write: cursor home, each line cut to the terminal width and cleared
// to its end, then everything below erased. It never emits more than h lines.
func buildFrame(view string, w, h int) string {
	lines := strings.Split(view, "\n")
	if len(lines) > h {
		lines = lines[:h]
	}
	var b strings.Builder
	b.WriteString("\x1b[H")
	for i, l := range lines {
		if i > 0 {
			b.WriteString("\r\n")
		}
		lw := ansi.StringWidth(l)
		if lw > w {
			l = ansi.Truncate(l, w, "")
			lw = ansi.StringWidth(l)
		}
		b.WriteString(l)
		if strings.IndexByte(l, 0x1b) >= 0 {
			b.WriteString("\x1b[m")
		}
		// At the last column the cursor waits to wrap and erasing would clear the final cell.
		if lw < w {
			b.WriteString("\x1b[K")
		}
	}
	if len(lines) < h {
		b.WriteString("\r\n\x1b[J")
	}
	return b.String()
}

// screen tracks what is on the terminal so unchanged frames are not written again.
type screen struct {
	w, h   int
	last   string
	lastAt time.Time
}

func (s *screen) resize(w, h int) {
	s.w, s.h = w, h
	s.last = ""
}

// next returns the bytes to write for view, or "" if the terminal already shows it.
func (s *screen) next(view string, now time.Time) string {
	f := buildFrame(view, s.w, s.h)
	if f == s.last {
		return ""
	}
	s.last, s.lastAt = f, now
	return f
}

// delay is how long to wait before the next frame so that frames are at least frameInterval apart.
func (s *screen) delay(now time.Time) time.Duration {
	return max(0, frameInterval-now.Sub(s.lastAt))
}
