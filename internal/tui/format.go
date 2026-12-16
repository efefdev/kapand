package tui

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/charmbracelet/x/ansi"
	"github.com/efefdev/kapand/internal/model"
)

// clean makes a daemon-supplied string safe to print: client names and event details are attacker-influenced,
// so control characters and bidi overrides must never reach the terminal.
func clean(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || (r >= 0x7f && r <= 0x9f) || unicode.Is(unicode.Cf, r):
			b.WriteByte('?')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func width(s string) int { return ansi.StringWidth(s) }

// fit truncates s to w display cells with an ellipsis, or pads it with spaces to exactly w.
func fit(s string, w int) string {
	if w <= 0 {
		return ""
	}
	if width(s) > w {
		s = ansi.Truncate(s, w, "…")
	}
	if pad := w - width(s); pad > 0 {
		s += strings.Repeat(" ", pad)
	}
	return s
}

// secsFloor rounds down and secsCeil up, so a countdown never shows 0s while the grant is still open.
func secsFloor(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return int64(d / time.Second)
}

func secsCeil(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return int64((d + time.Second - 1) / time.Second)
}

// humanSecs renders a span with at most two units: 42s, 4m 05s, 3h 05m, 3d 4h.
func humanSecs(s int64) string {
	switch {
	case s < 60:
		return fmt.Sprintf("%ds", s)
	case s < 3600:
		return fmt.Sprintf("%dm %02ds", s/60, s%60)
	case s < 86400:
		return fmt.Sprintf("%dh %02dm", s/3600, s%3600/60)
	default:
		return fmt.Sprintf("%dd %dh", s/86400, s%86400/3600)
	}
}

func humanBytes(n uint64) string {
	if n < 1024 {
		return strconv.FormatUint(n, 10) + " B"
	}
	f := float64(n)
	for _, u := range []string{"KiB", "MiB", "GiB", "TiB"} {
		f /= 1024
		if f < 1024 || u == "TiB" {
			return fmt.Sprintf("%.1f %s", f, u)
		}
	}
	return ""
}

// addrString goes through clean because a zone may hold arbitrary bytes.
func addrString(a netip.Addr) string {
	if !a.IsValid() {
		return "-"
	}
	return clean(a.String())
}

func versionLabel(v string) string {
	v = clean(v)
	if v != "" && v[0] >= '0' && v[0] <= '9' {
		return "v" + v
	}
	return v
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// split divides total cells between parts by weight; the last part absorbs the rounding remainder.
func split(total int, weights []int) []int {
	sum := 0
	for _, w := range weights {
		sum += w
	}
	out := make([]int, len(weights))
	used := 0
	for i, w := range weights {
		if i == len(weights)-1 {
			out[i] = total - used
			break
		}
		out[i] = total * w / sum
		used += out[i]
	}
	return out
}

// protectedList joins the protected ports with their labels, cleaned for terminal output.
func protectedList(st model.Status) string {
	ports := make([]string, len(st.Protected))
	for i, p := range st.Protected {
		ports[i] = clean(st.PortLabel(p))
	}
	return strings.Join(ports, ", ")
}
