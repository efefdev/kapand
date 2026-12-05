package tui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/efefdev/kapand/internal/model"
)

const statusTopN = 10

// RenderStatus renders the one-shot report for `kapan status`. color=false emits no escape sequences;
// width <= 0 leaves lines untouched.
func RenderStatus(st model.Status, width int, color bool) string {
	sty := plainStyles()
	if color {
		sty = newStyles(lipgloss.DefaultRenderer())
	}
	now := st.Now
	var lines []string
	add := func(s string) { lines = append(lines, s) }
	kv := func(label, value string) {
		add("  " + sty.dim.Render(fmt.Sprintf("%-14s", label)) + value)
	}

	head := "kapand"
	if v := versionLabel(st.Version); v != "" {
		head += " " + v
	}
	add(sty.accent.Bold(color).Render(head))
	kv("uptime", humanSecs(secsFloor(now.Sub(st.Started))))
	ports := make([]string, len(st.Protected))
	for i, p := range st.Protected {
		ports[i] = p.String()
	}
	kv("protected", orDash(strings.Join(ports, ", ")))
	add("")

	c := st.Counters
	add(sty.bold.Render("Counters"))
	kv("spa packets", fmt.Sprintf("%d received", c.SPAReceived))
	kv("knocks", fmt.Sprintf("%d accepted, %d rejected, %d replayed", c.SPAAccepted, c.SPARejected, c.SPAReplayed))
	kv("tarpit", fmt.Sprintf("%d held of %d, %d accepted, %d refused", len(st.Tarpit), st.TarpitMax, c.TarpitAccepted, c.TarpitRefused))
	kv("tarpit sent", humanBytes(c.TarpitBytesSent))
	kv("attacker time", humanSecs(heldTotal(st, now))+" held")
	kv("dropped", fmt.Sprintf("%d packets on protected ports", c.DroppedPackets))
	add("")

	grants := sortedGrants(st.Grants)
	add(sty.bold.Render(fmt.Sprintf("Grants (%d)", len(grants))))
	if len(grants) == 0 {
		add("  " + sty.dim.Render("no open grants - all protected ports are closed"))
	} else {
		rows := make([][]string, len(grants))
		for i, g := range grants {
			rows[i] = []string{addrString(g.Addr), g.Port.String(), orDash(clean(g.Client)), humanSecs(secsCeil(g.Expires.Sub(now)))}
		}
		lines = append(lines, table([]string{"ADDRESS", "PORT", "CLIENT", "EXPIRES IN"}, rows, sty)...)
	}
	add("")

	conns := sortedTarpit(st.Tarpit)
	add(sty.bold.Render(fmt.Sprintf("Tarpit (%d held of %d)", len(conns), st.TarpitMax)))
	if len(conns) == 0 {
		add("  " + sty.dim.Render("nobody in the tarpit"))
	} else {
		shown := conns
		if len(shown) > statusTopN {
			shown = shown[:statusTopN]
		}
		rows := make([][]string, len(shown))
		for i, t := range shown {
			rows[i] = []string{addrString(t.Addr), strconv.Itoa(int(t.LocalPort)), orDash(clean(t.Mode)),
				humanSecs(secsFloor(now.Sub(t.Since))), humanBytes(t.BytesSent)}
		}
		lines = append(lines, table([]string{"ADDRESS", "PORT", "MODE", "HELD", "SENT"}, rows, sty)...)
		if more := len(conns) - len(shown); more > 0 {
			add(fmt.Sprintf("  ... and %d more", more))
		}
	}

	if width > 0 {
		for i, l := range lines {
			lines[i] = ansi.Truncate(l, width, "…")
		}
	}
	return strings.Join(lines, "\n") + "\n"
}

// table pads every column except the last to its widest cell; the layout depends only on the data.
func table(header []string, rows [][]string, sty styles) []string {
	widths := make([]int, len(header))
	for i, h := range header {
		widths[i] = width(h)
	}
	for _, r := range rows {
		for i, cell := range r {
			if w := width(cell); w > widths[i] {
				widths[i] = w
			}
		}
	}
	line := func(cells []string, style func(string) string) string {
		var b strings.Builder
		b.WriteString("  ")
		for i, cell := range cells {
			if i == len(cells)-1 {
				b.WriteString(style(cell))
				break
			}
			b.WriteString(style(cell))
			b.WriteString(strings.Repeat(" ", widths[i]-width(cell)+2))
		}
		return b.String()
	}
	out := []string{line(header, func(s string) string { return sty.dim.Render(s) })}
	for _, r := range rows {
		out = append(out, line(r, func(s string) string { return s }))
	}
	return out
}
