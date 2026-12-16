package tui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/efefdev/kapand/internal/events"
)

type rect struct{ w, h int }

type layout struct {
	tiny, wide             bool
	counterRows            int
	grants, tarpit, events rect
}

// layout derives pane sizes; invariant: header(1) + counters + panes + footer(1) == height.
func (d dashboard) layout() layout {
	var l layout
	if d.width < minCols || d.height < minRows {
		l.tiny = true
		return l
	}
	l.wide = d.width >= wideCols
	l.counterRows = 2
	if d.height < 16 {
		l.counterRows = 1 // keeps three stacked panes at least 3 rows tall
	}
	avail := d.height - 2 - l.counterRows
	if l.wide {
		ev := max(3, avail*45/100)
		top := avail - ev
		if top < 3 {
			top, ev = 3, avail-3
		}
		half := d.width / 2
		l.grants = rect{half, top}
		l.tarpit = rect{d.width - half, top}
		l.events = rect{d.width, ev}
		return l
	}
	g := max(3, avail*3/10)
	ev := avail - 2*g
	if ev < 3 {
		ev = 3
		g = (avail - 3) / 2
	}
	l.grants = rect{d.width, g}
	l.tarpit = rect{d.width, avail - g - ev}
	l.events = rect{d.width, ev}
	return l
}

func hasHeader(h int) bool { return h-2 >= 3 }

func (d dashboard) visibleRows(p pane) int {
	l := d.layout()
	if l.tiny {
		return 1
	}
	var r rect
	switch p {
	case paneGrants:
		r = l.grants
	case paneTarpit:
		r = l.tarpit
	default:
		return max(1, l.events.h-2)
	}
	rows := r.h - 2
	if hasHeader(r.h) {
		rows--
	}
	return max(1, rows)
}

func (d dashboard) View() string {
	if d.width <= 0 || d.height <= 0 {
		return ""
	}
	l := d.layout()
	var out []string
	if l.tiny {
		out = d.summary()
	} else {
		out = append(out, d.header())
		out = append(out, d.counters(l.counterRows)...)
		switch {
		case d.help:
			out = append(out, d.box("Help", "", helpLines(d.styles), d.width, d.height-2-l.counterRows, true)...)
		case l.wide:
			g := d.grantsBox(l.grants)
			t := d.tarpitBox(l.tarpit)
			for i := range g {
				out = append(out, g[i]+t[i])
			}
			out = append(out, d.eventsBox(l.events)...)
		default:
			out = append(out, d.grantsBox(l.grants)...)
			out = append(out, d.tarpitBox(l.tarpit)...)
			out = append(out, d.eventsBox(l.events)...)
		}
		out = append(out, d.footer())
	}
	// Last-resort guard: whatever happened above, never exceed the terminal.
	if len(out) > d.height {
		out = out[:d.height]
	}
	for i, line := range out {
		out[i] = ansi.Truncate(line, d.width, "")
	}
	return strings.Join(out, "\n")
}

func (d dashboard) uptime() string {
	if !d.have {
		return "-"
	}
	return humanSecs(secsFloor(d.daemonNow().Sub(d.st.Started)))
}

func (d dashboard) indicator() string {
	switch {
	case d.err != nil:
		return d.styles.warn.Render("○ daemon unreachable — retrying: " + clean(d.err.Error()))
	case !d.have:
		return d.styles.dim.Render("○ connecting…")
	}
	return d.styles.accent.Render("● live")
}

func (d dashboard) header() string {
	s := d.styles
	left := s.accent.Bold(true).Render("kapand")
	if d.have {
		if v := versionLabel(d.st.Version); v != "" {
			left += " " + s.dim.Render(v)
		}
		left += s.dim.Render("  up ") + d.uptime()
		if ports := protectedList(d.st); ports != "" {
			left += s.dim.Render("  protects ") + ports
		}
	}
	right := d.indicator()
	if width(right) > d.width {
		return fit(right, d.width)
	}
	left = ansi.Truncate(left, max(0, d.width-width(right)-1), "…")
	gap := max(1, d.width-width(left)-width(right))
	return left + strings.Repeat(" ", gap) + right
}

func (d dashboard) footer() string {
	return ansi.Truncate(d.styles.dim.Render("q quit · tab focus · ↑↓ scroll · ? help"), d.width, "…")
}

func helpLines(s styles) []string {
	rows := [][2]string{
		{"q, esc, ctrl+c", "quit"},
		{"tab, shift+tab", "move focus between panes"},
		{"↑ ↓  k j", "scroll the focused pane"},
		{"pgup, pgdn", "scroll a page"},
		{"home, end", "jump to top / bottom"},
		{"?", "close this help (esc also closes it)"},
	}
	out := make([]string, 0, len(rows)+2)
	for _, r := range rows {
		out = append(out, s.accent.Render(fmt.Sprintf("%-16s", r[0]))+r[1])
	}
	out = append(out, "", s.dim.Render("Events follow the newest line until you scroll up."))
	return out
}

func (d dashboard) summary() []string {
	s := d.styles
	st := d.st
	lines := []string{s.accent.Bold(true).Render("kapand") + " " + s.dim.Render(versionLabel(st.Version)) + s.dim.Render(" up ") + d.uptime()}
	lines = append(lines, d.indicator())
	if d.have {
		if ports := protectedList(st); ports != "" {
			lines = append(lines, s.dim.Render("protects ")+ports)
		}
		lines = append(lines,
			fmt.Sprintf("grants %d  tarpit %d/%d", len(st.Grants), len(st.Tarpit), st.TarpitMax),
			fmt.Sprintf("knocks %d/%d/%d  drop %d", st.Counters.SPAAccepted, st.Counters.SPARejected, st.Counters.SPAReplayed, st.Counters.DroppedPackets),
			"held "+humanSecs(heldTotal(st, d.daemonNow())),
		)
	}
	lines = append(lines, s.dim.Render("q quit"))
	return lines
}

func (d dashboard) counters(rows int) []string {
	s, st := d.styles, d.st
	c := st.Counters
	dim := func(t string) string {
		if !d.have {
			return s.dim.Render(t)
		}
		return t
	}
	grants := strconv.Itoa(len(st.Grants))
	tarpit := fmt.Sprintf("%d/%d", len(st.Tarpit), st.TarpitMax)
	knocks := fmt.Sprintf("%d / %d / %d", c.SPAAccepted, c.SPARejected, c.SPAReplayed)
	dropped := strconv.FormatUint(c.DroppedPackets, 10)
	held := humanSecs(heldTotal(st, d.daemonNow()))
	if !d.have {
		grants, tarpit, knocks, dropped, held = "-", "-", "-", "-", "-"
	}

	if rows == 1 {
		pairs := [][2]string{{"grants", grants}, {"tarpit", tarpit}, {"knocks", strings.ReplaceAll(knocks, " ", "")}, {"dropped", dropped}, {"held", held}}
		parts := make([]string, len(pairs))
		for i, p := range pairs {
			parts[i] = s.dim.Render(p[0]+" ") + dim(p[1])
		}
		return []string{fit(strings.Join(parts, "   "), d.width)}
	}

	labels := []string{"grants", "tarpit", "knocks ok/rej/rpl", "dropped", "held"}
	if d.width >= wideCols {
		labels = []string{"open grants", "tarpit held / max", "knocks ok / rej / replayed", "dropped", "attacker time held"}
	}
	tarpitVal := tarpit
	widths := split(d.width, []int{2, 4, 5, 2, 3})
	if st.TarpitMax > 0 && d.have {
		if bw := min(12, widths[1]-1-width(tarpit)-1); bw >= 4 {
			filled := min(bw, (len(st.Tarpit)*bw+st.TarpitMax/2)/st.TarpitMax)
			tarpitVal += " " + s.accent.Render(strings.Repeat("━", filled)) + s.dim.Render(strings.Repeat("─", bw-filled))
		}
	}
	values := []string{grants, tarpitVal, knocks, dropped, held}
	var top, bottom strings.Builder
	for i, w := range widths {
		top.WriteString(fit(s.dim.Render(labels[i]), w-1) + " ")
		bottom.WriteString(fit(dim(values[i]), w-1) + " ")
	}
	return []string{fit(top.String(), d.width), fit(bottom.String(), d.width)}
}

func (d dashboard) box(title, info string, lines []string, w, h int, focused bool) []string {
	s := d.styles
	border := s.dim
	titleStyle := s.bold
	if focused {
		border, titleStyle = s.accent, s.accent.Bold(true)
	}
	inner := w - 2
	t := ansi.Truncate(" "+title+" ", max(0, inner-1), "…")
	top := border.Render("╭─") + titleStyle.Render(t) + border.Render(strings.Repeat("─", max(0, w-3-width(t)))+"╮")

	bottom := border.Render("╰" + strings.Repeat("─", inner) + "╯")
	if info != "" {
		it := " " + info + " "
		if width(it)+3 <= w {
			bottom = border.Render("╰"+strings.Repeat("─", w-3-width(it))) + s.dim.Render(it) + border.Render("─╯")
		}
	}

	out := make([]string, 0, h)
	out = append(out, top)
	bar := border.Render("│")
	for i := 0; i < h-2; i++ {
		line := ""
		if i < len(lines) {
			line = lines[i]
		}
		out = append(out, bar+" "+fit(line, w-4)+" "+bar)
	}
	return append(out, bottom)
}

// window picks the rows to show; when rows are hidden the last line is spent on "… and N more".
func window(n, avail, off int) (start, end, more int) {
	if n <= avail {
		return 0, n, 0
	}
	rows := max(avail-1, 0)
	start = max(0, min(off, n-rows))
	end = start + rows
	return start, end, n - end
}

func (d dashboard) grantsBox(r rect) []string {
	s := d.styles
	cw := r.w - 4
	grants := sortedGrants(d.st.Grants)
	now := d.daemonNow()
	rows := r.h - 2
	title := "Grants"
	if len(grants) > 0 {
		title += fmt.Sprintf(" (%d)", len(grants))
	}

	var lines []string
	info := ""
	if len(grants) == 0 {
		lines = []string{s.dim.Render("no open grants — all protected ports are closed")}
	} else {
		maxAddr := 0
		for _, g := range grants {
			maxAddr = max(maxAddr, width(addrString(g.Addr)))
		}
		const portW, leftW = 9, 8
		rest := cw - portW - leftW - 6 // two-space gaps between four columns
		addrW, clientW := 0, 0
		if rest >= 14 {
			addrW = min(maxAddr, max(rest*55/100, 7))
			clientW = rest - addrW
		} else {
			addrW = max(rest+2, 4) // client column dropped; its gap goes to the address
		}
		cells := func(a, p, c, l string) string {
			row := fit(a, addrW) + "  " + fit(p, portW) + "  "
			if clientW > 0 {
				row += fit(c, clientW) + "  "
			}
			return row + fit(l, leftW)
		}
		if hasHeader(r.h) {
			lines = append(lines, s.dim.Render(cells("ADDRESS", "PORT", "CLIENT", "LEFT")))
			rows--
		}
		start, end, more := window(len(grants), rows, d.scroll[paneGrants])
		for _, g := range grants[start:end] {
			row := cells(addrString(g.Addr), g.Port.String(), orDash(clean(g.Client)), humanSecs(secsCeil(g.Expires.Sub(now))))
			lines = append(lines, d.dataStyle(false).Render(row))
		}
		if more > 0 {
			lines = append(lines, s.dim.Render(fmt.Sprintf("… and %d more", more)))
		}
		if start > 0 || more > 0 {
			info = fmt.Sprintf("%d-%d/%d", start+1, end, len(grants))
		}
	}
	return d.box(title, info, lines, r.w, r.h, d.focus == paneGrants)
}

func (d dashboard) tarpitBox(r rect) []string {
	s := d.styles
	cw := r.w - 4
	conns := sortedTarpit(d.st.Tarpit)
	now := d.daemonNow()
	rows := r.h - 2
	title := "Tarpit"
	if len(conns) > 0 {
		title += fmt.Sprintf(" (%d)", len(conns))
	}

	var lines []string
	info := ""
	if len(conns) == 0 {
		lines = []string{s.dim.Render("nobody in the tarpit")}
	} else {
		maxAddr := 0
		for _, c := range conns {
			maxAddr = max(maxAddr, width(addrString(c.Addr)))
		}
		const portW, modeW, heldW, sentW = 5, 5, 8, 9
		// Narrow panes drop the mode and sent columns before the address.
		showMode, showSent := true, true
		fixed := func() int {
			n := portW + heldW + 4
			if showMode {
				n += modeW + 2
			}
			if showSent {
				n += sentW + 2
			}
			return n
		}
		if cw-fixed() < 12 {
			showSent = false
		}
		if cw-fixed() < 12 {
			showMode = false
		}
		addrW := max(min(maxAddr, cw-fixed()), 4)
		cells := func(a, p, m, h, b string) string {
			row := fit(a, addrW) + "  " + fit(p, portW) + "  "
			if showMode {
				row += fit(m, modeW) + "  "
			}
			row += fit(h, heldW)
			if showSent {
				row += "  " + fit(b, sentW)
			}
			return row
		}
		if hasHeader(r.h) {
			lines = append(lines, s.dim.Render(cells("ADDRESS", "PORT", "MODE", "HELD", "SENT")))
			rows--
		}
		start, end, more := window(len(conns), rows, d.scroll[paneTarpit])
		for _, c := range conns[start:end] {
			row := cells(addrString(c.Addr), strconv.Itoa(int(c.LocalPort)), orDash(clean(c.Mode)),
				humanSecs(secsFloor(now.Sub(c.Since))), humanBytes(c.BytesSent))
			lines = append(lines, d.dataStyle(false).Render(row))
		}
		if more > 0 {
			lines = append(lines, s.dim.Render(fmt.Sprintf("… and %d more", more)))
		}
		if start > 0 || more > 0 {
			info = fmt.Sprintf("%d-%d/%d", start+1, end, len(conns))
		}
	}
	return d.box(title, info, lines, r.w, r.h, d.focus == paneTarpit)
}

// dataStyle dims stale data; warn selects the attention colour, never when stale.
func (d dashboard) dataStyle(warn bool) lipgloss.Style {
	switch {
	case d.err != nil:
		return d.styles.dim
	case warn:
		return d.styles.warn
	}
	return lipgloss.NewStyle()
}

func (d dashboard) eventsBox(r rect) []string {
	s := d.styles
	cw := r.w - 4
	rows := r.h - 2
	n := len(d.evs)
	title := "Events"
	if n > 0 {
		title += fmt.Sprintf(" (%d)", n)
	}

	var lines []string
	info := ""
	if n == 0 {
		lines = []string{s.dim.Render("no events yet")}
	} else {
		off := max(0, min(d.scroll[paneEvents], max(0, n-rows)))
		end := n - off
		start := max(0, end-rows)
		visible := d.evs[start:end]

		maxAddr := 0
		for _, e := range visible {
			maxAddr = max(maxAddr, width(addrString(e.Addr)))
		}
		const kindW = 15
		addrW := min(maxAddr, max(7, cw-2-8-2-kindW-2-2-12))
		for _, e := range visible {
			lines = append(lines, d.eventRow(e, cw, addrW, kindW))
		}
		if start > 0 || off > 0 {
			info = fmt.Sprintf("%d-%d/%d", start+1, end, n)
		}
	}
	return d.box(title, info, lines, r.w, r.h, d.focus == paneEvents)
}

// eventRow marks replays and errors with "!" so they stand out under NO_COLOR.
func (d dashboard) eventRow(e events.Event, cw, addrW, kindW int) string {
	mark := " "
	style := d.dataStyle(false)
	switch e.Kind {
	case events.SPAReplay:
		mark, style = "!", d.dataStyle(true)
	case events.Error:
		mark = "!"
		style = d.styles.err
		if d.err != nil {
			style = d.styles.dim
		}
	}
	var parts []string
	if e.Port.Port != 0 {
		parts = append(parts, e.Port.String())
	}
	if e.Client != "" {
		parts = append(parts, clean(e.Client))
	}
	if e.Detail != "" {
		parts = append(parts, clean(e.Detail))
	}
	detailW := max(0, cw-2-8-2-kindW-2-addrW-2)
	row := mark + " " + e.Time.Local().Format("15:04:05") + "  " + fit(clean(string(e.Kind)), kindW) + "  " +
		fit(addrString(e.Addr), addrW) + "  " + fit(strings.Join(parts, " · "), detailW)
	return style.Render(fit(row, cw))
}
