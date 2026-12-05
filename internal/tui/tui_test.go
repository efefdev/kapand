package tui

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/lipgloss"
	"github.com/efefdev/kapand/internal/events"
	"github.com/efefdev/kapand/internal/model"
	"github.com/efefdev/kapand/internal/tui/loop"
)

var (
	// The daemon clock is deliberately years away from the local clock; the dashboard must only use the daemon's.
	daemonT0 = time.Date(2020, 3, 4, 10, 0, 0, 0, time.UTC)
	localT0  = time.Date(2031, 1, 1, 12, 0, 0, 0, time.UTC)

	longV6     = netip.MustParseAddr("2001:db8:aaaa:bbbb:cccc:dddd:eeee:ffff")
	longClient = strings.Repeat("very-long-client-name-", 3) + "日本語のクライアント"
)

type fakeSource struct{}

func (fakeSource) Status(context.Context) (model.Status, error) { return model.Status{}, nil }
func (fakeSource) Events(context.Context) (<-chan events.Event, error) {
	return make(chan events.Event), nil
}

func newTestDash(w, h int) dashboard {
	d := newDashboard(context.Background(), fakeSource{})
	return send(d, loop.WindowSizeMsg{Width: w, Height: h})
}

func send(d dashboard, msg loop.Msg) dashboard {
	m, _ := d.Update(msg)
	return m.(dashboard)
}

func sendCmd(d dashboard, msg loop.Msg) (dashboard, loop.Cmd) {
	m, cmd := d.Update(msg)
	return m.(dashboard), cmd
}

func key(s string) loop.KeyMsg {
	switch s {
	case "tab":
		return loop.KeyMsg{Type: loop.KeyTab}
	case "shift+tab":
		return loop.KeyMsg{Type: loop.KeyShiftTab}
	case "up":
		return loop.KeyMsg{Type: loop.KeyUp}
	case "down":
		return loop.KeyMsg{Type: loop.KeyDown}
	case "pgup":
		return loop.KeyMsg{Type: loop.KeyPgUp}
	case "pgdown":
		return loop.KeyMsg{Type: loop.KeyPgDown}
	case "home":
		return loop.KeyMsg{Type: loop.KeyHome}
	case "end":
		return loop.KeyMsg{Type: loop.KeyEnd}
	case "esc":
		return loop.KeyMsg{Type: loop.KeyEsc}
	case "ctrl+c":
		return loop.KeyMsg{Type: loop.KeyCtrlC}
	}
	return loop.KeyMsg{Type: loop.KeyRunes, Runes: []rune(s)}
}

func sampleStatus(nGrants, nTarpit int) model.Status {
	st := model.Status{
		Version:   "0.1.0",
		Started:   daemonT0.Add(-(3*24*time.Hour + 4*time.Hour)),
		Now:       daemonT0,
		Protected: []model.PortSpec{{Proto: model.TCP, Port: 22}, {Proto: model.TCP, Port: 443}},
		TarpitMax: 100,
		Counters: model.Counters{
			SPAReceived: 120, SPAAccepted: 14, SPARejected: 3, SPAReplayed: 1,
			TarpitAccepted: 340, TarpitRefused: 3, TarpitBytesSent: 1500000,
			TarpitSeconds: 90000, DroppedPackets: 5123,
		},
	}
	for i := 0; i < nGrants; i++ {
		addr := netip.AddrFrom4([4]byte{10, 0, byte(i / 250), byte(i%250 + 1)})
		client := fmt.Sprintf("client-%d", i)
		if i == 0 {
			addr, client = longV6, longClient
		}
		st.Grants = append(st.Grants, model.Grant{
			Addr: addr, Port: model.PortSpec{Proto: model.TCP, Port: 22}, Client: client,
			Expires: daemonT0.Add(time.Duration(600-i) * time.Second),
		})
	}
	for i := 0; i < nTarpit; i++ {
		addr := netip.AddrFrom4([4]byte{203, 0, 113, byte(i%250 + 1)})
		if i == 0 {
			addr = longV6
		}
		st.Tarpit = append(st.Tarpit, model.TarpitConn{
			Addr: addr, LocalPort: uint16(2200 + i), Mode: "ssh",
			Since:     daemonT0.Add(-time.Duration(i+1) * time.Minute),
			BytesSent: uint64(1000 * (i + 1)),
		})
	}
	return st
}

func withStatus(d dashboard, st model.Status) dashboard {
	return send(d, statusMsg{st: st, at: localT0})
}

func sampleEvent(i int) events.Event {
	return events.Event{
		Time: daemonT0.Add(time.Duration(i) * time.Second), Kind: events.GrantIssued,
		Addr: netip.MustParseAddr("192.0.2.7"), Port: model.PortSpec{Proto: model.TCP, Port: 22},
		Client: "alice", Detail: fmt.Sprintf("event number %d", i),
	}
}

func TestStatusPopulatesPanes(t *testing.T) {
	d := withStatus(newTestDash(120, 40), sampleStatus(3, 3))
	v := d.View()
	for _, want := range []string{"kapand", "v0.1.0", "up 3d 4h", "● live", "Grants (3)", "Tarpit (3)", "Events",
		"tcp/22", "client-1", "client-2", "203.0.113.2", "ssh", "open grants", "14 / 3 / 1", "5123",
		"q quit", "? help"} {
		if !strings.Contains(v, want) {
			t.Errorf("view lacks %q\n%s", want, v)
		}
	}
	if !strings.Contains(v, "1d 1h") {
		t.Errorf("held total not humanised as 1d 1h\n%s", v)
	}
}

func TestSorting(t *testing.T) {
	d := withStatus(newTestDash(120, 40), sampleStatus(3, 3))
	v := d.View()
	if !(strings.Index(v, "client-2") < strings.Index(v, "client-1")) {
		t.Errorf("grants not sorted by soonest expiry\n%s", v)
	}
	if !(strings.Index(v, "203.0.113.3") < strings.Index(v, "203.0.113.2")) {
		t.Errorf("tarpit not sorted longest-held first\n%s", v)
	}
	g := sortedGrants(d.st.Grants)
	for i := 1; i < len(g); i++ {
		if g[i].Expires.Before(g[i-1].Expires) {
			t.Fatal("sortedGrants out of order")
		}
	}
}

func TestCountdownUsesDaemonClock(t *testing.T) {
	st := sampleStatus(0, 0)
	st.Grants = []model.Grant{{Addr: netip.MustParseAddr("10.1.1.1"), Port: model.PortSpec{Proto: model.TCP, Port: 22},
		Client: "bob", Expires: daemonT0.Add(90 * time.Second)}}
	d := withStatus(newTestDash(120, 40), st)
	if v := d.View(); !strings.Contains(v, "1m 30s") {
		t.Fatalf("want 1m 30s from daemon clock\n%s", v)
	}
	d = send(d, tickMsg(localT0.Add(10*time.Second)))
	if v := d.View(); !strings.Contains(v, "1m 20s") {
		t.Fatalf("want 1m 20s after a 10s tick\n%s", v)
	}
	d = send(d, tickMsg(localT0.Add(2*time.Minute)))
	if v := d.View(); !strings.Contains(v, " 0s") {
		t.Fatalf("expired grant should clamp to 0s\n%s", v)
	}
}

func TestEmptyStates(t *testing.T) {
	d := withStatus(newTestDash(120, 40), sampleStatus(0, 0))
	v := d.View()
	for _, want := range []string{"no open grants — all protected ports are closed", "nobody in the tarpit", "no events yet"} {
		if !strings.Contains(v, want) {
			t.Errorf("missing empty state %q\n%s", want, v)
		}
	}
}

func TestMoreRowsIndicator(t *testing.T) {
	d := withStatus(newTestDash(80, 24), sampleStatus(30, 30))
	v := d.View()
	if !strings.Contains(v, "… and ") || !strings.Contains(v, " more") {
		t.Errorf("expected '… and N more'\n%s", v)
	}
}

func TestNoLineExceedsTerminal(t *testing.T) {
	st := sampleStatus(40, 40)
	for _, w := range []int{40, 60, 80, 100, 160} {
		for _, h := range []int{10, 24, 50} {
			d := newTestDash(w, h)
			for _, scenario := range []string{"connecting", "data", "events", "unreachable", "help"} {
				switch scenario {
				case "data":
					d = withStatus(d, st)
				case "events":
					for i := 0; i < 60; i++ {
						e := sampleEvent(i)
						e.Addr, e.Client, e.Detail = longV6, longClient, strings.Repeat("detail ", 30)
						if i%7 == 0 {
							e.Kind = events.SPAReplay
						}
						d = send(d, eventMsg{ev: e})
					}
				case "unreachable":
					d = send(d, statusMsg{err: errors.New("dial unix /run/kapand.sock: " + strings.Repeat("connection refused ", 10))})
				case "help":
					d = send(d, key("?"))
				}
				lines := strings.Split(d.View(), "\n")
				if len(lines) > h {
					t.Errorf("%dx%d %s: %d lines > height", w, h, scenario, len(lines))
				}
				for i, l := range lines {
					if lw := lipgloss.Width(l); lw > w {
						t.Errorf("%dx%d %s line %d is %d wide: %q", w, h, scenario, i, lw, l)
					}
				}
			}
		}
	}
}

func TestLayoutFillsHeight(t *testing.T) {
	for _, w := range []int{60, 80, 100, 160} {
		for _, h := range []int{12, 13, 15, 16, 24, 50} {
			d := withStatus(newTestDash(w, h), sampleStatus(5, 5))
			if got := len(strings.Split(d.View(), "\n")); got != h {
				t.Errorf("%dx%d rendered %d lines", w, h, got)
			}
		}
	}
}

func TestUnreachableKeepsDataAndRecovers(t *testing.T) {
	d := withStatus(newTestDash(120, 40), sampleStatus(2, 1))
	d = send(d, statusMsg{err: errors.New("connection refused")})
	v := d.View()
	if !strings.Contains(v, "daemon unreachable — retrying: connection refused") {
		t.Errorf("no unreachable banner\n%s", v)
	}
	if !strings.Contains(v, "client-1") || !strings.Contains(v, "Grants (2)") {
		t.Errorf("old data should stay on screen\n%s", v)
	}
	d = withStatus(d, sampleStatus(2, 1))
	if v := d.View(); strings.Contains(v, "unreachable") || !strings.Contains(v, "● live") {
		t.Errorf("recovery should clear the banner\n%s", v)
	}
}

func TestUnreachableBeforeFirstData(t *testing.T) {
	d := newTestDash(120, 40)
	if !strings.Contains(d.View(), "connecting") {
		t.Error("expected connecting state")
	}
	d = send(d, statusMsg{err: errors.New("no such file")})
	v := d.View()
	if !strings.Contains(v, "daemon unreachable") || !strings.Contains(v, "no such file") {
		t.Errorf("unreachable before any data\n%s", v)
	}
}

func TestPollAndRetryCadence(t *testing.T) {
	d := withStatus(newTestDash(120, 40), sampleStatus(0, 0))
	d = send(d, tickMsg(localT0.Add(time.Second)))
	if !d.inflight {
		t.Fatal("healthy tick should start a poll")
	}
	d = send(d, statusMsg{err: errors.New("down")})
	d = send(d, tickMsg(localT0.Add(2*time.Second)))
	if d.inflight {
		t.Fatal("first tick after a failure should wait (retry every 2s)")
	}
	d = send(d, tickMsg(localT0.Add(3*time.Second)))
	if !d.inflight {
		t.Fatal("second tick after a failure should retry")
	}
}

func TestResubscribeAfterRecovery(t *testing.T) {
	d := withStatus(newTestDash(120, 40), sampleStatus(0, 0))
	ch := make(chan events.Event)
	d = send(d, eventsOpenMsg{ch: ch})
	d = send(d, eventsClosedMsg{ch: ch})
	if d.subscribed {
		t.Fatal("closed stream should clear subscribed")
	}
	d = send(d, statusMsg{err: errors.New("down")})
	var cmd loop.Cmd
	d, cmd = sendCmd(d, statusMsg{st: sampleStatus(0, 0), at: localT0})
	if cmd == nil || !d.subscribing {
		t.Fatal("recovery should re-subscribe to events")
	}
	if msg, ok := cmd().(eventsOpenMsg); !ok || msg.ch == nil {
		t.Fatal("subscribe command should open the stream")
	}
}

func TestStaleEventStreamIgnored(t *testing.T) {
	d := newTestDash(120, 40)
	cur := make(chan events.Event)
	old := make(chan events.Event)
	d = send(d, eventsOpenMsg{ch: cur})
	d = send(d, eventMsg{ev: sampleEvent(1), ch: old})
	if len(d.evs) != 0 {
		t.Fatal("event from a replaced stream must be dropped")
	}
	d = send(d, eventMsg{ev: sampleEvent(1), ch: cur})
	if len(d.evs) != 1 {
		t.Fatal("event from the live stream must be kept")
	}
}

func TestEventBufferCap(t *testing.T) {
	d := newTestDash(120, 40)
	for i := 0; i < 650; i++ {
		d = send(d, eventMsg{ev: sampleEvent(i)})
	}
	if len(d.evs) != maxEvents {
		t.Fatalf("buffer holds %d, want %d", len(d.evs), maxEvents)
	}
	if got := d.evs[0].Detail; got != "event number 150" {
		t.Errorf("oldest kept = %q, want event number 150", got)
	}
	if v := d.View(); !strings.Contains(v, "event number 649") {
		t.Errorf("newest event should be visible at the bottom\n%s", v)
	}
}

func TestReplayAndErrorEventsMarked(t *testing.T) {
	d := newTestDash(120, 40)
	r := sampleEvent(1)
	r.Kind = events.SPAReplay
	e := sampleEvent(2)
	e.Kind = events.Error
	d = send(d, eventMsg{ev: sampleEvent(0)})
	d = send(d, eventMsg{ev: r})
	d = send(d, eventMsg{ev: e})
	var marked, plain int
	for _, l := range strings.Split(d.View(), "\n") {
		switch {
		case strings.Contains(l, "spa_replay") || strings.Contains(l, "error  "):
			if strings.Contains(l, "! ") {
				marked++
			}
		case strings.Contains(l, "grant_issued"):
			if !strings.Contains(l, "! ") {
				plain++
			}
		}
	}
	if marked != 2 || plain != 1 {
		t.Errorf("marked=%d plain=%d", marked, plain)
	}
}

func TestEventTimeFormat(t *testing.T) {
	d := newTestDash(120, 40)
	e := sampleEvent(5)
	d = send(d, eventMsg{ev: e})
	if want := e.Time.Local().Format("15:04:05"); !strings.Contains(d.View(), want) {
		t.Errorf("missing HH:MM:SS %s", want)
	}
}

func TestControlCharactersSanitised(t *testing.T) {
	st := sampleStatus(1, 0)
	st.Grants[0].Client = "evil\x1b[2J\x07name\nline"
	d := withStatus(newTestDash(120, 40), st)
	e := sampleEvent(1)
	e.Detail = "x\x1b]0;pwn\x07y"
	d = send(d, eventMsg{ev: e})
	if strings.ContainsRune(d.View(), 0x1b) || strings.ContainsRune(d.View(), 0x07) {
		t.Error("control characters leaked into the view")
	}
}

func TestFocusKeys(t *testing.T) {
	d := newTestDash(120, 40)
	if d.focus != paneGrants {
		t.Fatal("initial focus should be grants")
	}
	d = send(d, key("tab"))
	d = send(d, key("tab"))
	if d.focus != paneEvents {
		t.Fatalf("focus = %d, want events", d.focus)
	}
	d = send(d, key("tab"))
	if d.focus != paneGrants {
		t.Fatal("tab should wrap")
	}
	d = send(d, key("shift+tab"))
	if d.focus != paneEvents {
		t.Fatal("shift+tab should wrap backwards")
	}
}

func TestScrollTablesAndEvents(t *testing.T) {
	d := withStatus(newTestDash(80, 24), sampleStatus(30, 30))
	rows := d.visibleRows(paneGrants)
	maxS := d.maxScroll(paneGrants)
	if maxS != 30-(rows-1) {
		t.Fatalf("maxScroll = %d, rows = %d", maxS, rows)
	}
	for _, k := range []string{"down", "j"} {
		d = send(d, key(k))
	}
	if d.scroll[paneGrants] != 2 {
		t.Errorf("scroll after two downs = %d", d.scroll[paneGrants])
	}
	d = send(d, key("k"))
	d = send(d, key("up"))
	d = send(d, key("up"))
	if d.scroll[paneGrants] != 0 {
		t.Errorf("scroll must clamp at 0, got %d", d.scroll[paneGrants])
	}
	d = send(d, key("end"))
	if d.scroll[paneGrants] != maxS {
		t.Errorf("end -> %d, want %d", d.scroll[paneGrants], maxS)
	}
	if v := d.View(); !strings.Contains(v, fmt.Sprintf("%d-30/30", maxS+1)) {
		t.Errorf("range info missing at end\n%s", v)
	}
	d = send(d, key("home"))
	d = send(d, key("pgdown"))
	if d.scroll[paneGrants] != rows-1 {
		t.Errorf("pgdown moved %d, want %d", d.scroll[paneGrants], rows-1)
	}
	d = send(d, key("pgup"))
	if d.scroll[paneGrants] != 0 {
		t.Error("pgup should return to top")
	}

	for i := 0; i < 100; i++ {
		d = send(d, eventMsg{ev: sampleEvent(i)})
	}
	d = send(d, key("shift+tab"))
	d = send(d, key("up"))
	d = send(d, key("up"))
	if d.scroll[paneEvents] != 2 {
		t.Fatalf("events scroll = %d", d.scroll[paneEvents])
	}
	before := d.View()
	if strings.Contains(before, "event number 99") {
		t.Error("scrolled-up view should hide the newest event")
	}
	d = send(d, eventMsg{ev: sampleEvent(100)})
	if d.scroll[paneEvents] != 3 {
		t.Errorf("new event while scrolled up should keep position, scroll=%d", d.scroll[paneEvents])
	}
	d = send(d, key("end"))
	if d.scroll[paneEvents] != 0 || !strings.Contains(d.View(), "event number 100") {
		t.Error("end should resume following the tail")
	}
	d = send(d, key("home"))
	if d.scroll[paneEvents] != d.maxScroll(paneEvents) || d.scroll[paneEvents] == 0 {
		t.Error("home should jump to the oldest event")
	}
}

func TestScrollClampsWhenDataShrinks(t *testing.T) {
	d := withStatus(newTestDash(80, 24), sampleStatus(30, 0))
	d = send(d, key("end"))
	d = withStatus(d, sampleStatus(2, 0))
	if d.scroll[paneGrants] != 0 {
		t.Errorf("scroll = %d after shrink", d.scroll[paneGrants])
	}
}

func TestQuitKeys(t *testing.T) {
	for _, k := range []string{"q", "ctrl+c", "esc"} {
		d := newTestDash(120, 40)
		_, cmd := d.Update(key(k))
		if cmd == nil {
			t.Fatalf("%s: no command", k)
		}
		if _, ok := cmd().(loop.QuitMsg); !ok {
			t.Errorf("%s did not quit", k)
		}
	}
}

func TestHelpOverlay(t *testing.T) {
	d := withStatus(newTestDash(100, 30), sampleStatus(2, 2))
	d = send(d, key("?"))
	v := d.View()
	if !strings.Contains(v, "move focus between panes") || strings.Contains(v, "Grants (") {
		t.Errorf("help overlay not shown\n%s", v)
	}
	d2, cmd := d.Update(key("esc"))
	if cmd != nil {
		t.Error("esc inside help should only close help")
	}
	if strings.Contains(d2.(dashboard).View(), "move focus") {
		t.Error("help should be closed")
	}
	d = send(d, key("?"))
	if strings.Contains(d.View(), "move focus") {
		t.Error("? should toggle help off")
	}
}

func TestTinyTerminalSummary(t *testing.T) {
	for _, sz := range [][2]int{{59, 40}, {120, 11}, {40, 10}, {20, 5}} {
		d := withStatus(newTestDash(sz[0], sz[1]), sampleStatus(3, 2))
		v := d.View()
		if strings.ContainsAny(v, "╭╮╰╯│") {
			t.Errorf("%v: boxes in tiny mode\n%s", sz, v)
		}
		if sz[1] >= 5 && !strings.Contains(v, "grants 3") {
			t.Errorf("%v: summary lacks grants\n%s", sz, v)
		}
		if !strings.Contains(v, "kapand") {
			t.Errorf("%v: no title", sz)
		}
	}
}

func TestResponsiveLayout(t *testing.T) {
	st := sampleStatus(3, 3)
	wide := withStatus(newTestDash(120, 30), st).View()
	narrow := withStatus(newTestDash(80, 30), st).View()
	hasSideBySide := func(v string) bool {
		for _, l := range strings.Split(v, "\n") {
			if strings.Contains(l, "Grants") && strings.Contains(l, "Tarpit") {
				return true
			}
		}
		return false
	}
	if !hasSideBySide(wide) {
		t.Errorf("wide layout should place panes side by side\n%s", wide)
	}
	if hasSideBySide(narrow) {
		t.Errorf("narrow layout should stack panes\n%s", narrow)
	}
}

func TestInitReturnsCommands(t *testing.T) {
	d := newDashboard(context.Background(), fakeSource{})
	if d.Init() == nil {
		t.Fatal("Init must start polling")
	}
}

func TestDemoRender(t *testing.T) {
	st := sampleStatus(5, 14)
	st.Grants[1].Client = "alice-laptop"
	st.Grants[2].Client = "ci-runner"
	d := withStatus(newTestDash(120, 40), st)
	for i := 0; i < 14; i++ {
		e := sampleEvent(i)
		switch i % 5 {
		case 1:
			e.Kind, e.Addr, e.Client, e.Detail = events.TarpitOpened, netip.MustParseAddr("203.0.113.9"), "", "ssh"
		case 2:
			e.Kind, e.Addr, e.Client, e.Detail = events.SPARejected, netip.MustParseAddr("198.51.100.4"), "", "unknown key"
		case 3:
			e.Kind, e.Detail = events.SPAReplay, "nonce already seen"
		case 4:
			e.Kind, e.Addr, e.Port, e.Client, e.Detail = events.Error, netip.Addr{}, model.PortSpec{}, "", "nftables: set update failed"
		}
		d = send(d, eventMsg{ev: e})
	}
	t.Logf("\n%s", d.View())
	t.Logf("\n--- 80x24 ---\n%s", withStatus(newTestDash(80, 24), st).View())
	t.Logf("\n--- unreachable 100x16 ---\n%s", send(withStatus(newTestDash(100, 16), st), statusMsg{err: errors.New("connect: connection refused")}).View())
}

func TestAddressZonesSanitised(t *testing.T) {
	evil := netip.MustParseAddr("fe80::1%\x1b[31mX\a")
	st := sampleStatus(2, 2)
	st.Grants[0].Addr = evil
	st.Tarpit[0].Addr = evil
	d := withStatus(newTestDash(160, 40), st)
	e := sampleEvent(1)
	e.Addr = evil
	d = send(d, eventMsg{ev: e})
	for name, out := range map[string]string{"dashboard": d.View(), "status": RenderStatus(st, 0, false)} {
		if strings.ContainsRune(out, 0x1b) || strings.ContainsRune(out, 0x07) {
			t.Errorf("%s: control character from an address zone leaked", name)
		}
	}
}
