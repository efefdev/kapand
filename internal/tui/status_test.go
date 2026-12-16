package tui

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/charmbracelet/x/ansi"
	"github.com/efefdev/kapand/internal/tui/loop"
)

func TestRenderStatusPlain(t *testing.T) {
	st := sampleStatus(3, 12)
	out := RenderStatus(st, 0, false)
	if strings.ContainsRune(out, 0x1b) {
		t.Fatal("color=false output contains ESC")
	}
	for _, r := range "╭╮╰╯│─" {
		if strings.ContainsRune(out, r) {
			t.Fatalf("box drawing %q in plain output", r)
		}
	}
	if out != RenderStatus(st, 0, false) {
		t.Fatal("output not deterministic")
	}
	want := []string{
		"kapand v0.1.0",
		"  uptime        3d 4h",
		"  protected     tcp/22, tcp/443",
		"  knocks        14 accepted, 3 rejected, 1 replayed",
		"  tarpit        12 held of 100, 340 accepted, 3 refused",
		"  tarpit sent   1.4 MiB",
		"  attacker time 1d 2h held",
		"  dropped       5123 packets on protected ports",
		"Grants (3)",
		"Tarpit (12 held of 100)",
	}
	for _, w := range want {
		found := false
		for _, l := range strings.Split(out, "\n") {
			if l == w {
				found = true
			}
		}
		if !found {
			t.Errorf("missing line %q in:\n%s", w, out)
		}
	}
	for _, l := range strings.Split(out, "\n") {
		if l != strings.TrimRight(l, " ") {
			t.Errorf("trailing spaces: %q", l)
		}
	}
}

func TestRenderStatusGrantsTable(t *testing.T) {
	out := RenderStatus(sampleStatus(3, 0), 0, false)
	lines := strings.Split(out, "\n")
	var table []string
	for i, l := range lines {
		if l == "Grants (3)" {
			table = lines[i+1 : i+5]
		}
	}
	if len(table) != 4 {
		t.Fatalf("no grants table:\n%s", out)
	}
	if !strings.HasPrefix(table[0], "  ADDRESS") || !strings.HasSuffix(table[0], "EXPIRES IN") {
		t.Errorf("header = %q", table[0])
	}
	if !strings.Contains(table[1], "10.0.0.3") || !strings.HasSuffix(table[1], "9m 58s") {
		t.Errorf("first row = %q", table[1])
	}
	col := strings.Index(table[0], "PORT")
	for _, row := range table[1:] {
		if !strings.HasPrefix(row[col:], "tcp/22") {
			t.Errorf("port column misaligned in %q", row)
		}
	}
}

func TestRenderStatusTarpitTopTen(t *testing.T) {
	out := RenderStatus(sampleStatus(0, 25), 0, false)
	if !strings.Contains(out, "... and 15 more") {
		t.Errorf("missing overflow line:\n%s", out)
	}
	i24, i15, i14 := strings.Index(out, "2224 "), strings.Index(out, "2215 "), strings.Index(out, "2214 ")
	if i24 < 0 || i15 < 0 || i14 >= 0 || i24 > i15 {
		t.Errorf("top-10 selection or order wrong (%d %d %d):\n%s", i24, i15, i14, out)
	}
}

func TestRenderStatusEmptyAndWidth(t *testing.T) {
	out := RenderStatus(sampleStatus(0, 0), 0, false)
	for _, w := range []string{"no open grants - all protected ports are closed", "nobody in the tarpit"} {
		if !strings.Contains(out, w) {
			t.Errorf("missing %q", w)
		}
	}
	for _, l := range strings.Split(RenderStatus(sampleStatus(5, 5), 30, false), "\n") {
		if width(l) > 30 {
			t.Errorf("line wider than 30: %q", l)
		}
	}
}

func TestRenderStatusSanitises(t *testing.T) {
	st := sampleStatus(1, 0)
	st.Grants[0].Client = "a\x1b[31mb"
	if strings.ContainsRune(RenderStatus(st, 0, false), 0x1b) {
		t.Error("client name escape leaked")
	}
}

func TestRenderStatusProtectedLabels(t *testing.T) {
	st := sampleStatus(0, 0)
	st.ProtectedNames = map[string]string{"tcp/22": "ssh", "tcp/9999": "stale"}
	out := RenderStatus(st, 0, false)
	if !strings.Contains(out, "  protected     tcp/22 (ssh), tcp/443\n") {
		t.Fatalf("labels missing:\n%s", out)
	}
}

func TestDashboardHeaderShowsProtectedLabels(t *testing.T) {
	d := newDashboard(context.Background(), fakeSource{})
	d.width, d.height, d.have = 120, 30, true
	d.st = sampleStatus(0, 0)
	d.st.ProtectedNames = map[string]string{"tcp/22": "ssh"}
	if h := ansi.Strip(d.header()); !strings.Contains(h, "protects tcp/22 (ssh), tcp/443") {
		t.Fatalf("header = %q", h)
	}
}

func TestExitError(t *testing.T) {
	live, cancelled := context.Background(), func() context.Context {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		return ctx
	}()
	if err := exitError(live, loop.ErrInterrupted); !errors.Is(err, ErrInterrupted) {
		t.Errorf("signal: err = %v", err)
	}
	if err := exitError(live, nil); err != nil {
		t.Errorf("quit: err = %v", err)
	}
	if err := exitError(cancelled, context.Canceled); err != nil {
		t.Errorf("cancel: err = %v", err)
	}
	if err := exitError(live, loop.ErrNotTerminal); !errors.Is(err, loop.ErrNotTerminal) {
		t.Errorf("not a terminal: err = %v", err)
	}
}
