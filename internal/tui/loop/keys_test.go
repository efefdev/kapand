package loop

import (
	"reflect"
	"strings"
	"testing"
)

func names(ks []KeyMsg) []string {
	out := []string{}
	for _, k := range ks {
		out = append(out, k.String())
	}
	return out
}

func decodeAll(in string) []string {
	var d decoder
	ks := d.feed([]byte(in))
	return names(append(ks, d.flush()...))
}

var keyCases = []struct {
	in   string
	want []string
}{
	{"q", []string{"q"}},
	{"k", []string{"k"}},
	{"j", []string{"j"}},
	{"?", []string{"?"}},
	{" ", []string{" "}},
	{"\x03", []string{"ctrl+c"}},
	{"\t", []string{"tab"}},
	{"\r", []string{"enter"}},
	{"\x7f", []string{"backspace"}},
	{"\x1b[Z", []string{"shift+tab"}},
	{"\x1b", []string{"esc"}},
	{"\x1b[A", []string{"up"}},
	{"\x1b[B", []string{"down"}},
	{"\x1b[C", []string{"right"}},
	{"\x1b[D", []string{"left"}},
	{"\x1bOA", []string{"up"}},
	{"\x1bOB", []string{"down"}},
	{"\x1bOC", []string{"right"}},
	{"\x1bOD", []string{"left"}},
	{"\x1b[5~", []string{"pgup"}},
	{"\x1b[6~", []string{"pgdown"}},
	{"\x1b[H", []string{"home"}},
	{"\x1b[F", []string{"end"}},
	{"\x1bOH", []string{"home"}},
	{"\x1bOF", []string{"end"}},
	{"\x1b[1~", []string{"home"}},
	{"\x1b[7~", []string{"home"}},
	{"\x1b[4~", []string{"end"}},
	{"\x1b[8~", []string{"end"}},
	{"\x1b[3~", []string{"delete"}},
	{"\x1bq", []string{"alt+q"}},
	{"ş", []string{"ş"}},
	{"日本", []string{"日", "本"}},
	{"🐈", []string{"🐈"}},
	{"jjq", []string{"j", "j", "q"}},
	{"\x1b[A\x1b[Bq", []string{"up", "down", "q"}},
	{"\x1b\x1b[A", []string{"esc", "up"}},
	{"\x1b\x03", []string{"esc", "ctrl+c"}},
	// Unknown or unsolicited sequences are dropped whole.
	{"\x1b[1;5A", nil},
	{"\x1b[99~", nil},
	{"\x1b[12;40R", nil},
	{"\x1b[?62;22c", nil},
	{"\x1b[<0;10;5M", nil},
	{"\x1b[[A", nil},
	{"\x1bOP", nil},
	{"\x1b]11;rgb:0000/0000/0000\x07", nil},
	{"\x1b]11;rgb:0000/0000/0000\x1b\\", nil},
	{"\x1bP>|xterm\x1b\\", nil},
	{"\x1b[1;5Aq\x1b[200~x", []string{"q", "x"}},
	{"\x01\x02\x1a", nil},
	{"\xff\xfeq", []string{"q"}},
	{"\xc2\x85q", []string{"q"}},
}

func TestDecodeWhole(t *testing.T) {
	for _, c := range keyCases {
		got := decodeAll(c.in)
		if want := append([]string{}, c.want...); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %q, want %q", c.in, got, want)
		}
	}
}

// Every split of the input across two reads must give the same keys as one read, as long as the
// second part arrives before the esc timeout.
func TestDecodeSplitReads(t *testing.T) {
	for _, c := range keyCases {
		want := decodeAll(c.in)
		for i := 1; i < len(c.in); i++ {
			var d decoder
			ks := d.feed([]byte(c.in[:i]))
			ks = append(ks, d.feed([]byte(c.in[i:]))...)
			ks = append(ks, d.flush()...)
			if got := names(ks); !reflect.DeepEqual(got, want) {
				t.Errorf("%q split at %d: got %q, want %q", c.in, i, got, want)
			}
		}
	}
}

func TestDecodeByteAtATime(t *testing.T) {
	in := "\x1b[5~日\x1bOH\x1b]11;?\x07\x03"
	var d decoder
	var ks []KeyMsg
	for i := 0; i < len(in); i++ {
		ks = append(ks, d.feed([]byte{in[i]})...)
	}
	if got, want := names(ks), []string{"pgup", "日", "home", "ctrl+c"}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
	if d.pending() {
		t.Error("nothing should be pending")
	}
}

func TestLoneEscWaitsForTimeout(t *testing.T) {
	var d decoder
	if ks := d.feed([]byte("\x1b")); len(ks) != 0 || !d.pending() {
		t.Fatalf("lone esc must wait: %q pending=%v", names(ks), d.pending())
	}
	if got := names(d.flush()); !reflect.DeepEqual(got, []string{"esc"}) {
		t.Errorf("flush: got %q", got)
	}
	if d.pending() {
		t.Error("flush must empty the buffer")
	}
}

func TestPartialSequenceDroppedOnTimeout(t *testing.T) {
	for _, in := range []string{"\x1b[", "\x1b[1;", "\x1bO", "\x1b]11;rgb:00", "\x1b[["} {
		var d decoder
		ks := append(d.feed([]byte(in)), d.flush()...)
		if len(ks) != 0 || d.pending() {
			t.Errorf("%q: got %q pending=%v", in, names(ks), d.pending())
		}
	}
}

func TestPartialUTF8Waits(t *testing.T) {
	var d decoder
	if ks := d.feed([]byte("\xe6\x97")); len(ks) != 0 {
		t.Fatalf("got %q before the rune was complete", names(ks))
	}
	if got := names(d.feed([]byte("\xa5"))); !reflect.DeepEqual(got, []string{"日"}) {
		t.Errorf("got %q", got)
	}
}

func TestUnterminatedSequenceBounded(t *testing.T) {
	var d decoder
	d.feed([]byte("\x1b]" + strings.Repeat("x", maxSeq)))
	if d.pending() {
		t.Error("an unterminated string must not be buffered forever")
	}
	if got := names(d.feed([]byte("q"))); !reflect.DeepEqual(got, []string{"q"}) {
		t.Errorf("got %q", got)
	}
}

func TestKeyMsgString(t *testing.T) {
	for k, want := range map[KeyType]string{
		KeyCtrlC: "ctrl+c", KeyEsc: "esc", KeyTab: "tab", KeyShiftTab: "shift+tab", KeyUp: "up",
		KeyDown: "down", KeyPgUp: "pgup", KeyPgDown: "pgdown", KeyHome: "home", KeyEnd: "end",
	} {
		if got := (KeyMsg{Type: k}).String(); got != want {
			t.Errorf("%d: got %q, want %q", k, got, want)
		}
	}
	if got := (KeyMsg{Type: KeyRunes, Runes: []rune("?")}).String(); got != "?" {
		t.Errorf("runes: got %q", got)
	}
}
