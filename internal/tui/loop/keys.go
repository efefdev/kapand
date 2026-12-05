package loop

import (
	"strings"
	"unicode/utf8"
)

// KeyType identifies a non-printable key; printable input has type KeyRunes.
type KeyType int

// Keys the parser recognises.
const (
	KeyRunes KeyType = iota
	KeyEnter
	KeyTab
	KeyShiftTab
	KeyBackspace
	KeyEsc
	KeyCtrlC
	KeyUp
	KeyDown
	KeyRight
	KeyLeft
	KeyHome
	KeyEnd
	KeyPgUp
	KeyPgDown
	KeyInsert
	KeyDelete
)

var keyNames = map[KeyType]string{
	KeyEnter:     "enter",
	KeyTab:       "tab",
	KeyShiftTab:  "shift+tab",
	KeyBackspace: "backspace",
	KeyEsc:       "esc",
	KeyCtrlC:     "ctrl+c",
	KeyUp:        "up",
	KeyDown:      "down",
	KeyRight:     "right",
	KeyLeft:      "left",
	KeyHome:      "home",
	KeyEnd:       "end",
	KeyPgUp:      "pgup",
	KeyPgDown:    "pgdown",
	KeyInsert:    "insert",
	KeyDelete:    "delete",
}

// KeyMsg is a key press read from the terminal.
type KeyMsg struct {
	Type  KeyType
	Runes []rune
	Alt   bool
}

// String names the key the way it is matched in Update, e.g. "q", "ctrl+c", "shift+tab", "alt+x".
func (k KeyMsg) String() string {
	var b strings.Builder
	if k.Alt {
		b.WriteString("alt+")
	}
	if k.Type == KeyRunes {
		b.WriteString(string(k.Runes))
	} else {
		b.WriteString(keyNames[k.Type])
	}
	return b.String()
}

// maxSeq bounds how long an unterminated escape sequence may grow before it is dropped.
const maxSeq = 256

// decoder turns raw terminal input into keys. Bytes that may start a longer sequence are kept until
// more input arrives or flush is called after a short quiet period.
type decoder struct {
	buf []byte
}

func (d *decoder) feed(b []byte) []KeyMsg {
	d.buf = append(d.buf, b...)
	return d.parse(false)
}

func (d *decoder) flush() []KeyMsg { return d.parse(true) }

func (d *decoder) pending() bool { return len(d.buf) > 0 }

func (d *decoder) parse(flush bool) []KeyMsg {
	var keys []KeyMsg
	i := 0
	for i < len(d.buf) {
		k, ok, n := parseOne(d.buf[i:], flush)
		if n == 0 {
			break
		}
		if ok {
			keys = append(keys, k)
		}
		i += n
	}
	d.buf = append(d.buf[:0], d.buf[i:]...)
	return keys
}

// parseOne decodes the key at the start of b. n == 0 means more input is needed; ok == false with
// n > 0 means n bytes were consumed without producing a key.
func parseOne(b []byte, flush bool) (k KeyMsg, ok bool, n int) {
	c := b[0]
	switch {
	case c == 0x1b:
		return parseEsc(b, flush)
	case c == 0x03:
		return KeyMsg{Type: KeyCtrlC}, true, 1
	case c == '\t':
		return KeyMsg{Type: KeyTab}, true, 1
	case c == '\r':
		return KeyMsg{Type: KeyEnter}, true, 1
	case c == 0x7f || c == 0x08:
		return KeyMsg{Type: KeyBackspace}, true, 1
	case c < 0x20:
		return k, false, 1
	}
	r, size, more := decodeRune(b, flush)
	if more {
		return k, false, 0
	}
	if r == utf8.RuneError || (r >= 0x80 && r < 0xa0) {
		return k, false, size
	}
	return KeyMsg{Type: KeyRunes, Runes: []rune{r}}, true, size
}

func decodeRune(b []byte, flush bool) (r rune, size int, more bool) {
	if !utf8.FullRune(b) && !flush {
		return 0, 0, true
	}
	r, size = utf8.DecodeRune(b)
	return r, size, false
}

func parseEsc(b []byte, flush bool) (KeyMsg, bool, int) {
	if len(b) < 2 {
		if flush {
			return KeyMsg{Type: KeyEsc}, true, 1
		}
		return KeyMsg{}, false, 0
	}
	switch c := b[1]; {
	case c == '[':
		return parseCSI(b, flush)
	case c == 'O':
		return parseSS3(b, flush)
	case c == ']' || c == 'P' || c == '_' || c == '^' || c == 'X':
		return KeyMsg{}, false, skipString(b, flush)
	case c < 0x20 || c == 0x7f:
		return KeyMsg{Type: KeyEsc}, true, 1
	}
	r, size, more := decodeRune(b[1:], flush)
	if more {
		return KeyMsg{}, false, 0
	}
	if r == utf8.RuneError || (r >= 0x80 && r < 0xa0) {
		return KeyMsg{}, false, 1 + size
	}
	return KeyMsg{Type: KeyRunes, Runes: []rune{r}, Alt: true}, true, 1 + size
}

func parseSS3(b []byte, flush bool) (KeyMsg, bool, int) {
	if len(b) < 3 {
		if flush {
			return KeyMsg{}, false, len(b)
		}
		return KeyMsg{}, false, 0
	}
	if t, ok := ss3Keys[b[2]]; ok {
		return KeyMsg{Type: t}, true, 3
	}
	if b[2] >= 0x40 && b[2] <= 0x7e {
		return KeyMsg{}, false, 3
	}
	return KeyMsg{}, false, 2
}

var ss3Keys = map[byte]KeyType{
	'A': KeyUp, 'B': KeyDown, 'C': KeyRight, 'D': KeyLeft, 'H': KeyHome, 'F': KeyEnd,
}

var csiKeys = map[string]KeyType{
	"A": KeyUp, "B": KeyDown, "C": KeyRight, "D": KeyLeft,
	"H": KeyHome, "F": KeyEnd, "Z": KeyShiftTab,
	"1~": KeyHome, "7~": KeyHome, "4~": KeyEnd, "8~": KeyEnd,
	"5~": KeyPgUp, "6~": KeyPgDown, "2~": KeyInsert, "3~": KeyDelete,
}

// parseCSI consumes ESC [ params intermediates final; anything it does not know is dropped whole.
func parseCSI(b []byte, flush bool) (KeyMsg, bool, int) {
	incomplete := func() (KeyMsg, bool, int) {
		if flush || len(b) >= maxSeq {
			return KeyMsg{}, false, len(b)
		}
		return KeyMsg{}, false, 0
	}
	// Linux console function keys: ESC [ [ A..E.
	if len(b) >= 3 && b[2] == '[' {
		if len(b) < 4 {
			return incomplete()
		}
		return KeyMsg{}, false, 4
	}
	i := 2
	for i < len(b) && b[i] >= 0x30 && b[i] <= 0x3f {
		i++
	}
	for i < len(b) && b[i] >= 0x20 && b[i] <= 0x2f {
		i++
	}
	if i == len(b) {
		return incomplete()
	}
	if b[i] < 0x40 || b[i] > 0x7e {
		return KeyMsg{}, false, i
	}
	if t, ok := csiKeys[string(b[2:i+1])]; ok {
		return KeyMsg{Type: t}, true, i + 1
	}
	return KeyMsg{}, false, i + 1
}

// skipString consumes an OSC, DCS, APC, PM or SOS string up to its terminator (BEL or ESC \).
func skipString(b []byte, flush bool) int {
	for i := 2; i < len(b); i++ {
		switch b[i] {
		case 0x07:
			return i + 1
		case 0x1b:
			if i+1 < len(b) {
				if b[i+1] == '\\' {
					return i + 2
				}
				return i
			}
		}
	}
	if flush || len(b) >= maxSeq {
		return len(b)
	}
	return 0
}
