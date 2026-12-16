package main

import (
	"errors"
	"testing"

	"github.com/efefdev/kapand/internal/tui"
)

func TestTUIExit(t *testing.T) {
	other := errors.New("reading terminal: broken")
	for _, tc := range []struct {
		name      string
		err       error
		signalled bool
		want      error
	}{
		{"quit key", nil, false, nil},
		{"dashboard saw the signal", tui.ErrInterrupted, false, tui.ErrInterrupted},
		{"both saw the signal", tui.ErrInterrupted, true, tui.ErrInterrupted},
		{"context saw the signal first", nil, true, tui.ErrInterrupted},
		{"failure", other, false, other},
		{"failure during a signal", other, true, other},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tuiExit(tc.err, tc.signalled); !errors.Is(got, tc.want) || (tc.want == nil) != (got == nil) {
				t.Fatalf("tuiExit(%v, %t) = %v, want %v", tc.err, tc.signalled, got, tc.want)
			}
		})
	}
}
