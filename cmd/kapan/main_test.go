package main

import (
	"bytes"
	"errors"
	"flag"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/efefdev/kapand/internal/keys"
)

func TestParseArgsUnknownFlag(t *testing.T) {
	var out bytes.Buffer
	fl := newFlags("x", "x")
	fl.SetOutput(&out)
	fl.Bool("known", false, "")
	_, err := parseArgs(fl, []string{"-bogus"})
	if !errors.Is(err, errUsage) {
		t.Fatalf("got %v, want a usage error", err)
	}
	if strings.HasPrefix(err.Error(), "usage") || !strings.Contains(err.Error(), "bogus") {
		t.Errorf("message %q", err)
	}
	if out.Len() != 0 {
		t.Errorf("flag package printed %q; main should print the error once", out.String())
	}
}

func TestParseArgsHelp(t *testing.T) {
	var out bytes.Buffer
	fl := newFlags("x", "x [flags]")
	fl.SetOutput(&out)
	_, err := parseArgs(fl, []string{"-h"})
	if !errors.Is(err, flag.ErrHelp) || errors.Is(err, errUsage) {
		t.Fatalf("got %v", err)
	}
	if !strings.Contains(out.String(), "usage: kapan x [flags]") {
		t.Errorf("no usage printed: %q", out.String())
	}
}

func TestParseArgsMixed(t *testing.T) {
	fl := newFlags("x", "x")
	b := fl.Bool("b", false, "")
	pos, err := parseArgs(fl, []string{"one", "-b", "two"})
	if err != nil || !*b || len(pos) != 2 {
		t.Fatalf("pos=%v b=%v err=%v", pos, *b, err)
	}
}

func TestUsageErrMessage(t *testing.T) {
	err := usageErr("-for must be %d", 5)
	if err.Error() != "-for must be 5" || !errors.Is(err, errUsage) {
		t.Errorf("got %q", err)
	}
}

func TestCheckDuration(t *testing.T) {
	for _, tc := range []struct {
		d  time.Duration
		ok bool
	}{
		{0, true},
		{time.Second, true},
		{65535 * time.Second, true},
		{65536 * time.Second, false},
		{1500 * time.Millisecond, false},
		{-time.Second, false},
	} {
		err := checkDuration(tc.d)
		if (err == nil) != tc.ok {
			t.Errorf("%s: got %v", tc.d, err)
		}
		if err != nil && !errors.Is(err, errUsage) {
			t.Errorf("%s: not a usage error", tc.d)
		}
	}
}

func TestLoadProfileDuration(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	if runtime.GOOS == "darwin" {
		dir = filepath.Join(dir, "Library", "Application Support")
	}
	profiles := filepath.Join(dir, "kapan", "profiles")
	if err := os.MkdirAll(profiles, 0o700); err != nil {
		t.Fatal(err)
	}
	priv, err := keys.Generate()
	if err != nil {
		t.Fatal(err)
	}
	write := func(name, dur string) {
		body := "host = \"h\"\nspa_port = 1000\nserver_key = \"" + priv.Public().String() + "\"\nduration = \"" + dur + "\"\n"
		if err := os.WriteFile(filepath.Join(profiles, name+".toml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("good", "10m0s")
	write("frac", "1.5s")
	write("junk", "soon")
	if _, err := loadProfile("good"); err != nil {
		t.Errorf("good: %v", err)
	}
	for _, n := range []string{"frac", "junk"} {
		_, err := loadProfile(n)
		if err == nil || !strings.Contains(err.Error(), n+".toml") {
			t.Errorf("%s: got %v, want an error naming the file", n, err)
		}
	}
}
