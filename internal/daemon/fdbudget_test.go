//go:build linux

package daemon

import (
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCheckFDBudget(t *testing.T) {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_NOFILE, &lim); err != nil {
		t.Fatal(err)
	}
	if lim.Cur < 2*fdReserve {
		t.Skipf("open-file limit %d too small for this test", lim.Cur)
	}
	if err := checkFDBudget(int(lim.Cur)-fdReserve, fdReserve); err != nil {
		t.Fatalf("exact fit refused: %v", err)
	}
	err := checkFDBudget(int(lim.Cur)-fdReserve+1, fdReserve)
	if err == nil || !strings.Contains(err.Error(), "LimitNOFILE") {
		t.Fatalf("over the limit: %v", err)
	}
}
