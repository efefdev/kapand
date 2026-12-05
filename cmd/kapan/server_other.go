//go:build !linux

package main

import (
	"context"
	"fmt"
)

// serverCommand rejects server commands: kapand needs nftables, so other systems get the knock client only.
func serverCommand(_ context.Context, cmd string, _ []string) error {
	return fmt.Errorf("`kapan %s` manages a kapand server and only works on Linux; on this system kapan can keygen, profile and knock", cmd)
}
