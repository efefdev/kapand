//go:build !linux

package nflog

import (
	"context"
	"errors"
)

// Listen is only implemented on Linux, where NFLOG exists.
func Listen(ctx context.Context, opts Options, handle func(Packet)) error {
	return errors.ErrUnsupported
}
