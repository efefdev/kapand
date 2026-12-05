//go:build !unix

package loop

import (
	"context"
	"errors"
	"os"
)

var resizeSignal os.Signal

// Run is only implemented for Unix terminals.
func Run(context.Context, Model) error {
	return errors.New("the dashboard needs a Unix terminal")
}
