// Package tui implements kapan's terminal front ends: the live dashboard
// (`kapan tui`) and the one-shot text report (`kapan status`).
package tui

import (
	"context"
	"errors"
	"fmt"

	"github.com/efefdev/kapand/internal/events"
	"github.com/efefdev/kapand/internal/model"
	"github.com/efefdev/kapand/internal/tui/loop"
)

// Source is where the dashboard gets its data (implemented by the IPC client).
type Source interface {
	Status(ctx context.Context) (model.Status, error)
	Events(ctx context.Context) (<-chan events.Event, error)
}

// ErrInterrupted is returned by Run when a signal other than the user quitting ends the dashboard.
var ErrInterrupted = loop.ErrInterrupted

// Run shows the full-screen dashboard until the user quits or ctx is cancelled; transient daemon errors do not end it.
func Run(ctx context.Context, src Source) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	return exitError(ctx, loop.Run(ctx, newDashboard(ctx, src)))
}

func exitError(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, loop.ErrNotTerminal):
		return fmt.Errorf("the dashboard needs an interactive terminal (%w); use kapan status instead", err)
	case errors.Is(err, loop.ErrInterrupted):
		return ErrInterrupted
	case err != nil && ctx.Err() != nil:
		return nil
	}
	return err
}
