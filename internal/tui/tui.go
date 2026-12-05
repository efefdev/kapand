// Package tui implements kapan's terminal front ends: the live dashboard
// (`kapan tui`) and the one-shot text report (`kapan status`).
package tui

import (
	"context"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/efefdev/kapand/internal/events"
	"github.com/efefdev/kapand/internal/model"
)

// Source is where the dashboard gets its data (implemented by the IPC client).
type Source interface {
	Status(ctx context.Context) (model.Status, error)
	Events(ctx context.Context) (<-chan events.Event, error)
}

// Run shows the full-screen dashboard until the user quits or ctx is cancelled; transient daemon errors do not end it.
func Run(ctx context.Context, src Source) error {
	p := tea.NewProgram(newDashboard(ctx, src), tea.WithContext(ctx), tea.WithAltScreen())
	_, err := p.Run()
	if err != nil && ctx.Err() != nil {
		// Cancellation surfaces as ErrProgramKilled; it is the requested stop, not a failure.
		return nil
	}
	return err
}
