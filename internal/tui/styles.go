package tui

import (
	"os"

	"github.com/charmbracelet/lipgloss"
)

// darkRenderer takes its colour profile from the environment (TERM, COLORTERM, NO_COLOR). The
// background is fixed to dark so lipgloss never queries the terminal, which stalls on consoles that
// do not answer.
func darkRenderer() *lipgloss.Renderer {
	r := lipgloss.NewRenderer(os.Stdout)
	r.SetHasDarkBackground(true)
	return r
}

type styles struct {
	accent lipgloss.Style
	bold   lipgloss.Style
	dim    lipgloss.Style
	warn   lipgloss.Style
	err    lipgloss.Style
}

func newStyles(r *lipgloss.Renderer) styles {
	return styles{
		accent: r.NewStyle().Foreground(lipgloss.Color("#5fb3a1")),
		bold:   r.NewStyle().Bold(true),
		dim:    r.NewStyle().Foreground(lipgloss.Color("#767676")),
		warn:   r.NewStyle().Foreground(lipgloss.Color("#e0a030")),
		err:    r.NewStyle().Foreground(lipgloss.Color("#e5534b")),
	}
}

func plainStyles() styles {
	n := lipgloss.NewStyle()
	return styles{accent: n, bold: n, dim: n, warn: n, err: n}
}
