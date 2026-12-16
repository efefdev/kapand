package tui

import (
	"context"
	"time"

	"github.com/efefdev/kapand/internal/events"
	"github.com/efefdev/kapand/internal/model"
	"github.com/efefdev/kapand/internal/tui/loop"
)

const (
	maxEvents   = 500
	tickEvery   = time.Second
	retryTicks  = 2               // while unreachable, poll every 2nd tick
	pollTimeout = 3 * time.Second // a hung daemon must read as unreachable
	wideCols    = 100
	minCols     = 60
	minRows     = 12
)

type pane int

const (
	paneGrants pane = iota
	paneTarpit
	paneEvents
	paneCount
)

type (
	tickMsg   time.Time
	statusMsg struct {
		st  model.Status
		err error
		at  time.Time // local receive time, anchors the countdown
	}
	eventsOpenMsg struct{ ch <-chan events.Event }
	eventsErrMsg  struct{ err error }
	eventMsg      struct {
		ev events.Event
		ch <-chan events.Event
	}
	eventsClosedMsg struct{ ch <-chan events.Event }
)

// dashboard is the loop.Model behind `kapan tui`. Time arithmetic uses the daemon's clock (Status.Now) plus local elapsed time,
// so clock offsets never show as wrong countdowns.
type dashboard struct {
	ctx    context.Context
	src    Source
	styles styles

	width, height int

	st     model.Status
	have   bool
	recvAt time.Time
	local  time.Time // latest local time seen (tick or receive)
	err    error     // non-nil while the daemon is unreachable

	inflight bool
	sinceErr int

	evs         []events.Event
	evCh        <-chan events.Event
	subscribing bool
	subscribed  bool

	focus pane
	// scroll is the first visible row for the tables and, for events, the
	// number of rows scrolled up from the newest (0 follows the tail).
	scroll [paneCount]int
	help   bool
}

func newDashboard(ctx context.Context, src Source) dashboard {
	return dashboard{
		ctx:         ctx,
		src:         src,
		styles:      newStyles(darkRenderer()),
		inflight:    true,
		subscribing: true,
	}
}

func (d dashboard) Init() loop.Cmd {
	return loop.Batch(d.pollCmd(), d.subscribeCmd(), tickCmd())
}

func tickCmd() loop.Cmd {
	return loop.Tick(tickEvery, func(t time.Time) loop.Msg { return tickMsg(t) })
}

func (d dashboard) pollCmd() loop.Cmd {
	ctx, src := d.ctx, d.src
	return func() loop.Msg {
		ctx, cancel := context.WithTimeout(ctx, pollTimeout)
		defer cancel()
		st, err := src.Status(ctx)
		return statusMsg{st: st, err: err, at: time.Now()}
	}
}

func (d dashboard) subscribeCmd() loop.Cmd {
	ctx, src := d.ctx, d.src
	return func() loop.Msg {
		ch, err := src.Events(ctx)
		if err != nil {
			return eventsErrMsg{err: err}
		}
		return eventsOpenMsg{ch: ch}
	}
}

// waitEvent also watches ctx so the goroutine does not outlive the program when the source never closes.
func (d dashboard) waitEvent(ch <-chan events.Event) loop.Cmd {
	ctx := d.ctx
	return func() loop.Msg {
		select {
		case ev, ok := <-ch:
			if !ok {
				return eventsClosedMsg{ch: ch}
			}
			return eventMsg{ev: ev, ch: ch}
		case <-ctx.Done():
			return eventsClosedMsg{ch: ch}
		}
	}
}

func (d dashboard) Update(msg loop.Msg) (loop.Model, loop.Cmd) {
	switch msg := msg.(type) {
	case loop.WindowSizeMsg:
		d.width, d.height = msg.Width, msg.Height
		d.clampScroll()
		return d, nil

	case tickMsg:
		d.local = time.Time(msg)
		cmds := []loop.Cmd{tickCmd()}
		if !d.inflight {
			due := true
			if d.err != nil {
				d.sinceErr++
				due = d.sinceErr >= retryTicks
			}
			if due {
				d.inflight = true
				cmds = append(cmds, d.pollCmd())
			}
		}
		if d.err == nil && d.have && !d.subscribed && !d.subscribing {
			d.subscribing = true
			cmds = append(cmds, d.subscribeCmd())
		}
		return d, loop.Batch(cmds...)

	case statusMsg:
		d.inflight = false
		if msg.err != nil {
			d.err = msg.err
			d.sinceErr = 0
			return d, nil
		}
		d.st, d.have, d.err = msg.st, true, nil
		d.recvAt, d.local = msg.at, msg.at
		d.clampScroll()
		// A daemon restart closes the event stream; re-subscribe once the daemon answers.
		if !d.subscribed && !d.subscribing {
			d.subscribing = true
			return d, d.subscribeCmd()
		}
		return d, nil

	case eventsOpenMsg:
		d.subscribing, d.subscribed, d.evCh = false, true, msg.ch
		return d, d.waitEvent(msg.ch)

	case eventsErrMsg:
		d.subscribing = false
		return d, nil

	case eventMsg:
		if msg.ch != d.evCh {
			return d, nil // straggler from a stream we already replaced
		}
		d.evs = append(d.evs, msg.ev)
		if over := len(d.evs) - maxEvents; over > 0 {
			d.evs = append([]events.Event(nil), d.evs[over:]...)
		}
		if d.scroll[paneEvents] > 0 {
			d.scroll[paneEvents]++ // keep the rows the user is reading in place
		}
		d.clampScroll()
		return d, d.waitEvent(msg.ch)

	case eventsClosedMsg:
		if msg.ch == d.evCh {
			d.subscribed, d.evCh = false, nil
		}
		return d, nil

	case loop.KeyMsg:
		return d.handleKey(msg)
	}
	return d, nil
}

func (d dashboard) handleKey(msg loop.KeyMsg) (loop.Model, loop.Cmd) {
	key := msg.String()
	if d.help && key == "esc" {
		d.help = false
		return d, nil
	}
	switch key {
	case "q", "ctrl+c", "esc":
		return d, loop.Quit
	case "?":
		d.help = !d.help
	case "tab":
		d.focus = (d.focus + 1) % paneCount
	case "shift+tab":
		d.focus = (d.focus + paneCount - 1) % paneCount
	case "up", "k":
		d.scrollBy(-1)
	case "down", "j":
		d.scrollBy(1)
	case "pgup":
		d.scrollBy(-d.pageSize())
	case "pgdown":
		d.scrollBy(d.pageSize())
	case "home":
		d.scrollBy(-1 << 30)
	case "end":
		d.scrollBy(1 << 30)
	}
	return d, nil
}

// scrollBy moves the focused pane; negative is towards the top (older events).
func (d *dashboard) scrollBy(delta int) {
	if d.focus == paneEvents {
		d.scroll[paneEvents] -= delta
	} else {
		d.scroll[d.focus] += delta
	}
	d.clampScroll()
}

func (d dashboard) pageSize() int {
	n := d.visibleRows(d.focus) - 1
	if n < 1 {
		n = 1
	}
	return n
}

func (d *dashboard) clampScroll() {
	for p := pane(0); p < paneCount; p++ {
		d.scroll[p] = max(0, min(d.scroll[p], d.maxScroll(p)))
	}
}

func (d dashboard) count(p pane) int {
	switch p {
	case paneGrants:
		return len(d.st.Grants)
	case paneTarpit:
		return len(d.st.Tarpit)
	}
	return len(d.evs)
}

func (d dashboard) maxScroll(p pane) int {
	n, rows := d.count(p), d.visibleRows(p)
	if p == paneEvents {
		return max(0, n-rows)
	}
	if n <= rows {
		return 0
	}
	return n - max(rows-1, 0) // one row is spent on the "… and N more" line
}

// daemonNow estimates the daemon's time; while unreachable it stays frozen at the last snapshot rather than extrapolated.
func (d dashboard) daemonNow() time.Time {
	if !d.have || d.err != nil || d.local.Before(d.recvAt) {
		return d.st.Now
	}
	return d.st.Now.Add(d.local.Sub(d.recvAt))
}

var _ loop.Model = dashboard{}
