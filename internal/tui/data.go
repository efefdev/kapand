package tui

import (
	"cmp"
	"slices"
	"time"

	"github.com/efefdev/kapand/internal/model"
)

// sortedGrants orders by soonest expiry, ties by address so the order is stable between polls.
func sortedGrants(in []model.Grant) []model.Grant {
	out := append([]model.Grant(nil), in...)
	slices.SortStableFunc(out, func(a, b model.Grant) int {
		return cmp.Or(a.Expires.Compare(b.Expires), a.Addr.Compare(b.Addr), cmp.Compare(a.Port.Port, b.Port.Port))
	})
	return out
}

func sortedTarpit(in []model.TarpitConn) []model.TarpitConn {
	out := append([]model.TarpitConn(nil), in...)
	slices.SortStableFunc(out, func(a, b model.TarpitConn) int {
		return cmp.Or(a.Since.Compare(b.Since), a.Addr.Compare(b.Addr), cmp.Compare(a.LocalPort, b.LocalPort))
	})
	return out
}

// heldTotal adds still-open connections to the daemon's counter, which only covers closed ones.
func heldTotal(st model.Status, now time.Time) int64 {
	total := int64(st.Counters.TarpitSeconds)
	for _, c := range st.Tarpit {
		total += secsFloor(now.Sub(c.Since))
	}
	return total
}
