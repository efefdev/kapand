package tui

import (
	"sort"
	"time"

	"github.com/efefdev/kapand/internal/model"
)

// sortedGrants orders by soonest expiry, ties by address so the order is stable between polls.
func sortedGrants(in []model.Grant) []model.Grant {
	out := append([]model.Grant(nil), in...)
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].Expires.Equal(out[j].Expires) {
			return out[i].Expires.Before(out[j].Expires)
		}
		if c := out[i].Addr.Compare(out[j].Addr); c != 0 {
			return c < 0
		}
		return out[i].Port.Port < out[j].Port.Port
	})
	return out
}

func sortedTarpit(in []model.TarpitConn) []model.TarpitConn {
	out := append([]model.TarpitConn(nil), in...)
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].Since.Equal(out[j].Since) {
			return out[i].Since.Before(out[j].Since)
		}
		if c := out[i].Addr.Compare(out[j].Addr); c != 0 {
			return c < 0
		}
		return out[i].LocalPort < out[j].LocalPort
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
