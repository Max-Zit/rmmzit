package web

import (
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// An isolated device has a critical alert, also while it is offline; a
// device that is not isolated has none.
func TestEvaluateIsolated(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	recent, old := now.Add(-30*time.Second), now.Add(-2*time.Hour)
	since := now.Add(-time.Hour)
	states := []store.MonitorState{
		{ID: 1, Connected: true, LastSeen: &recent, Isolated: true, IsolatedAt: &since},
		{ID: 2, Connected: false, LastSeen: &old, Isolated: true},
		{ID: 3, Connected: true, LastSeen: &recent},
	}
	conds, _ := evaluate(defaultMonitoring(), states, now)
	got := map[int64]store.Condition{}
	for _, c := range conds {
		if c.Kind == AlertIsolated {
			got[c.DeviceID] = c
		}
	}
	if len(got) != 2 || got[1].Severity != "critical" || got[1].Message != "isolated from the network since 2026-12-18 11:00 UTC" || got[2].Message != "isolated from the network" {
		t.Fatalf("%+v", got)
	}
	if alertTitles[AlertIsolated] != "Computer isolated" {
		t.Error("title")
	}
}
