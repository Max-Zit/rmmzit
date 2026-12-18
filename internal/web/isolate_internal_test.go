package web

import (
	"strings"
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

// The reason an agent gives for an isolation not in force is in the
// alert's text.
func TestEvaluateIsolationError(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	recent := now.Add(-30 * time.Second)
	conds, _ := evaluate(defaultMonitoring(), []store.MonitorState{{ID: 1, Connected: true, LastSeen: &recent, Isolated: true, IsolationError: "isolation requested but not in force: x"}}, now)
	for _, c := range conds {
		if c.Kind == AlertIsolated && c.Message == "isolated from the network; isolation requested but not in force: x" {
			return
		}
	}
	t.Fatalf("%+v", conds)
}

// The message limit counts characters, not bytes.
func TestIsolateMessageCharacters(t *testing.T) {
	d := &store.Device{AgentVersion: "0.24.0"}
	if _, _, err := isolateTask(d, "isolate", strings.Repeat("ž", 500)); err != nil {
		t.Errorf("500 characters refused: %v", err)
	}
	if _, _, err := isolateTask(d, "isolate", strings.Repeat("ž", 501)); err == nil {
		t.Error("501 characters accepted")
	}
}

// The errors agents report are kept per device until one reports none.
func TestIsolationErrors(t *testing.T) {
	var e isolationErrors
	if !e.set(1, "a") || e.set(1, "a") || !e.set(1, "b") || e.get(1) != "b" {
		t.Error("new errors")
	}
	if e.set(1, "") || e.get(1) != "" || e.get(2) != "" {
		t.Error("cleared")
	}
}
