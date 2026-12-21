package web

import (
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

// The isolation message loses control and format characters (terminal
// escapes reach `wall` on Linux; bidi overrides) but keeps line breaks.
func TestIsolateMessageClean(t *testing.T) {
	esc := string(rune(0x1b))
	rlo := string(rune(0x202e))
	if got := cleanMessage("a" + esc + "[31mb" + rlo + "c\nd\te" + string(rune(0x9b)) + "f"); got != "a[31mbc\nd\tef" {
		t.Fatalf("cleaned: %q", got)
	}
}

// An agent's isolation error is clipped, and its audit entries come at
// most every 10 minutes per device.
func TestIsolationReportLimits(t *testing.T) {
	long := strings.Repeat("x", 5000) + "\x00end"
	if got := oneLine(long, maxIsolationError); utf8.RuneCountInString(got) > maxIsolationError+1 || !strings.HasSuffix(got, "end") {
		t.Fatalf("clipped to %d characters: …%q", utf8.RuneCountInString(got), got[len(got)-10:])
	}
	var e isolationErrors
	now := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	if !e.mayAudit(1, now) || e.mayAudit(1, now.Add(time.Minute)) || !e.mayAudit(2, now.Add(time.Minute)) {
		t.Fatal("first entry per device must pass, a second within 10 minutes must not")
	}
	if !e.mayAudit(1, now.Add(11*time.Minute)) {
		t.Fatal("an entry after 10 minutes must pass")
	}
	if !e.mayAudit(1, now.Add(-time.Hour)) {
		t.Fatal("a clock set back must not block entries")
	}
}
