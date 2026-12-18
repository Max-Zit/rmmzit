package web

import (
	"strings"
	"testing"
)

func TestCapOutput(t *testing.T) {
	if s, cut := capOutput("short", 10); s != "short" || cut {
		t.Fatalf("short: %q %v", s, cut)
	}
	if s, cut := capOutput("0123456789", 10); s != "0123456789" || cut {
		t.Fatalf("exact: %q %v", s, cut)
	}
	// "é" is two bytes: the cut never splits it.
	if s, cut := capOutput("abcdéfg", 5); s != "abcd" || !cut {
		t.Fatalf("utf-8: %q %v", s, cut)
	}
	big := strings.Repeat("x", apiMaxOutput+10)
	if s, cut := capOutput(big, apiMaxOutput); len(s) != apiMaxOutput || !cut {
		t.Fatalf("big: %d %v", len(s), cut)
	}
}
