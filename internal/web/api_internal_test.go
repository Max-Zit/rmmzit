package web

import (
	"strings"
	"testing"
)

func TestValidIdemKey(t *testing.T) {
	for k, ok := range map[string]bool{
		"":                        false,
		"a":                       true,
		"8f14e45f-ceea-467a-9b3e": true,
		"with space ~!":           true,
		strings.Repeat("k", 200):  true,
		strings.Repeat("k", 201):  false,
		"tab\there":               false,
		"nul\x00":                 false,
		"ümlaut":                  false,
		"del\x7f":                 false,
	} {
		if validIdemKey(k) != ok {
			t.Errorf("%q: want %v", k, ok)
		}
	}
}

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
