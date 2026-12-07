package store

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// Hostnames from agents: no bidi overrides or zero-width marks (a lookalike
// "DC01" must not pass as the real one), never cut inside a character.
func TestCleanHostname(t *testing.T) {
	for in, want := range map[string]string{
		"DC01":                             "DC01",
		"DC" + string(rune(0x200b)) + "01": "DC01",
		string(rune(0x202e)) + "DC01":      "DC01",
		"srv\x00\x07-1":                    "srv-1",
		"  web-01  ":                       "web-01",
		"=HYPERLINK(\"x\")":                "=HYPERLINK(\"x\")",
		"bad\xffutf8":                      "badutf8",
	} {
		if got := cleanHostname(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	long := strings.Repeat("ž", 200) // 400 bytes
	if got := cleanHostname(long); len(got) > 255 || !utf8.ValidString(got) {
		t.Fatalf("clipped badly: %d bytes, valid %v", len(got), utf8.ValidString(got))
	}
}
