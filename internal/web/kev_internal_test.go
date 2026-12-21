package web

import (
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/store"
)

// The KEV list is read strictly: only CVE IDs, valid due dates, and a list
// that is no list (or has no valid entry) is refused as a whole.
func TestParseKEV(t *testing.T) {
	got, err := parseKEV([]byte(`{"catalogVersion":"2099.01.01","count":4,"vulnerabilities":[
		{"cveID":"CVE-2099-0001","vendorProject":"Google","dueDate":"2099-02-01"},
		{"cveID":"CVE-2099-12345","dueDate":"soon"},
		{"cveID":"<script>","dueDate":"2099-02-01"},
		{"cveID":"CVE-2099-0002\n","dueDate":"2099-02-01"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got["CVE-2099-0001"] != "2099-02-01" || got["CVE-2099-12345"] != "" {
		t.Fatalf("parsed: %v", got)
	}
	for name, raw := range map[string]string{
		"not JSON":       `<html>maintenance</html>`,
		"array":          `[{"cveID":"CVE-2099-0001"}]`,
		"no list":        `{"count":0}`,
		"empty list":     `{"vulnerabilities":[]}`,
		"no valid entry": `{"vulnerabilities":[{"cveID":"x"},{"cveID":"CVE-99-1"}]}`,
		"wrong types":    `{"vulnerabilities":[{"cveID":7}]}`,
		"truncated":      `{"vulnerabilities":[{"cveID":"CVE-2099-0001"`,
	} {
		if _, err := parseKEV([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	var b strings.Builder
	b.WriteString(`{"vulnerabilities":[`)
	for i := range kevMaxEntries + 1 {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{}`)
	}
	b.WriteString(`]}`)
	if _, err := parseKEV([]byte(b.String())); err == nil || !strings.Contains(err.Error(), "entries") {
		t.Fatalf("too many entries: %v", err)
	}
}

func TestCVEOfAndMarkKEV(t *testing.T) {
	for id, want := range map[string]string{
		"CVE-2099-0001":           "CVE-2099-0001",
		"DEBIAN-CVE-2099-0100":    "CVE-2099-0100",
		"UBUNTU-CVE-2099-1234567": "CVE-2099-1234567",
		"DSA-5555-1":              "",
		"GHSA-xxxx-yyyy-zzzz":     "",
	} {
		if got := cveOf(id); got != want {
			t.Errorf("cveOf(%s) = %q, want %q", id, got, want)
		}
	}
	list := []store.DeviceVuln{{ID: "CVE-2099-0001", KEV: true, KEVDue: "old"}, {ID: "DEBIAN-CVE-2099-0002"}, {ID: "DSA-1-1", KEV: true}}
	markKEV(list, map[string]string{"CVE-2099-0002": "2099-03-01"})
	if list[0].KEV || list[0].KEVDue != "" || !list[1].KEV || list[1].KEVDue != "2099-03-01" || list[2].KEV {
		t.Fatalf("marked: %+v", list)
	}
	markKEV(list, nil) // never fetched: nothing marked
	if list[1].KEV {
		t.Fatal("marked without a list")
	}
}
