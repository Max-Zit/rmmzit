package web_test

import (
	"strconv"
	"testing"

	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/web"
)

// The findings of one device are kept once per vulnerability and product
// (the first), up to a limit.
func TestVulnFindingLimits(t *testing.T) {
	if n, first := web.VulnFindingsForTest([]store.DeviceVuln{{ID: "CVE-1", Product: "a", Version: "1"}, {ID: "CVE-1", Product: "a", Version: "2"}, {ID: "CVE-1", Product: "b"}}); n != 2 || first != "1" {
		t.Fatalf("%d findings, first of version %q", n, first)
	}
	many := make([]store.DeviceVuln, 60000)
	for i := range many {
		many[i] = store.DeviceVuln{ID: "CVE-" + strconv.Itoa(i), Product: "a"}
	}
	if n, _ := web.VulnFindingsForTest(many); n != 50000 {
		t.Fatalf("%d findings kept", n)
	}
}
