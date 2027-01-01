package web

import (
	"slices"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// The update state of a device as the Updates page, the overview, the
// device list filter and the CSV export see it (issue #29).

// staleSearch: a device whose last search for updates is older than this
// (or that never reported one) counts as not searched.
const staleSearch = 7 * 24 * time.Hour

// updateFilters are the values of show= on /updates and of the updates
// filter of the device list.
var updateFilters = []string{"missing", "security", "reboot", "failed", "stale"}

type patchFacts struct {
	Missing  int  // updates offered
	Security int  // of those, security updates
	Reboot   bool // waiting for a restart
	Failed   bool // the last search failed
	Stale    bool // no report, or the last search is older than staleSearch
}

func patchFactsOf(dp store.DevicePatches, now time.Time) patchFacts {
	var f patchFacts
	rep := dp.Report
	if rep == nil {
		f.Stale = true
		return f
	}
	f.Missing = len(rep.Updates)
	for i := range rep.Updates {
		if rep.Updates[i].Security() {
			f.Security++
		}
	}
	f.Reboot = rep.RebootRequired
	f.Failed = rep.ScanError != ""
	f.Stale = rep.ScannedAt.IsZero() || now.Sub(rep.ScannedAt) > staleSearch || rep.ScannedAt.Sub(now) > staleSearch // the clock of the device was wrong
	return f
}

// matches reports whether the device belongs to the filter ("" = all).
func (f patchFacts) matches(filter string) bool {
	switch filter {
	case "missing":
		return f.Missing > 0
	case "security":
		return f.Security > 0
	case "reboot":
		return f.Reboot
	case "failed":
		return f.Failed
	case "stale":
		return f.Stale
	}
	return true
}

// updateFilter returns v if it is a known filter, else "".
func updateFilter(v string) string {
	if slices.Contains(updateFilters, v) {
		return v
	}
	return ""
}

// patchCounts are the numbers on the Updates page and the overview.
type patchCounts struct {
	Missing  int // devices with missing updates
	Security int // devices with missing security updates
	Reboot   int // devices waiting for a restart
	Failed   int // devices whose last search failed
	Stale    int // devices not searched for staleSearch (or never)
}

func (c *patchCounts) add(f patchFacts) {
	if f.Missing > 0 {
		c.Missing++
	}
	if f.Security > 0 {
		c.Security++
	}
	if f.Reboot {
		c.Reboot++
	}
	if f.Failed {
		c.Failed++
	}
	if f.Stale {
		c.Stale++
	}
}
