package web

import (
	"slices"
	"strconv"
	"testing"
	"time"
	_ "time/tzdata" // Europe/Belgrade on every test machine

	"github.com/max-zit/rmmzit/internal/proto"
)

// A maintenance window covers its hours, also past midnight into the next
// day, and only on its weekdays.
func TestMaintenanceWindow(t *testing.T) {
	sat := time.Date(2026, 10, 31, 0, 0, 0, 0, time.Local) // a Saturday
	m := &MaintenancePolicy{Windows: []MaintWindow{{Days: []int{6}, Start: 22 * 60, Hours: 4}}}
	for _, c := range []struct {
		at   time.Time
		want bool
	}{
		{sat.Add(21*time.Hour + 59*time.Minute), false},
		{sat.Add(22 * time.Hour), true},
		{sat.Add(25*time.Hour + 59*time.Minute), true}, // Sunday 01:59
		{sat.Add(26 * time.Hour), false},               // Sunday 02:00
		{sat.Add(-2 * time.Hour), false},               // Friday 22:00
	} {
		if got := m.active(c.at); got != c.want {
			t.Errorf("%s: %v, want %v", c.at.Format("Mon 15:04"), got, c.want)
		}
	}
	var none *MaintenancePolicy
	if none.active(sat) || scheduleDue(nil, 0, true, nil, sat) {
		t.Fatal("without windows nothing is due in the window")
	}
	if !scheduleDue([]int{6}, 22, false, nil, sat.Add(22*time.Hour+30*time.Minute)) || scheduleDue([]int{6}, 22, false, nil, sat.Add(23*time.Hour)) {
		t.Fatal("days and hour")
	}
	if !scheduleDue(nil, 0, true, m, sat.Add(23*time.Hour)) {
		t.Fatal("in the window")
	}
	if err := (&MaintenancePolicy{Windows: []MaintWindow{{Start: 60, Hours: 2}}}).validate(); err == nil {
		t.Fatal("a window without days")
	}
}

// Update rings: an update waits its days after the server first saw it;
// Defender definitions never wait; upgrades are never picked.
func TestUpdateRing(t *testing.T) {
	now := time.Now()
	r := &proto.PatchReport{Updates: []proto.PatchUpdate{
		{ID: "new", Categories: []string{"Security Updates"}},
		{ID: "old", Categories: []string{"Security Updates"}},
		{ID: "defs", Categories: []string{"Definition Updates"}},
		{ID: "upg", Categories: []string{"Upgrades"}},
	}}
	seen := map[string]time.Time{"new\x00": now.Add(-2 * 24 * time.Hour), "old\x00": now.Add(-8 * 24 * time.Hour), "defs\x00": now}
	got := PatchPolicy{Mode: PatchAutoAll, DelayDays: 7}.pick(r, seen, now)
	if len(got) != 2 || got[0] != "old" || got[1] != "defs" {
		t.Fatalf("ring of 7 days picked %v", got)
	}
	if got := (PatchPolicy{Mode: PatchAutoAll}).pick(r, seen, now); len(got) != 3 {
		t.Fatalf("without a ring: %v", got)
	}
	r.Updates = append(r.Updates, proto.PatchUpdate{ID: "-bad id", Categories: []string{"Security Updates"}})
	if got := (PatchPolicy{Mode: PatchAutoAll}).pick(r, seen, now); len(got) != 3 {
		t.Fatalf("an invalid update ID was picked: %v", got)
	}
	if !ringWaits(now, 1, now) || ringWaits(time.Time{}, 1, now) || ringWaits(now, 0, now) {
		t.Fatal("ringWaits")
	}
	if (PatchPolicy{Reboot: true}).restartMode() != RestartAuto || (PatchPolicy{}).restartMode() != RestartNever ||
		(PatchPolicy{Reboot: true, RestartMode: RestartDeadline}).restartMode() != RestartDeadline {
		t.Fatal("restart modes")
	}
}

func TestExcluded(t *testing.T) {
	p := proto.WingetPackage{ID: "Microsoft.Office", Name: "Microsoft 365 Apps"}
	if !excluded([]string{"microsoft.office"}, p) || !excluded([]string{" 365 "}, p) || excluded([]string{"", "Java"}, p) {
		t.Fatal("exclude list")
	}
}

// Packages winget cannot update count as skipped, not failed.
func TestWingetSkips(t *testing.T) {
	if !unknownVersion("Unknown") || !unknownVersion("< 2.0") || !unknownVersion("") || unknownVersion("1.2") {
		t.Fatal("unknown versions")
	}
	if !wingetCannotUpdate(int(int32(-1978335189))) || !wingetCannotUpdate(0x8A15008E) || wingetCannotUpdate(1) {
		t.Fatal("winget codes")
	}
}

// belgrade is a zone with DST: 2026-03-29 02:00 → 03:00 and 2026-10-25
// 03:00 → 02:00.
func belgrade(t *testing.T) *time.Location {
	t.Helper()
	loc, err := time.LoadLocation("Europe/Belgrade")
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

// onceRuns walks from start minute by minute for days and returns the
// times due reports a slot whose once key (only ever growing, like
// MarkOnce) is new.
func onceRuns(start time.Time, days int, due func(now time.Time) (time.Time, bool)) []string {
	var runs []string
	var mark time.Time
	end := start.Add(time.Duration(days) * 24 * time.Hour)
	for u := start; u.Before(end); u = u.Add(time.Minute) {
		key, ok := due(u)
		if !ok || !mark.Before(key) {
			continue
		}
		mark = key
		runs = append(runs, u.Format("Mon 01-02 15:04 MST"))
	}
	return runs
}

func TestWallClockDST(t *testing.T) {
	loc := belgrade(t)
	for _, c := range []struct {
		day    time.Time
		minute int
		want   time.Time
	}{
		{time.Date(2026, 12, 19, 0, 0, 0, 0, loc), 22 * 60, time.Date(2026, 12, 19, 21, 0, 0, 0, time.UTC)},
		{time.Date(2026, 3, 29, 0, 0, 0, 0, loc), 2*60 + 30, time.Date(2026, 3, 29, 1, 0, 0, 0, time.UTC)},    // skipped: 03:00 CEST
		{time.Date(2026, 3, 29, 0, 0, 0, 0, loc), 2 * 60, time.Date(2026, 3, 29, 1, 0, 0, 0, time.UTC)},       // skipped: 03:00 CEST
		{time.Date(2026, 3, 29, 0, 0, 0, 0, loc), 4 * 60, time.Date(2026, 3, 29, 2, 0, 0, 0, time.UTC)},       // 04:00 CEST
		{time.Date(2026, 10, 25, 0, 0, 0, 0, loc), 2*60 + 30, time.Date(2026, 10, 25, 0, 30, 0, 0, time.UTC)}, // repeated: the first (CEST)
		{time.Date(2026, 10, 25, 0, 0, 0, 0, loc), 4 * 60, time.Date(2026, 10, 25, 3, 0, 0, 0, time.UTC)},     // 04:00 CET
	} {
		if got := wallClock(c.day, c.minute); !got.Equal(c.want) {
			t.Errorf("%s %02d:%02d: %s, want %s", c.day.Format("2006-01-02"), c.minute/60, c.minute%60, got, c.want.In(loc))
		}
	}
}

// A maintenance window runs what it starts once per window start: a window
// past midnight does not run again after midnight, a daily 22:00 window
// runs at 22:00 every day, also on the DST days.
func TestMaintenanceWindowOnce(t *testing.T) {
	loc := belgrade(t)
	all := []int{0, 1, 2, 3, 4, 5, 6}
	in := func(m *MaintenancePolicy) func(time.Time) (time.Time, bool) {
		return func(now time.Time) (time.Time, bool) { return scheduleDay(nil, 0, true, m, now.In(loc)) }
	}
	for _, c := range []struct {
		name  string
		w     MaintWindow
		start time.Time
		days  int
		want  []string
	}{
		{"weekly Sat 22:00 4 h", MaintWindow{Days: []int{6}, Start: 22 * 60, Hours: 4}, time.Date(2026, 12, 19, 0, 0, 0, 0, loc), 8,
			[]string{"Sat 12-19 22:00 CET", "Sat 12-26 22:00 CET"}},
		{"daily 22:00 4 h", MaintWindow{Days: all, Start: 22 * 60, Hours: 4}, time.Date(2026, 12, 19, 12, 0, 0, 0, loc), 3,
			[]string{"Sat 12-19 22:00 CET", "Sun 12-20 22:00 CET", "Mon 12-21 22:00 CET"}},
		{"daily 22:00 over the spring change", MaintWindow{Days: all, Start: 22 * 60, Hours: 8}, time.Date(2026, 3, 28, 12, 0, 0, 0, loc), 2,
			[]string{"Sat 03-28 22:00 CET", "Sun 03-29 22:00 CEST"}},
		{"daily 22:00 over the autumn change", MaintWindow{Days: all, Start: 22 * 60, Hours: 8}, time.Date(2026, 10, 24, 12, 0, 0, 0, loc), 2,
			[]string{"Sat 10-24 22:00 CEST", "Sun 10-25 22:00 CET"}},
		{"04:00 on the spring change", MaintWindow{Days: []int{0}, Start: 4 * 60, Hours: 1}, time.Date(2026, 3, 29, 0, 0, 0, 0, loc), 1,
			[]string{"Sun 03-29 04:00 CEST"}},
		{"04:00 on the autumn change", MaintWindow{Days: []int{0}, Start: 4 * 60, Hours: 1}, time.Date(2026, 10, 25, 0, 0, 0, 0, loc), 1,
			[]string{"Sun 10-25 04:00 CET"}},
		{"02:30 in the spring gap", MaintWindow{Days: []int{0}, Start: 2*60 + 30, Hours: 2}, time.Date(2026, 3, 29, 0, 0, 0, 0, loc), 1,
			[]string{"Sun 03-29 03:00 CEST"}},
		{"02:30 in the repeated autumn hour", MaintWindow{Days: []int{0}, Start: 2*60 + 30, Hours: 2}, time.Date(2026, 10, 25, 0, 0, 0, 0, loc), 1,
			[]string{"Sun 10-25 02:30 CEST"}},
	} {
		m := &MaintenancePolicy{Windows: []MaintWindow{c.w}}
		if got := onceRuns(c.start, c.days, in(m)); !slices.Equal(got, c.want) {
			t.Errorf("%s: runs %v, want %v", c.name, got, c.want)
		}
	}
	// The window stays active for its whole span (restarts and quiet mode).
	m := &MaintenancePolicy{Windows: []MaintWindow{{Days: []int{6}, Start: 22 * 60, Hours: 4}}}
	sat := time.Date(2026, 12, 19, 22, 0, 0, 0, loc)
	if !m.active(sat) || !m.active(sat.Add(3*time.Hour+59*time.Minute)) || m.active(sat.Add(4*time.Hour)) || m.active(sat.Add(-time.Minute)) {
		t.Fatal("window span")
	}
}

// Days and hour: once a day; an hour the spring change skips runs right
// after the gap, the repeated autumn hour runs once.
func TestScheduleHourDST(t *testing.T) {
	loc := belgrade(t)
	at := func(hour int) func(time.Time) (time.Time, bool) {
		return func(now time.Time) (time.Time, bool) { return scheduleDay([]int{0}, hour, false, nil, now.In(loc)) }
	}
	for _, c := range []struct {
		start time.Time
		hour  int
		want  []string
	}{
		{time.Date(2026, 3, 29, 0, 0, 0, 0, loc), 2, []string{"Sun 03-29 03:00 CEST"}},
		{time.Date(2026, 3, 29, 0, 0, 0, 0, loc), 3, []string{"Sun 03-29 03:00 CEST"}},
		{time.Date(2026, 10, 25, 0, 0, 0, 0, loc), 2, []string{"Sun 10-25 02:00 CEST"}},
		{time.Date(2026, 12, 20, 0, 0, 0, 0, loc), 2, []string{"Sun 12-20 02:00 CET"}},
	} {
		if got := onceRuns(c.start, 1, at(c.hour)); !slices.Equal(got, c.want) {
			t.Errorf("%s hour %d: runs %v, want %v", c.start.Format("2006-01-02"), c.hour, got, c.want)
		}
	}
	// Due for the whole hour after the gap (a busy device tries again).
	gap := time.Date(2026, 3, 29, 3, 59, 0, 0, loc)
	if !scheduleDue([]int{0}, 2, false, nil, gap) || scheduleDue([]int{0}, 2, false, nil, gap.Add(time.Minute)) {
		t.Fatal("the hour after the gap")
	}
}

// Script schedules and automations: a time the spring change skips runs
// right after the gap, the repeated autumn time once, up to 10 minutes late.
func TestSlotDueDST(t *testing.T) {
	loc := belgrade(t)
	slot := func(minute int) func(time.Time) (time.Time, bool) {
		return func(now time.Time) (time.Time, bool) { return slotDue(minute, now.In(loc)) }
	}
	for _, c := range []struct {
		start  time.Time
		minute int
		want   []string
	}{
		{time.Date(2026, 3, 29, 0, 0, 0, 0, loc), 2*60 + 30, []string{"Sun 03-29 03:00 CEST"}},
		{time.Date(2026, 3, 29, 0, 0, 0, 0, loc), 2*60 + 55, []string{"Sun 03-29 03:00 CEST"}},
		{time.Date(2026, 10, 25, 0, 0, 0, 0, loc), 2*60 + 30, []string{"Sun 10-25 02:30 CEST"}},
		{time.Date(2026, 10, 25, 0, 0, 0, 0, loc), 2*60 + 55, []string{"Sun 10-25 02:55 CEST"}},
		{time.Date(2026, 12, 20, 0, 0, 0, 0, loc), 2*60 + 30, []string{"Sun 12-20 02:30 CET"}},
	} {
		if got := onceRuns(c.start, 1, slot(c.minute)); !slices.Equal(got, c.want) {
			t.Errorf("%s %02d:%02d: runs %v, want %v", c.start.Format("2006-01-02"), c.minute/60, c.minute%60, got, c.want)
		}
	}
	// Up to 10 minutes late (the monitor loop may be late), not 11.
	at := time.Date(2026, 12, 20, 2, 30, 0, 0, loc)
	if _, ok := slotDue(150, at.Add(10*time.Minute+59*time.Second)); !ok {
		t.Fatal("10 minutes late")
	}
	if _, ok := slotDue(150, at.Add(11*time.Minute)); ok {
		t.Fatal("11 minutes late")
	}
	if _, ok := slotDue(150, at.Add(-time.Second)); ok {
		t.Fatal("early")
	}
}

// A ring of 7 days with weekly runs installs on the next run (calendar
// days count), also in the week of a DST change (167 hours) and when this
// run is earlier in the day than the last one.
func TestUpdateRingDST(t *testing.T) {
	loc := belgrade(t)
	first := time.Date(2026, 3, 23, 3, 0, 5, 0, loc)
	if ringWaits(first, 7, time.Date(2026, 3, 30, 3, 0, 2, 0, loc)) {
		t.Fatal("the spring week: the update waits another week")
	}
	if ringWaits(first.Add(-time.Hour), 7, time.Date(2026, 3, 30, 3, 0, 2, 0, loc)) {
		t.Fatal("exactly 7 days")
	}
	if !ringWaits(first, 7, time.Date(2026, 3, 29, 3, 0, 5, 0, loc)) {
		t.Fatal("6 days: still waits")
	}
	if ringWaits(time.Date(2026, 10, 19, 3, 0, 5, 0, loc), 7, time.Date(2026, 10, 26, 3, 0, 0, 0, loc)) {
		t.Fatal("the autumn week")
	}
	// First seen late in the hour of the run (in UTC, as stored), the next
	// run early in it.
	if ringWaits(time.Date(2026, 3, 23, 3, 59, 0, 0, loc).UTC(), 7, time.Date(2026, 3, 30, 3, 0, 30, 0, loc)) {
		t.Fatal("late in the hour")
	}
	if !ringWaits(first, 1, time.Date(2026, 3, 23, 23, 59, 0, 0, loc)) || ringWaits(first, 1, time.Date(2026, 3, 24, 0, 0, 0, 0, loc)) {
		t.Fatal("a ring of one day")
	}
	// First seen at the end of a long window (Monday 23:50 in a window from
	// 20:00), the next weekly run at its start (Monday 20:00): calendar days
	// count, the time of day does not.
	if ringWaits(time.Date(2026, 12, 7, 23, 50, 0, 0, loc).UTC(), 7, time.Date(2026, 12, 14, 20, 0, 0, 0, loc)) {
		t.Fatal("late in a long window: the update slips a week")
	}
	if !ringWaits(time.Date(2026, 12, 7, 23, 50, 0, 0, loc).UTC(), 7, time.Date(2026, 12, 13, 23, 59, 0, 0, loc)) {
		t.Fatal("6 calendar days: still waits")
	}
	// A ring of 3 days: first seen Monday at any time, through on Thursday.
	for _, h := range []int{0, 12, 23} {
		f := time.Date(2026, 12, 14, h, 30, 0, 0, loc)
		if !ringWaits(f, 3, time.Date(2026, 12, 16, 23, 59, 0, 0, loc)) || ringWaits(f, 3, time.Date(2026, 12, 17, 0, 1, 0, 0, loc)) {
			t.Fatalf("a ring of 3 days, first seen %02d:30", h)
		}
	}
}

// A restart at the deadline: once on the deadline day, then once a day
// while the device still needs it, connected or not (the task waits until
// it comes on); a restart since the deadline waits for the new scan and is
// not forced again on the day it happened; in the window, once per window
// start, also for a deadline inside a window past midnight.
func TestRestartDue(t *testing.T) {
	loc := belgrade(t)
	deadline := time.Date(2026, 12, 14, 14, 0, 0, 0, loc) // a Monday
	var boot *time.Time
	var scanned time.Time
	var mw *MaintenancePolicy
	due := func(now time.Time) (time.Time, bool) {
		return restartDue(deadline, mw, boot, scanned, now.In(loc))
	}
	start := time.Date(2026, 12, 14, 0, 0, 0, 0, loc)
	if got, want := onceRuns(start, 3, due), []string{"Mon 12-14 14:00 CET", "Tue 12-15 00:00 CET", "Wed 12-16 00:00 CET"}; !slices.Equal(got, want) {
		t.Fatalf("daily: %v, want %v", got, want)
	}
	// Restarted after the deadline: wait for the scan after the restart.
	b := deadline.Add(10 * time.Minute)
	boot, scanned = &b, deadline.Add(-time.Hour)
	if _, ok := due(time.Date(2026, 12, 15, 10, 0, 0, 0, loc)); ok {
		t.Fatal("restarted, report from before the restart")
	}
	scanned = b.Add(5 * time.Minute)
	// The scan after the restart still asks for one: not again that day.
	if _, ok := due(b.Add(30 * time.Minute)); ok {
		t.Fatal("forced again on the day of the restart")
	}
	if key, ok := due(time.Date(2026, 12, 15, 10, 0, 0, 0, loc)); !ok || !key.Equal(time.Date(2026, 12, 15, 0, 0, 0, 0, loc)) {
		t.Fatal("the scan after the restart still needs one: once the next day")
	}
	// A restart before the deadline does not hold the forced one back.
	early := deadline.Add(-3 * time.Hour)
	boot, scanned = &early, early.Add(5*time.Minute)
	if _, ok := due(deadline); !ok {
		t.Fatal("restarted before the deadline")
	}
	boot, scanned = nil, time.Time{}
	if _, ok := due(deadline.Add(-time.Minute)); ok {
		t.Fatal("before the deadline")
	}
	// With a Saturday 22:00 window of 4 hours: once per window.
	mw = &MaintenancePolicy{Windows: []MaintWindow{{Days: []int{6}, Start: 22 * 60, Hours: 4}}}
	if got, want := onceRuns(start, 14, due), []string{"Sat 12-19 22:00 CET", "Sat 12-26 22:00 CET"}; !slices.Equal(got, want) {
		t.Fatalf("window: %v, want %v", got, want)
	}
	// A deadline inside a daily window past midnight (22:00 for 4 hours):
	// at the deadline, then in every following window, no day skipped.
	mw = &MaintenancePolicy{Windows: []MaintWindow{{Days: []int{0, 1, 2, 3, 4, 5, 6}, Start: 22 * 60, Hours: 4}}}
	deadline = time.Date(2026, 12, 15, 1, 0, 0, 0, loc)
	if got, want := onceRuns(start, 4, due), []string{"Tue 12-15 01:00 CET", "Tue 12-15 22:00 CET", "Wed 12-16 22:00 CET", "Thu 12-17 22:00 CET"}; !slices.Equal(got, want) {
		t.Fatalf("deadline in a window past midnight: %v, want %v", got, want)
	}
}

// Zones whose spring DST change skips midnight itself: the day still has
// its run (script and automation slots, daily installations, windows, the
// day keys), at the first instant of the date.
func TestMidnightDST(t *testing.T) {
	all := []int{0, 1, 2, 3, 4, 5, 6}
	for _, c := range []struct {
		zone string
		y    int
		m    time.Month
		d    int
	}{
		{"America/Santiago", 2026, 9, 6},
		{"America/Havana", 2026, 3, 8},
		{"Atlantic/Azores", 2026, 3, 29},
	} {
		loc, err := time.LoadLocation(c.zone)
		if err != nil {
			t.Fatal(err)
		}
		noon := time.Date(c.y, c.m, c.d, 12, 0, 0, 0, loc)
		first := midnight(noon)
		if first.Day() != c.d || first.Hour() != 1 || first.Minute() != 0 || !first.Add(-time.Second).Before(first) || first.Add(-time.Second).Day() == c.d {
			t.Fatalf("%s: midnight = %s", c.zone, first)
		}
		if got := wallClock(noon, 0); !got.Equal(first) {
			t.Errorf("%s: wallClock 00:00 = %s, want %s", c.zone, got, first)
		}
		if got := wallClock(noon, 30); !got.Equal(first) {
			t.Errorf("%s: wallClock 00:30 = %s, want %s", c.zone, got, first)
		}
		if got := wallClock(noon, 90); got.Hour() != 1 || got.Minute() != 30 || got.Day() != c.d {
			t.Errorf("%s: wallClock 01:30 = %s", c.zone, got)
		}
		start := time.Date(c.y, c.m, c.d-2, 12, 0, 0, 0, loc)
		perDay := func(name string, due func(now time.Time) (time.Time, bool)) {
			t.Helper()
			runs := map[string]int{}
			var mark time.Time
			for u := start; u.Before(start.Add(4 * 24 * time.Hour)); u = u.Add(time.Minute) {
				key, ok := due(u)
				if !ok || !mark.Before(key) {
					continue
				}
				mark = key
				runs[u.In(loc).Format("01-02")]++
			}
			for back := -1; back <= 1; back++ {
				day := time.Date(c.y, c.m, c.d+back, 12, 0, 0, 0, loc).Format("01-02")
				if runs[day] != 1 {
					t.Errorf("%s %s: %d runs on %s (%v)", c.zone, name, runs[day], day, runs)
				}
			}
		}
		for _, minute := range []int{0, 30, 60, 300, 23 * 60} {
			perDay("slot "+strconv.Itoa(minute), func(now time.Time) (time.Time, bool) { return slotDue(minute, now.In(loc)) })
		}
		for _, hour := range []int{0, 1, 5, 23} {
			perDay("hour "+strconv.Itoa(hour), func(now time.Time) (time.Time, bool) { return scheduleDay(all, hour, false, nil, now.In(loc)) })
		}
		for _, w := range []MaintWindow{{Days: all, Start: 0, Hours: 1}, {Days: all, Start: 22 * 60, Hours: 4}, {Days: all, Start: 23 * 60, Hours: 3}} {
			m := &MaintenancePolicy{Windows: []MaintWindow{w}}
			perDay("window "+w.Time(), func(now time.Time) (time.Time, bool) { return scheduleDay(nil, 0, true, m, now.In(loc)) })
		}
		// The day key carries the right date (device_patches.auto_install_on).
		if k, ok := scheduleDay(all, 5, false, nil, time.Date(c.y, c.m, c.d, 5, 10, 0, 0, loc)); !ok || k.Day() != c.d {
			t.Errorf("%s: day key %s", c.zone, k)
		}
		// Quiet mode: a window at 00:00 is active right after the change.
		m := &MaintenancePolicy{Windows: []MaintWindow{{Days: []int{int(noon.Weekday())}, Start: 0, Hours: 2}}}
		if !m.active(first) || !m.active(first.Add(59*time.Minute)) {
			t.Errorf("%s: the 00:00 window is not active after the change", c.zone)
		}
	}
}

// Overlapping windows (Monday 20:00 for 8 hours, Tuesday 00:00 for 1 hour):
// Windows updates install once per window start day, not again when the
// later window ends and the earlier one is the newest active again.
func TestAutoInstallOverlappingWindows(t *testing.T) {
	loc := belgrade(t)
	mw := &MaintenancePolicy{Windows: []MaintWindow{{Days: []int{1}, Start: 20 * 60, Hours: 8}, {Days: []int{2}, Start: 0, Hours: 1}}}
	var on *time.Time
	var runs []string
	start := time.Date(2026, 12, 14, 12, 0, 0, 0, loc) // a Monday
	for u := start; u.Before(start.Add(24 * time.Hour)); u = u.Add(time.Minute) {
		day, due := scheduleDay(nil, 0, true, mw, u)
		if !due || autoInstallDone(on, day) {
			continue
		}
		// stored as a date, read back as UTC midnight
		d := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.UTC)
		on = &d
		runs = append(runs, u.Format("Mon 15:04"))
	}
	if want := []string{"Mon 20:00", "Tue 00:00"}; !slices.Equal(runs, want) {
		t.Fatalf("runs %v, want %v", runs, want)
	}
	if autoInstallDone(nil, start) || !autoInstallDone(&start, start) || autoInstallDone(&start, start.AddDate(0, 0, 1)) || !autoInstallDone(&start, start.AddDate(0, 0, -1)) {
		t.Fatal("autoInstallDone")
	}
}
