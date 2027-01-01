package web

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Program updates, update rings, restarts with a deadline and maintenance
// windows: the parts of a policy that decide when devices change.

// AppUpdatePolicy updates the installed programs that winget or Chocolatey
// know, on set days or in the maintenance window.
type AppUpdatePolicy struct {
	Winget    bool     `json:"winget"`
	Choco     bool     `json:"choco"`
	Exclude   []string `json:"exclude,omitempty"` // package IDs or parts of names
	Days      []int    `json:"days"`
	Hour      int      `json:"hour"`
	InWindow  bool     `json:"in_window,omitempty"`  // in the maintenance window instead of days and hour
	DelayDays int      `json:"delay_days,omitempty"` // update ring: a new version waits this long
}

// MaintenancePolicy sets when devices may be busy: installations "in the
// maintenance window", forced restarts, and no new alerts while quiet.
type MaintenancePolicy struct {
	Windows []MaintWindow `json:"windows"`
	Quiet   bool          `json:"quiet,omitempty"` // no new alerts during a window
}

// MaintWindow is a weekly time span, server time.
type MaintWindow struct {
	Days  []int  `json:"days"`  // weekdays it starts on
	Start int    `json:"start"` // minute of the day
	Hours int    `json:"hours"` // 1–24
	Key   string `json:"-"`     // the row of the form
}

// Time is the start as HH:MM.
func (w MaintWindow) Time() string { return fmt.Sprintf("%02d:%02d", w.Start/60, w.Start%60) }

// active reports whether now is inside one of the windows.
func (m *MaintenancePolicy) active(now time.Time) bool {
	_, ok := m.windowStart(now)
	return ok
}

// windowStart returns when the window now is inside started (the latest
// start if windows overlap): what runs once per window keys on it, so a
// window past midnight does not run again on the next day.
func (m *MaintenancePolicy) windowStart(now time.Time) (time.Time, bool) {
	start, _, ok := m.windowSpan(now)
	return start, ok
}

// windowSpan is windowStart with the end: the last end of the windows now
// is inside.
func (m *MaintenancePolicy) windowSpan(now time.Time) (start, end time.Time, found bool) {
	if m == nil {
		return start, end, false
	}
	y, mo, dd := now.Date()
	for _, w := range m.Windows {
		// A window can start today or on an earlier day and still run.
		for back := 0; back <= 1; back++ {
			d := time.Date(y, mo, dd-back, 12, 0, 0, 0, now.Location()) // noon: that date, whatever DST does at midnight
			if !containsInt(w.Days, int(d.Weekday())) {
				continue
			}
			st := wallClock(d, w.Start)
			// Known limit: the length is in real hours, so a window over a
			// DST change ends an hour earlier or later by the clock.
			e := st.Add(time.Duration(w.Hours) * time.Hour)
			if now.Before(st) || !now.Before(e) {
				continue
			}
			if !found || st.After(start) {
				start = st
			}
			if !found || e.After(end) {
				end = e
			}
			found = true
		}
	}
	return start, end, found
}

// midnight is the first instant of t's calendar date in t's zone. Where the
// spring DST change skips midnight itself (America/Santiago, America/Havana,
// Atlantic/Azores) time.Date(…, 0, 0, …) falls back to 23:00 of the day
// before; then the date starts at the change.
func midnight(t time.Time) time.Time {
	y, m, d := t.Date()
	m0 := time.Date(y, m, d, 0, 0, 0, 0, t.Location())
	if m0.Day() == d {
		return m0
	}
	_, end := m0.ZoneBounds()
	return end
}

// wallClock is the time minute (of the day) on day's date in day's
// location. A time the spring DST change skips is the first instant after
// the gap; a time the autumn change repeats is its first occurrence.
// Known limit: the repeated half hour of a 30-minute DST change
// (Australia/Lord_Howe) is not recognised as repeated.
func wallClock(day time.Time, minute int) time.Time {
	h, m := minute/60, minute%60
	y, mo, d := day.Date()
	t := time.Date(y, mo, d, h, m, 0, 0, day.Location())
	if e := t.Add(-time.Hour); e.Day() == t.Day() && e.Hour() == h && e.Minute() == m {
		return e // the repeated hour: the first one
	}
	if t.Day() == d && t.Hour() == h && t.Minute() == m {
		return t
	}
	// Skipped: time.Date moved the wall time forward (into the period after
	// the gap, which starts at the change) or back (into the period before
	// it, which ends at the change; also onto the day before when midnight
	// is skipped).
	ty, tmo, td := t.Date()
	got := time.Date(ty, tmo, td, t.Hour(), t.Minute(), 0, 0, time.UTC)
	want := time.Date(y, mo, d, h, m, 0, 0, time.UTC)
	start, end := t.ZoneBounds()
	if got.After(want) {
		if !start.IsZero() {
			return start
		}
	} else if !end.IsZero() {
		return end
	}
	return t
}

func (m *MaintenancePolicy) validate() error {
	if len(m.Windows) > 14 {
		return errors.New("at most 14 maintenance windows")
	}
	for _, w := range m.Windows {
		if len(w.Days) == 0 || w.Start < 0 || w.Start >= 1440 || w.Hours < 1 || w.Hours > 24 {
			return errors.New("each maintenance window needs at least one day, its start and 1–24 hours")
		}
	}
	return nil
}

func (a *AppUpdatePolicy) validate() error {
	if a.Hour < 0 || a.Hour > 23 || len(a.Days) > 7 || len(a.Exclude) > 100 || a.DelayDays < 0 || a.DelayDays > 60 {
		return errors.New("program updates: choose the days, an hour 0–23 and a delay of 0–60 days")
	}
	if !a.InWindow && len(a.Days) == 0 && (a.Winget || a.Choco) {
		return errors.New("program updates: choose at least one day")
	}
	return nil
}

// scheduleDue reports whether an installation set for days and hour, or for
// the maintenance window, is due now.
func scheduleDue(days []int, hour int, inWindow bool, mw *MaintenancePolicy, now time.Time) bool {
	_, ok := scheduleDay(days, hour, inWindow, mw, now)
	return ok
}

// scheduleDay reports whether an installation set for days and hour, or for
// the maintenance window, is due now, and the day its time slot started on
// (the once-a-day key): for a window past midnight the day it started.
func scheduleDay(days []int, hour int, inWindow bool, mw *MaintenancePolicy, now time.Time) (time.Time, bool) {
	if inWindow {
		start, ok := mw.windowStart(now)
		return midnight(start), ok
	}
	if !containsInt(days, int(now.Weekday())) {
		return time.Time{}, false
	}
	day := midnight(now)
	if now.Hour() == hour {
		return day, true
	}
	// An hour the spring DST change skips runs in the hour after the gap.
	if st := wallClock(day, hour*60); st.Hour() != hour && st.Day() == day.Day() && !now.Before(st) && now.Before(st.Add(time.Hour)) {
		return day, true
	}
	return time.Time{}, false
}

// slotDue reports whether a daily time slot at minute (of the day) is due
// now, up to 10 minutes late, and its start (the once key). A time the
// spring DST change skips is due right after the gap; the repeated autumn
// hour is due once, in its first pass.
func slotDue(minute int, now time.Time) (time.Time, bool) {
	due := wallClock(midnight(now), minute)
	return due, due.Day() == now.Day() && !now.Before(due) && now.Sub(due) < 11*time.Minute
}

func (pr *policyResolver) appUpdates(deviceID int64) (*AppUpdatePolicy, *policyLevel) {
	if l := pr.part(deviceID, func(p *PolicySettings) bool { return p.AppUpdates != nil }); l != nil {
		return l.Settings.AppUpdates, l
	}
	return nil, nil
}

func (pr *policyResolver) maintenance(deviceID int64) (*MaintenancePolicy, *policyLevel) {
	if l := pr.part(deviceID, func(p *PolicySettings) bool { return p.Maintenance != nil }); l != nil {
		return l.Settings.Maintenance, l
	}
	return nil, nil
}

func isWindowsOS(os string) bool { return os == "" || strings.Contains(os, "Windows") }

// ---- update rings

// ringWaits reports whether a new item first seen at first still waits for
// the ring's delay: a delay of N days lets it through from the Nth calendar
// day (in now's zone) after the day it was first seen, at any time of that
// day. First seen is when a run found it (anywhere in a window of up to 24
// hours, or a late task), so the time of day must not count.
func ringWaits(first time.Time, delayDays int, now time.Time) bool {
	if delayDays <= 0 || first.IsZero() {
		return false
	}
	fy, fm, fd := first.In(now.Location()).Date()
	ny, nm, nd := now.Date()
	return time.Date(ny, nm, nd, 0, 0, 0, 0, time.UTC).Before(time.Date(fy, fm, fd+delayDays, 0, 0, 0, 0, time.UTC))
}

// windowsUpdatesSeen records the updates of a report and returns when each
// was first seen.
func (s *Server) windowsUpdatesSeen(ctx context.Context, deviceID int64, r *proto.PatchReport) map[string]time.Time {
	items := make([]store.Seen, 0, len(r.Updates))
	for _, u := range r.Updates {
		if proto.ValidUpdateID(u.ID) {
			items = append(items, store.Seen{ID: u.ID, Version: ringVersion(&u)})
		}
	}
	seen, err := s.store.FirstSeen(ctx, "wu", deviceID, items)
	if err != nil {
		s.log.Warn("update rings: cannot record updates", "err", err)
	}
	return seen
}

// ringVersion is the version of an update as the update rings record it.
func ringVersion(u *proto.PatchUpdate) string { return trimText(u.SeenVersion(), maxSeenVersion) }

// ---- program updates

// RunAppUpdates starts the program updates of policies that are due (monitor
// loop, every minute), once a day per device (a window past midnight counts
// for the day it started).
func (s *Server) RunAppUpdates(ctx context.Context) {
	pr, err := s.cachedPolicies(ctx)
	if err != nil {
		return
	}
	now := s.now().Local()
	choco := s.softwareSettings(ctx).Chocolatey
	for id, sc := range pr.scopes {
		a, l := pr.appUpdates(id)
		if a == nil || (!a.Winget && !(a.Choco && choco)) || !isWindowsOS(sc.OS) {
			continue
		}
		mw, _ := pr.maintenance(id)
		day, due := scheduleDay(a.Days, a.Hour, a.InWindow, mw, now)
		if !due {
			continue
		}
		var until time.Time
		if a.InWindow {
			// Nothing runs outside the window: a device that is off is tried
			// again as long as the window is open, and the task ends with it.
			if !s.Connected(id) {
				continue
			}
			_, until, _ = mw.windowSpan(now)
		}
		d := &store.Device{ID: id, Hostname: sc.Hostname}
		args := appsUpdateTask{Winget: a.Winget, Choco: a.Choco, Exclude: a.Exclude, DelayDays: a.DelayDays, Until: until}
		s.changing(func() {
			// Else tried again after it; a device that is off gets the task now
			// (its hour may be over by then), and the task waits (afterRestart).
			if s.Connected(id) && s.restartOrdered(ctx, id) {
				return
			}
			_, err := s.queueTaskUntil(withPolicy(ctx, l.Policy), d, "policy "+l.Policy.Name, "apps.update", "Update programs (automatic)", nil, args, until,
				store.OnceMark("apps:"+strconv.FormatInt(id, 10), day))
			if err != nil && !errors.Is(err, store.ErrAlready) {
				s.log.Warn("program updates", "device", id, "err", err)
			}
		})
	}
}

// changing runs fn while no other loop starts an installation or a restart
// (see restartFree).
func (s *Server) changing(fn func()) {
	s.changes.Lock()
	defer s.changes.Unlock()
	fn()
}

// restartWait is how long after a restart was ordered nothing new is
// installed: the notice of the user, and some time to shut down.
const restartWait = restartNotice + 5*time.Minute

// restartOrdered reports whether a policy ordered a restart of the device
// that has not happened yet: an installation started now would be cut off.
func (s *Server) restartOrdered(ctx context.Context, id int64) bool {
	ok, err := s.store.PolicyRestart(ctx, id, s.now().Add(-restartWait))
	return err != nil || ok
}

// restartFree reports whether a policy may restart the device now: nothing
// runs on it or waits for it, it installs no system updates, and no
// automatic installation is about to start. The loops that install and the
// one that restarts hold s.changes while they look and queue, so they do not
// pass each other.
func (s *Server) restartFree(ctx context.Context, pr *policyResolver, dp *store.DevicePatches, u PatchPolicy, now time.Time) bool {
	if n, err := s.store.ActiveTasks(ctx, dp.ID); err != nil || n > 0 || s.installingUpdates(dp.ID) {
		return false
	}
	if !s.Connected(dp.ID) {
		return true // nothing is installed on it now
	}
	mw, _ := pr.maintenance(dp.ID)
	if u.Mode != PatchAutoOff {
		if day, due := scheduleDay(u.Days, u.Hour, u.InWindow, mw, now); due && !autoInstallDone(dp.AutoInstallOn, day) {
			return false
		}
	}
	if a, _ := pr.appUpdates(dp.ID); a != nil && isWindowsOS(dp.OS) && (a.Winget || a.Choco && s.softwareSettings(ctx).Chocolatey) {
		if day, due := scheduleDay(a.Days, a.Hour, a.InWindow, mw, now); due {
			at, err := s.store.Marked(ctx, "apps:"+strconv.FormatInt(dp.ID, 10))
			if err != nil || at.Before(day) {
				return false
			}
		}
	}
	return true
}

// afterRestart waits until a device that restarts after an installation, or
// because a policy ordered it, is back (its notice runs for some minutes): what starts meanwhile would be cut
// off. It gives up after restartWait.
func (s *Server) afterRestart(ctx context.Context, d *store.Device) error {
	for end := time.Now().Add(restartWait); time.Now().Before(end); {
		if !s.restartOrdered(ctx, d.ID) {
			rep, _, err := s.store.PatchReport(ctx, d.ID)
			if err != nil || rep == nil || rep.Install == nil || !rep.Install.Rebooting || s.now().Sub(rep.Install.Finished) >= restartWait {
				return err
			}
			if x, err := s.store.Device(ctx, d.ID); err != nil || x.BootTime != nil && x.BootTime.After(rep.Install.Finished) {
				return err
			}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(restartPoll):
		}
	}
	return nil
}

// restartPoll is how often afterRestart looks (a variable for tests).
var restartPoll = 5 * time.Second

// maxSeenVersion is the longest program version an update ring records.
const maxSeenVersion = 100

// appsUpdateTask updates the programs with newer versions.
type appsUpdateTask struct {
	Winget    bool     `json:"winget"`
	Choco     bool     `json:"choco"`
	Exclude   []string `json:"exclude,omitempty"`
	DelayDays int      `json:"delay_days,omitempty"`
	// Until is the end of the maintenance window: no program starts later.
	Until time.Time `json:"until,omitzero"`
}

// excluded reports whether a package is on the policy's exclude list.
func excluded(list []string, p proto.WingetPackage) bool {
	for _, x := range list {
		x = strings.ToLower(strings.TrimSpace(x))
		if x != "" && (strings.EqualFold(p.ID, x) || strings.Contains(strings.ToLower(p.Name), x)) {
			return true
		}
	}
	return false
}

func taskAppsUpdate(s *Server, ctx context.Context, d *store.Device, t *store.DeviceTask) (taskOutcome, error) {
	var a appsUpdateTask
	if err := taskArgs(t, &a); err != nil {
		return taskOutcome{}, err
	}
	if err := s.afterRestart(ctx, d); err != nil {
		return taskOutcome{}, err
	}
	var updated, failed, skipped, waiting int
	closed := false // the maintenance window ended meanwhile
	var done []string
	source := func(name, kind string, list, upgrade func(id string) any) error {
		var res proto.WingetResult
		if err := s.call(ctx, d.ID, t.CreatedBy, kind, list(""), &res, 10*time.Minute); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		valid := func(p proto.WingetPackage) bool {
			ok := proto.ValidWingetID(p.ID)
			if name == "choco" {
				ok = proto.ValidChocoID(p.ID)
			}
			return ok && len(p.Available) <= maxSeenVersion
		}
		items := make([]store.Seen, 0, len(res.Packages))
		for _, p := range res.Packages {
			if valid(p) {
				items = append(items, store.Seen{ID: p.ID, Version: p.Available})
			}
		}
		seen, err := s.store.FirstSeen(ctx, name, d.ID, items)
		if err != nil {
			return err
		}
		for _, p := range res.Packages {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if !a.Until.IsZero() && !s.now().Before(a.Until) {
				closed = true
				return nil
			}
			if excluded(a.Exclude, p) {
				continue
			}
			if !valid(p) {
				skipped++ // the agent would refuse it
				continue
			}
			if unknownVersion(p.Version) {
				skipped++ // winget would offer it every day again
				continue
			}
			if ringWaits(seen[p.ID+"\x00"+p.Available], a.DelayDays, s.now()) {
				waiting++
				continue
			}
			var r proto.WingetResult
			err := s.call(ctx, d.ID, t.CreatedBy, kind, upgrade(p.ID), &r, 27*time.Minute)
			if err == nil && r.ExitCode == 0 {
				updated++
				done = append(done, fmt.Sprintf("%s %s → %s", p.ID, p.Version, p.Available))
				continue
			}
			if err == nil && name == "winget" && wingetCannotUpdate(r.ExitCode) {
				skipped++
				s.taskAudit(ctx, t, d, "software.upgrade", "winget cannot update %s on %q (code 0x%X): %s", p.ID, d.Hostname, uint32(r.ExitCode), clip(r.Output, 300)) // #nosec G115 -- exit codes are 32-bit
				continue
			}
			failed++
			if err != nil {
				s.taskAudit(ctx, t, d, "software.upgrade", "%s upgrade %s on %q failed: %v", name, p.ID, d.Hostname, err)
			} else {
				s.taskAudit(ctx, t, d, "software.upgrade", "%s upgrade %s on %q: exit code %d\n%s", name, p.ID, d.Hostname, r.ExitCode, clip(r.Output, auditOutput))
			}
		}
		return nil
	}
	// One source that does not work on the device does not keep the other from
	// its programs.
	var broken []error
	if a.Winget {
		if err := source("winget", proto.KindWinget,
			func(string) any { return proto.Winget{Action: proto.WingetUpgrades} },
			func(id string) any { return proto.Winget{Action: proto.WingetUpgrade, ID: id} }); err != nil {
			if ctx.Err() != nil || errors.Is(err, errNotNow) || !s.Connected(d.ID) {
				return taskOutcome{}, err
			}
			broken = append(broken, err)
		}
	}
	if a.Choco && !closed && s.softwareSettings(ctx).Chocolatey { // off: Chocolatey is skipped
		if err := source("choco", proto.KindChoco,
			func(string) any { return proto.Choco{Action: proto.ChocoOutdated} },
			func(id string) any { return proto.Choco{Action: proto.ChocoUpgrade, ID: id} }); err != nil {
			if ctx.Err() != nil || errors.Is(err, errNotNow) || !s.Connected(d.ID) {
				return taskOutcome{}, err
			}
			broken = append(broken, err)
		}
	}
	link := s.deviceURL(d, "/software")
	if len(done) > 0 {
		s.taskAudit(ctx, t, d, "software.upgrade", "updated on %q: %s", d.Hostname, strings.Join(done, "; "))
		s.requestInventory(ctx, d.ID)
	}
	if len(broken) > 0 {
		return taskOutcome{}, errors.Join(broken...)
	}
	if closed {
		return outcome(failed == 0, link, "%s programs updated, %s failed; the maintenance window ended, the rest waits for the next one", updated, failed), nil
	}
	if updated+failed+skipped+waiting == 0 {
		return outcome(true, link, "all programs are up to date"), nil
	}
	return outcome(failed == 0, link, "%s programs updated, %s failed, %s skipped (winget cannot update them), %s wait for the update ring", updated, failed, skipped, waiting), nil
}

func init() { taskKinds["apps.update"] = taskAppsUpdate }

// ---- restarts with a deadline

// Restart modes of the Windows Update part.
const (
	RestartNever    = "never"
	RestartAuto     = "auto"     // 5 minutes after the installation
	RestartDeadline = "deadline" // the user is asked; forced at the deadline
)

// restartMode is how a device restarts after updates.
func (p PatchPolicy) restartMode() string {
	switch {
	case p.RestartMode != "":
		return p.RestartMode
	case p.Reboot:
		return RestartAuto
	}
	return RestartNever
}

// noticeEvery is how often a pending restart request is sent to the agent
// again (it may have restarted in between).
const noticeEvery = 30 * time.Minute

type restartNotices struct {
	mu   sync.Mutex
	sent map[int64]time.Time
}

func (n *restartNotices) due(id int64, now time.Time) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.sent == nil {
		n.sent = map[int64]time.Time{}
	}
	if now.Sub(n.sent[id]) < noticeEvery {
		return false
	}
	n.sent[id] = now
	return true
}

func (n *restartNotices) forget(id int64) {
	n.mu.Lock()
	delete(n.sent, id)
	n.mu.Unlock()
}

const (
	restartNoticeWorkers = 32
	restartNoticeTime    = 20 * time.Second
)

// inParallel runs the functions, at most n at once, and waits for them.
func inParallel(n int, list []func()) {
	slots := make(chan struct{}, n)
	var wg sync.WaitGroup
	for _, fn := range list {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			fn()
		})
	}
	wg.Wait()
}

// RunRestarts handles the restarts that policies ask for (monitor loop):
// a device that needs a restart after updates gets a request with a
// deadline, its user is asked by the tray icon, and at the deadline (in the
// maintenance window, if the device has one) the server restarts it: at
// most maxForcedRestarts times per request, then it is left to people.
func (s *Server) RunRestarts(ctx context.Context) {
	pr, err := s.cachedPolicies(ctx)
	if err != nil {
		return
	}
	list, err := s.store.PatchOverview(ctx, nil)
	if err != nil {
		return
	}
	reqs, err := s.store.RestartRequests(ctx)
	if err != nil {
		return
	}
	now := s.now()
	// The notices go out together at the end: a device that does not answer
	// must not hold up the restarts of the others.
	var notices []func()
	defer func() { inParallel(restartNoticeWorkers, notices) }()
	notice := func(id int64, n proto.RestartNotice) {
		notices = append(notices, func() {
			if err := s.call(ctx, id, "system", proto.KindRestartNotice, n, nil, restartNoticeTime); err != nil {
				s.log.Debug("restart notice", "device", id, "err", err)
			}
		})
	}
	for _, dp := range list {
		u, l := pr.updates(dp.ID, defaultPatchPolicy())
		req, has := reqs[dp.ID]
		if u.InWindow && u.restartMode() == RestartAuto {
			s.lateRestart(ctx, pr, &dp, u, l, now)
		}
		if dp.Report == nil || !dp.Report.RebootRequired || u.restartMode() != RestartDeadline {
			if has {
				_ = s.store.DeleteRestartRequest(ctx, dp.ID)
				s.notices.forget(dp.ID)
				if s.Connected(dp.ID) {
					notice(dp.ID, proto.RestartNotice{})
				}
			}
			continue
		}
		d := &store.Device{ID: dp.ID, Hostname: dp.Hostname}
		if !has {
			req = store.RestartRequest{DeviceID: dp.ID, RequestedAt: now, Deadline: now.Add(time.Duration(u.DeadlineDays) * 24 * time.Hour)}
			if err := s.store.AddRestartRequest(ctx, dp.ID, req.Deadline); err != nil {
				continue
			}
			_ = s.store.Audit(ctx, "system", "", "restart.request", deviceTarget(d),
				fmt.Sprintf("policy %q asks the user of %q to restart by %s", l.Policy.Name, dp.Hostname, req.Deadline.Local().Format("2006-01-02 15:04")))
		}
		if s.Connected(dp.ID) && s.notices.due(dp.ID, now) {
			notice(dp.ID, proto.RestartNotice{Deadline: req.Deadline})
		}
		if !has || now.Before(req.Deadline) {
			continue // a new request is forced from the next round on, as stored
		}
		id := strconv.FormatInt(dp.ID, 10)
		n, err := s.forcedRestarts(ctx, id, req)
		if err != nil || (n == 0 && s.oldRestartMark(ctx, id, req, now.Local())) {
			continue
		}
		mw, _ := pr.maintenance(dp.ID)
		key, due := restartDue(req.Deadline, mw, dp.BootTime, dp.Report.ScannedAt, now.Local())
		if !due {
			continue
		}
		var until time.Time
		if mw != nil && len(mw.Windows) > 0 {
			// Only inside the window: a device that is off is not restarted
			// when it comes on later that day.
			if !s.Connected(dp.ID) {
				continue
			}
			_, until, _ = mw.windowSpan(now.Local())
			// The user gets a notice of 10 minutes; the restart itself belongs
			// into the window too.
			if until = until.Add(-restartNotice); !now.Before(until) {
				continue
			}
		}
		s.changing(func() {
			if n >= maxForcedRestarts || s.restartFree(ctx, pr, &dp, u, now.Local()) {
				s.forceRestart(withPolicy(ctx, l.Policy), d, l.Policy.Name, req, n, key, until)
			}
		})
	}
}

// lateRestart makes up, in a later maintenance window, the automatic restart
// of an installation that ended after its own window: once per
// installation.
func (s *Server) lateRestart(ctx context.Context, pr *policyResolver, dp *store.DevicePatches, u PatchPolicy, l *policyLevel, now time.Time) {
	r := dp.Report
	mw, _ := pr.maintenance(dp.ID)
	if l == nil || r == nil || !r.RebootRequired || r.State != proto.PatchIdle || r.Install == nil || !s.Connected(dp.ID) {
		return
	}
	in := r.Install
	if in.By != "automatic" || !in.RebootRequired || in.Rebooting || in.Error != "" || in.Finished.IsZero() || dp.BootTime != nil && dp.BootTime.After(in.Finished) {
		return
	}
	start, until, ok := mw.windowSpan(now.Local())
	if until = until.Add(-restartNotice); !ok || !start.After(in.Finished) || !now.Before(until) || s.policyRestartWaits(ctx, dp.ID) {
		return
	}
	s.changes.Lock()
	defer s.changes.Unlock()
	if !s.restartFree(ctx, pr, dp, u, now.Local()) {
		return // the next round, or the restart of that installation
	}
	p := proto.Power{Action: "restart", Delay: int(restartNotice / time.Second), Message: restartMessage}
	d := &store.Device{ID: dp.ID, Hostname: dp.Hostname}
	if _, err := s.queueTaskUntil(withPolicy(ctx, l.Policy), d, "policy "+l.Policy.Name, "power", "Restart in %s seconds", []string{"600"}, p, until,
		store.OnceMark("restartlate:"+strconv.FormatInt(dp.ID, 10), in.Finished)); err != nil && !errors.Is(err, store.ErrAlready) {
		s.log.Warn("restart after updates", "device", dp.ID, "err", err)
	}
}

const restartMessage = "Your administrator restarts this computer in 10 minutes to finish installing updates. Save your work."

// restartNotice is how long before a forced restart the user is told.
const restartNotice = 10 * time.Minute

// maxForcedRestarts is how often a policy restarts a device for one restart
// request: a device that still needs a restart after that has a problem a
// restart does not fix.
const maxForcedRestarts = 2

// Marks (policy_marks) of the forced restarts of a device:
//   - restart:<id> is the once-a-day key: the day (its first instant) of the
//     last forced restart. Before 0.25 it held the deadline of the request.
//   - restart1:<id> and restart2:<id> hold the request time of the request
//     whose first and second forced restart they count.
//   - restartstop:<id> holds the request time of the request for which the
//     forced restarts were given up (audited once).

// forcedRestarts counts the forced restarts of the request req.
func (s *Server) forcedRestarts(ctx context.Context, id string, req store.RestartRequest) (int, error) {
	n := 0
	for i := 1; i <= maxForcedRestarts; i++ {
		at, err := s.store.Marked(ctx, "restart"+strconv.Itoa(i)+":"+id)
		if err != nil {
			return 0, err
		}
		if !at.IsZero() && !at.Before(req.RequestedAt) {
			n++
		}
	}
	return n, nil
}

// oldRestartMark handles the upgrade from before 0.25, whose once key was
// the deadline: a mark at or after the request time means the old version
// already forced this restart. It is counted and taken as forced today, so
// the change of the key does not restart the device at once; the next
// forced restart comes on the next day (or in the next day's window).
func (s *Server) oldRestartMark(ctx context.Context, id string, req store.RestartRequest, now time.Time) bool {
	at, err := s.store.Marked(ctx, "restart:"+id)
	if err != nil || at.IsZero() || at.Before(req.RequestedAt) {
		return err != nil
	}
	_, _ = s.store.MarkOnce(ctx, "restart1:"+id, req.RequestedAt)
	_, _ = s.store.MarkOnce(ctx, "restart:"+id, midnight(now))
	return true
}

// forceRestart queues the restart of a device whose deadline is over (n
// forced restarts so far), once for the day key, unless it was already
// forced maxForcedRestarts times for this request or a forced restart still
// waits for the device (a device that is off gets it when it comes on: the
// task waits a day, or until the end of the maintenance window).
func (s *Server) forceRestart(ctx context.Context, d *store.Device, policy string, req store.RestartRequest, n int, key, until time.Time) {
	id := strconv.FormatInt(d.ID, 10)
	if n >= maxForcedRestarts {
		if ok, err := s.store.MarkOnce(ctx, "restartstop:"+id, req.RequestedAt); err == nil && ok {
			_ = s.store.Audit(ctx, "system", "", "restart.request", deviceTarget(d),
				fmt.Sprintf("policy %q restarted %q automatically %d times and it still needs a restart; it is not restarted automatically again", policy, d.Hostname, n))
		}
		return
	}
	if s.policyRestartWaits(ctx, d.ID) {
		return // not marked: the day is tried again when that task is gone
	}
	p := proto.Power{Action: "restart", Delay: int(restartNotice / time.Second), Message: restartMessage}
	if _, err := s.queueTaskUntil(ctx, d, "policy "+policy, "power", "Restart in %s seconds", []string{"600"}, p, until,
		store.OnceMark("restart:"+id, key), store.AlsoMark("restart"+strconv.Itoa(n+1)+":"+id, req.RequestedAt)); err != nil && !errors.Is(err, store.ErrAlready) {
		s.log.Warn("restart deadline", "device", d.ID, "err", err)
	}
}

// policyRestartWaits reports whether a restart a policy queued has not run
// yet (the device was off): another one would restart it twice.
func (s *Server) policyRestartWaits(ctx context.Context, deviceID int64) bool {
	list, err := s.store.DeviceTasks(ctx, deviceID, 0)
	if err != nil {
		return true
	}
	now := s.now()
	for _, t := range list {
		if t.Active() && t.Kind == "power" && strings.HasPrefix(t.CreatedBy, "policy ") && t.ExpiresAt.After(now) {
			return true
		}
	}
	return false
}

// restartsGivenUp reports whether the policy gave up forcing the restart of
// the request req (shown on the device's Policy tab).
func (s *Server) restartsGivenUp(ctx context.Context, req store.RestartRequest) bool {
	at, err := s.store.Marked(ctx, "restartstop:"+strconv.FormatInt(req.DeviceID, 10))
	return err == nil && !at.IsZero() && !at.Before(req.RequestedAt)
}

// restartDue reports whether a device that still needs a restart is
// restarted now, and the once key of that restart: the day (its first
// instant) of now, or of the start of the maintenance window now is in, so
// a restart is forced at most once a day (once per window, also for a
// deadline inside a window past midnight). It is due whether the device is
// connected or not (the task waits until it comes on). A device that
// restarted since the deadline waits for the scan after that restart (the
// agent scans again after a restart), and if that scan still asks for a
// restart, it is not forced again on the day (or in the window) it
// restarted.
func restartDue(deadline time.Time, mw *MaintenancePolicy, boot *time.Time, scanned time.Time, now time.Time) (time.Time, bool) {
	if now.Before(deadline) {
		return time.Time{}, false
	}
	slot := now
	if mw != nil && len(mw.Windows) > 0 {
		start, ok := mw.windowStart(now)
		if !ok {
			return time.Time{}, false
		}
		slot = start
	}
	day := midnight(slot)
	if boot != nil && boot.After(deadline) && (boot.After(scanned) || !boot.Before(day)) {
		return time.Time{}, false
	}
	return day, true
}

// unknownVersion reports whether winget does not know the installed version
// (such packages show as upgradable every day).
func unknownVersion(v string) bool {
	v = strings.TrimSpace(v)
	return v == "" || strings.EqualFold(v, "Unknown") || strings.HasPrefix(v, "<")
}

// wingetCannotUpdate reports winget results that mean the package cannot be
// updated this way (it updates itself, or winget does not know its version):
// not a failure of the policy.
func wingetCannotUpdate(code int) bool {
	switch uint32(code) { // #nosec G115 -- exit codes are 32-bit
	case 0x8A15002B, // no applicable upgrade / version unknown
		0x8A15008E: // install technology differs (for example Microsoft Edge)
		return true
	}
	return false
}
