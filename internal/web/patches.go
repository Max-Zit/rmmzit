package web

import (
	"context"
	"encoding/csv"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Windows Update: the agents report missing updates (patch reports); the
// console shows them per device and for all devices, installs chosen
// updates, and installs automatically on a schedule (patch policy).

const settingPatchPolicy = "patch_policy"

// Patch policy modes.
const (
	PatchAutoOff      = "off"
	PatchAutoSecurity = "security"
	PatchAutoAll      = "all"
)

// PatchPolicy is the schedule of automatic installations.
type PatchPolicy struct {
	Mode   string `json:"mode"`   // off, security, all (feature upgrades never)
	Days   []int  `json:"days"`   // time.Weekday values
	Hour   int    `json:"hour"`   // server time, 0–23
	Reboot bool   `json:"reboot"` // restart when an installation needs it (before restart modes)
	// Policies: in the maintenance window instead of days and hour; an update
	// ring delay; how the device restarts.
	InWindow     bool   `json:"in_window,omitempty"`
	DelayDays    int    `json:"delay_days,omitempty"`
	RestartMode  string `json:"restart_mode,omitempty"`  // never, auto, deadline
	DeadlineDays int    `json:"deadline_days,omitempty"` // deadline mode: days the user may postpone
}

func defaultPatchPolicy() PatchPolicy {
	return PatchPolicy{Mode: PatchAutoOff, Days: []int{3}, Hour: 3}
}

// Patches loads the patch policy.
func (s *Server) Patches(ctx context.Context) PatchPolicy {
	p := defaultPatchPolicy()
	if err := s.store.GetSetting(ctx, settingPatchPolicy, &p); err != nil {
		return defaultPatchPolicy()
	}
	return p
}

// Day reports whether the policy runs on weekday d.
func (p PatchPolicy) Day(d int) bool {
	for _, x := range p.Days {
		if x == d {
			return true
		}
	}
	return false
}

// pick selects the updates the policy installs; with an update ring, an
// update waits DelayDays after the server first saw it (Defender
// definitions never wait).
func (p PatchPolicy) pick(r *proto.PatchReport, seen map[string]time.Time, now time.Time) []string {
	var ids []string
	for i := range r.Updates {
		u := &r.Updates[i]
		if u.Upgrade() || u.Held() || (p.Mode == PatchAutoSecurity && !u.Security()) || !proto.ValidUpdateID(u.ID) {
			continue
		}
		if !u.Definitions() && ringWaits(seen[u.ID+"\x00"+ringVersion(u)], p.DelayDays, now) {
			continue
		}
		ids = append(ids, u.ID)
	}
	if len(ids) > proto.MaxPatchInstall {
		ids = ids[:proto.MaxPatchInstall]
	}
	return ids
}

// savePatchReport stores a report from an agent (agent channel).
func (s *Server) savePatchReport(ctx context.Context, d *store.Device, r *proto.PatchReport) error {
	if len(r.Updates) > 1000 {
		r.Updates = r.Updates[:1000]
	}
	if len(r.History) > 50 {
		r.History = r.History[:50]
	}
	if r.Install != nil && len(r.Install.Results) > proto.MaxPatchInstall {
		r.Install.Results = r.Install.Results[:proto.MaxPatchInstall]
	}
	prev, err := s.store.SavePatchReport(ctx, d.ID, r)
	if err != nil {
		return err
	}
	// Write the outcome of a finished installation to the audit log once (a
	// new finish time), and at most patchAuditsPerHour times an hour per
	// device: a hostile agent could otherwise fill the log with made-up runs.
	if in := r.Install; in != nil && !in.Finished.IsZero() && (prev == nil || prev.Install == nil ||
		!prev.Install.Finished.Equal(in.Finished)) && s.patchAuditAllowed(d.ID) {
		ok, failed := 0, 0
		for _, x := range in.Results {
			if x.Result == 2 || x.Result == 3 {
				ok++
			} else {
				failed++
			}
		}
		detail := "updates on " + d.Hostname + ": " + strconv.Itoa(ok) + " installed, " + strconv.Itoa(failed) + " failed"
		if in.Error != "" {
			detail += "; error: " + trimText(in.Error, 2000)
		}
		if in.RebootRequired {
			detail += "; restart required"
			if in.Rebooting {
				detail += " (restarting in 5 minutes)"
			}
		}
		_ = s.store.Audit(ctx, "agent", "", "patch.result", "device:"+strconv.FormatInt(d.ID, 10), detail)
	}
	return nil
}

// ---- device page

type devicePatchesData struct {
	D        *store.Device
	Online   bool
	Report   *proto.PatchReport
	At       time.Time
	Security int
}

func (s *Server) handleDevicePatches(w http.ResponseWriter, r *http.Request) {
	d := s.deviceFor(w, r)
	if d == nil {
		return
	}
	rep, at, err := s.store.PatchReport(r.Context(), d.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	pd := &devicePatchesData{D: d, Online: s.Connected(d.ID), Report: rep, At: at}
	if rep != nil {
		sort.SliceStable(rep.Updates, func(i, j int) bool { return rep.Updates[i].Security() && !rep.Updates[j].Security() })
		for i := range rep.Updates {
			if rep.Updates[i].Security() {
				pd.Security++
			}
		}
	}
	s.render(w, r, http.StatusOK, "patches", &Page{Title: d.Hostname, Nav: "devices", Data: pd})
}

func (s *Server) handlePatchScan(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	s.startTask(w, r, d, "patch.scan", "Search for updates", nil, struct{}{})
}

func (s *Server) handlePatchInstall(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	back := s.deviceURL(d, "/updates")
	if err := r.ParseForm(); err != nil {
		s.redirect(w, r, back, "Choose at least one update.")
		return
	}
	rep, _, err := s.store.PatchReport(r.Context(), d.ID)
	if err != nil || rep == nil {
		s.redirect(w, r, back, "Choose at least one update.")
		return
	}
	known := map[string]string{}
	for _, u := range rep.Updates {
		known[strings.ToLower(u.ID)] = u.Title
	}
	var ids, titles []string
	for _, id := range r.Form["id"] {
		if t, ok := known[strings.ToLower(id)]; ok && proto.ValidUpdateID(id) && len(ids) < proto.MaxPatchInstall {
			ids, titles = append(ids, id), append(titles, t)
		}
	}
	if len(ids) == 0 {
		s.redirect(w, r, back, "Choose at least one update.")
		return
	}
	in := proto.PatchInstall{IDs: ids, Reboot: r.FormValue("reboot") == "1", By: s.issuer(r)}
	s.startTask(w, r, d, "patch.install", "Install %s updates", []string{strconv.Itoa(len(ids))}, patchInstallTask{PatchInstall: in, Titles: titles})
}

// ---- all devices

type patchRow struct {
	store.DevicePatches
	Online bool
	patchFacts
}

type patchOverviewData struct {
	Rows   []patchRow
	Counts patchCounts
	Filter string
	CSV    string // this list as CSV
	// Hidden: rows not shown on the page (more than maxPatchRows; the CSV
	// has them all).
	Hidden int
}

// maxPatchRows is how many devices the Updates page shows.
const maxPatchRows = 2000

func (s *Server) handlePatchOverview(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.PatchOverview(r.Context(), userFrom(r))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	now := s.now()
	pd := &patchOverviewData{Filter: updateFilter(r.FormValue("show"))}
	for _, dp := range list {
		f := patchFactsOf(dp, now)
		pd.Counts.add(f)
		if f.matches(pd.Filter) {
			pd.Rows = append(pd.Rows, patchRow{DevicePatches: dp, Online: s.Connected(dp.ID), patchFacts: f})
		}
	}
	if r.FormValue("format") == "csv" {
		s.patchCSV(w, r, pd)
		return
	}
	if len(pd.Rows) > maxPatchRows {
		pd.Hidden = len(pd.Rows) - maxPatchRows
		pd.Rows = pd.Rows[:maxPatchRows]
	}
	pd.CSV = "/updates?format=csv"
	if pd.Filter != "" {
		pd.CSV += "&show=" + pd.Filter
	}
	s.render(w, r, http.StatusOK, "patchoverview", &Page{Title: "Updates", Nav: "updates", Data: pd})
}

// patchCSV writes the Updates list as shown (filter) as a CSV file.
func (s *Server) patchCSV(w http.ResponseWriter, r *http.Request, pd *patchOverviewData) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="rmmzit-updates-`+s.now().Format("20060102-1504")+`.csv"`)
	c := csv.NewWriter(w)
	_ = c.Write([]string{"id", "name", "hostname", "customer", "site", "os", "online", "missing", "security", "restart_required", "search_failed", "search_error", "last_searched", "state"})
	for _, x := range pd.Rows {
		missing, security, state, searched, scanErr := "", "", "", "", ""
		if rep := x.Report; rep != nil {
			missing, security, state = strconv.Itoa(x.Missing), strconv.Itoa(x.Security), rep.State
			if !rep.ScannedAt.IsZero() {
				searched = fmtTime(&rep.ScannedAt)
			}
			scanErr = rep.ScanError
		}
		row := []string{strconv.FormatInt(x.ID, 10), x.Hostname, x.RealHostname, x.Customer, x.Site, x.OS, strconv.FormatBool(x.Online),
			missing, security, strconv.FormatBool(x.Reboot), strconv.FormatBool(x.Failed), trimText(scanErr, 500), searched, state}
		for i := range row {
			row[i] = csvCell(row[i])
		}
		_ = c.Write(row)
	}
	c.Flush()
	s.audit(r, "updates.export", "updates", "exported the update state of %d devices as CSV", len(pd.Rows))
}

// ---- policy

var weekdays = []int{1, 2, 3, 4, 5, 6, 0}

// RunPatchSchedule starts the automatic installations that are due (called
// every minute by the monitor loop).
func (s *Server) RunPatchSchedule(ctx context.Context) {
	def := defaultPatchPolicy()
	pr, err := s.cachedPolicies(ctx)
	if err != nil {
		s.log.Warn("patch schedule: cannot load policies", "err", err)
		return
	}
	now := s.now().Local()
	list, err := s.store.PatchOverview(ctx, nil)
	if err != nil {
		s.log.Warn("patch schedule: cannot load devices", "err", err)
		return
	}
	for _, dp := range list {
		// The device's policy, or the built-in settings (off).
		p, l := pr.updates(dp.ID, def)
		mw, _ := pr.maintenance(dp.ID)
		if p.Mode == PatchAutoOff {
			continue
		}
		// Once a day; a window past midnight counts for the day it started.
		day, due := scheduleDay(p.Days, p.Hour, p.InWindow, mw, now)
		if !due {
			continue
		}
		rep := dp.Report
		if rep == nil || rep.State != proto.PatchIdle || !s.Connected(dp.ID) ||
			autoInstallDone(dp.AutoInstallOn, day) {
			continue
		}
		ids := p.pick(rep, s.windowsUpdatesSeen(ctx, dp.ID, rep), s.now())
		if len(ids) == 0 {
			if err := s.store.MarkAutoInstall(ctx, dp.ID, day); err != nil {
				s.log.Warn("patch schedule", "device", dp.ID, "err", err)
			}
			continue
		}
		var until time.Time
		if p.InWindow {
			_, until, _ = mw.windowSpan(now) // it must not start after the window
		}
		in := proto.PatchInstall{IDs: ids, Reboot: p.restartMode() == RestartAuto, By: "automatic"}
		if !until.IsZero() {
			in.RebootBefore = &until // an installation may take longer than the window
		}
		d := &store.Device{ID: dp.ID, Hostname: dp.Hostname}
		qctx := ctx
		if l != nil { // it runs only while this policy still asks for it
			qctx = withPolicy(ctx, l.Policy)
		}
		s.changes.Lock()
		if !s.restartOrdered(ctx, dp.ID) { // else tried again after it
			if _, err := s.queueTaskUntil(qctx, d, "system", "patch.install", "Install %s updates (automatic)", []string{strconv.Itoa(len(ids))}, patchInstallTask{PatchInstall: in}, until,
				store.AlsoAutoInstall(dp.ID, day)); err != nil {
				s.log.Warn("patch schedule", "device", dp.ID, "err", err)
			}
		}
		s.changes.Unlock()
	}
}

const patchAuditsPerHour = 12

// patchAuditAllowed counts an installation outcome of a device against its
// hourly allowance (real runs take minutes each).
func (s *Server) patchAuditAllowed(deviceID int64) bool {
	s.patchAudits.Lock()
	defer s.patchAudits.Unlock()
	if s.patchAudits.m == nil {
		s.patchAudits.m = map[int64][]time.Time{}
	}
	now := s.now()
	for id, v := range s.patchAudits.m {
		if v = prune(v, now.Add(-time.Hour)); len(v) == 0 {
			delete(s.patchAudits.m, id)
		} else {
			s.patchAudits.m[id] = v
		}
	}
	if len(s.patchAudits.m[deviceID]) >= patchAuditsPerHour {
		return false
	}
	s.patchAudits.m[deviceID] = append(s.patchAudits.m[deviceID], now)
	return true
}

// trimText cuts s to at most n bytes on a rune boundary, with an ellipsis.
func trimText(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// autoInstallDone reports whether the automatic installation already ran
// for day or a later one (on is the date stored in auto_install_on):
// overlapping windows (Monday 20:00 for 8 hours and Tuesday 00:00) switch
// between their start days, and must not install once per switch.
func autoInstallDone(on *time.Time, day time.Time) bool {
	return on != nil && on.Format("2006-01-02") >= day.Format("2006-01-02")
}
