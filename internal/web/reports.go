package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/mail"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Reports: the state of a customer's devices over a period — devices,
// Windows updates, alerts and technician activity. The console shows them
// as a printable page (the browser saves it as PDF) and emails them on a
// schedule to each customer's recipients.

const settingReports = "reports"

// ReportSettings control the emailed reports.
type ReportSettings struct {
	Mode string `json:"mode"` // off, weekly, monthly
	// Day is the weekday (weekly, 0 Sunday) or the day of the month (1–28).
	Day  int `json:"day"`
	Hour int `json:"hour"`
	// Recipients per customer ID; Copy gets every customer's report.
	Recipients map[string][]string `json:"recipients"`
	Copy       []string            `json:"copy"`
	// Language of the emailed reports.
	Language string `json:"language"`
	// LastRun is the period last sent (2026-W43 or 2026-10).
	LastRun string `json:"last_run"`
	// Period is being sent: Done holds the customers whose report is out,
	// the others are tried again at Next, up to reportTries times.
	Period string          `json:"period,omitempty"`
	Done   map[string]bool `json:"done,omitempty"`
	Tries  int             `json:"tries,omitempty"`
	Next   time.Time       `json:"next,omitzero"`
}

const (
	reportTries = 8
	reportRetry = 30 * time.Minute
)

// period is the report period now falls in once its hour has come ("" when
// no report is due on this day yet).
func (x ReportSettings) period(now time.Time) string {
	if now.Hour() < x.Hour {
		return ""
	}
	switch x.Mode {
	case "weekly":
		if int(now.Weekday()) == x.Day {
			y, wk := now.ISOWeek()
			return fmt.Sprintf("%d-W%02d", y, wk)
		}
	case "monthly":
		if now.Day() == x.Day {
			return now.Format("2006-01")
		}
	}
	return ""
}

// Reports loads the report settings.
func (s *Server) Reports(ctx context.Context) ReportSettings {
	x, _ := s.loadReports(ctx)
	return x
}

func (s *Server) loadReports(ctx context.Context) (ReportSettings, error) {
	x := ReportSettings{Mode: "off", Day: 1, Hour: 7}
	if err := s.store.GetSetting(ctx, settingReports, &x); err != nil {
		return ReportSettings{Mode: "off", Day: 1, Hour: 7}, err
	}
	return x, nil
}

// updateReports changes the stored settings (of the sending) and keeps what
// an administrator saved meanwhile.
func (s *Server) updateReports(ctx context.Context, f func(x *ReportSettings)) error {
	s.reportsMu.Lock()
	defer s.reportsMu.Unlock()
	x, err := s.loadReports(ctx)
	if err != nil {
		return err
	}
	f(&x)
	return s.store.SetSetting(ctx, settingReports, x)
}

// Report is the content of one report.
type Report struct {
	Customer   string
	CustomerID int64
	Days       int
	From, To   time.Time
	Devices    []reportDevice
	Online     int
	Offline7   int // not seen for more than 7 days
	OS         []store.Counted
	// Windows updates
	UpToDate, Missing, Security, Reboot, NoReport int
	// OldScan: no missing updates known, but the last check is older than a
	// week or failed; these devices do not count as up to date.
	OldScan  int
	Updates  int // missing updates in total
	Alerts   *store.AlertStats
	Activity map[string]int
	Outdated int // agents older than the installer
	// Security and health now: fixable vulnerabilities, disk and RAID
	// problems, failing network checks.
	VulnCritical, VulnHigh   int
	VulnOff                  bool            // the vulnerability scan is switched off or never ran
	VulnAt                   time.Time       // the last scan, when it is old or had problems (else zero)
	VulnTop                  []store.Counted // programs with fixable vulnerabilities, by devices
	DisksChecked, DiskIssues int             // devices with a disk health report, with a problem
	NetChecks, NetFailing    int
}

type reportDevice struct {
	*store.Device
	Online     bool
	Missing    int
	Security   int
	Reboot     bool
	Searched   bool
	Old        *time.Time // the last check for updates, when it is old or failed
	OpenAlerts int
}

// Count returns an activity count (template).
func (r *Report) Count(action string) int { return r.Activity[action] }

// AlertTitle names an alert kind (template).
func (r *Report) AlertTitle(kind string) string {
	if t, ok := alertTitles[kind]; ok {
		return t
	}
	return kind
}

// buildReport collects a report of a customer (0: all customers u may see).
func (s *Server) buildReport(ctx context.Context, u *store.User, customerID int64, days int) (*Report, error) {
	now := s.now()
	rep := &Report{CustomerID: customerID, Days: days, From: now.AddDate(0, 0, -days), To: now}
	if customerID != 0 {
		c, err := s.store.Customer(ctx, customerID)
		if err != nil {
			return nil, err
		}
		if u != nil && !u.SeesCustomer(customerID) {
			return nil, store.ErrNotFound
		}
		rep.Customer = c.Name
	}
	all, err := s.store.PatchOverview(ctx, u)
	if err != nil {
		return nil, err
	}
	open, err := s.store.OpenAlertsByDevice(ctx)
	if err != nil {
		return nil, err
	}
	pkg := s.packages()
	os := map[string]int{}
	var ids []int64
	for _, dp := range all {
		if customerID != 0 && dp.CustomerID != customerID {
			continue
		}
		d := reportDevice{Device: dp.Device, Online: s.Connected(dp.ID), OpenAlerts: open[dp.ID]}
		ids = append(ids, dp.ID)
		if d.Online {
			rep.Online++
		}
		if dp.LastSeenAt == nil || now.Sub(*dp.LastSeenAt) > 7*24*time.Hour {
			rep.Offline7++
		}
		name := dp.OS
		if name == "" {
			name = "unknown"
		}
		os[name]++
		if pkg.Offers(dp.Device) {
			rep.Outdated++
		}
		if r := dp.Report; r != nil && !r.ScannedAt.IsZero() {
			d.Searched = true
			d.Missing, d.Reboot = len(r.Updates), r.RebootRequired
			for i := range r.Updates {
				if r.Updates[i].Security() {
					d.Security++
				}
			}
			if now.Sub(r.ScannedAt) > reportFresh || r.ScanError != "" {
				at := r.ScannedAt
				d.Old = &at
			}
			rep.Updates += d.Missing
			switch {
			case d.Security > 0:
				rep.Security++
				rep.Missing++
			case d.Missing > 0:
				rep.Missing++
			case d.Old != nil:
				rep.OldScan++
			default:
				rep.UpToDate++
			}
			if d.Reboot {
				rep.Reboot++
			}
		} else {
			rep.NoReport++
		}
		rep.Devices = append(rep.Devices, d)
	}
	for n, c := range os {
		rep.OS = append(rep.OS, store.Counted{Name: n, Count: c})
	}
	sort.Slice(rep.OS, func(i, j int) bool {
		return rep.OS[i].Count > rep.OS[j].Count || rep.OS[i].Count == rep.OS[j].Count && rep.OS[i].Name < rep.OS[j].Name
	})
	if ids == nil {
		ids = []int64{}
	}
	if rep.Alerts, err = s.store.ReportAlerts(ctx, ids, rep.From); err != nil {
		return nil, err
	}
	if rep.Activity, err = s.store.ReportActivity(ctx, ids, rep.From); err != nil {
		return nil, err
	}
	if err := s.reportHealth(ctx, rep, ids); err != nil {
		return nil, err
	}
	return rep, nil
}

// reportFresh is how old a check may be to count as the state now.
const reportFresh = 7 * 24 * time.Hour

// ---- pages

type reportsData struct {
	Customers []store.Customer
	Days      int
}

func (s *Server) handleReports(w http.ResponseWriter, r *http.Request) {
	cs, err := s.store.Customers(r.Context(), userFrom(r))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "reports", &Page{Title: "Reports", Nav: "reports", Data: &reportsData{Customers: cs, Days: 30}})
}

func reportDays(v string) int {
	switch n, _ := strconv.Atoi(v); n {
	case 7, 30, 90:
		return n
	}
	return 30
}

func (s *Server) handleReportView(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	cid, _ := strconv.ParseInt(r.FormValue("customer"), 10, 64)
	if cid == 0 && !u.IsAdmin() && !u.AllCustomers {
		s.forbidden(w, r)
		return
	}
	rep, err := s.buildReport(r.Context(), u, cid, reportDays(r.FormValue("days")))
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "report.view", "customer:"+strconv.FormatInt(cid, 10), "viewed the %d-day report of %q", rep.Days, reportName(rep))
	s.render(w, r, http.StatusOK, "reportview", &Page{Title: "Report", Nav: "reports", Data: rep})
}

func reportName(rep *Report) string {
	if rep.Customer == "" {
		return "all customers"
	}
	return rep.Customer
}

// ---- settings and email

type reportSettingsData struct {
	S         ReportSettings
	Customers []store.Customer
	Days      []int
	Hours     []int
	Emailing  bool
}

// Emails returns a customer's recipients as one line (template).
func (x ReportSettings) Emails(id int64) string {
	return strings.Join(x.Recipients[strconv.FormatInt(id, 10)], ", ")
}

func (s *Server) handleReportSettings(w http.ResponseWriter, r *http.Request) {
	cs, err := s.store.Customers(r.Context(), userFrom(r))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	hours := make([]int, 24)
	for i := range hours {
		hours[i] = i
	}
	e := s.Email(r.Context())
	s.render(w, r, http.StatusOK, "reportsettings", &Page{Title: "Reports", Nav: "settings",
		Data: &reportSettingsData{S: s.Reports(r.Context()), Customers: cs, Days: weekdays, Hours: hours, Emailing: e.Configured()}})
}

// parseEmails splits a list of addresses (commas, semicolons, spaces).
func parseEmails(v string) ([]string, error) {
	var out []string
	for _, f := range strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ';' || r == ' ' || r == '\n' || r == '\r' }) {
		a, err := mail.ParseAddress(f)
		if err != nil {
			return nil, fmt.Errorf("%q is not an email address", f)
		}
		out = append(out, a.Address)
	}
	if len(out) > 20 {
		return nil, errors.New("at most 20 addresses")
	}
	return out, nil
}

func (s *Server) handleReportSettingsSave(w http.ResponseWriter, r *http.Request) {
	x := ReportSettings{Mode: r.FormValue("mode"), Recipients: map[string][]string{}, Language: r.FormValue("language")}
	if !validLang(x.Language) {
		x.Language = "en"
	}
	x.Day, _ = strconv.Atoi(r.FormValue("weekday"))
	if x.Mode == "monthly" {
		x.Day, _ = strconv.Atoi(r.FormValue("monthday"))
	}
	x.Hour, _ = strconv.Atoi(r.FormValue("hour"))
	back := "/settings/reports"
	if (x.Mode != "off" && x.Mode != "weekly" && x.Mode != "monthly") || x.Hour < 0 || x.Hour > 23 ||
		(x.Mode == "weekly" && (x.Day < 0 || x.Day > 6)) || (x.Mode == "monthly" && (x.Day < 1 || x.Day > 28)) {
		s.redirect(w, r, back, "Unknown action.")
		return
	}
	var err error
	if x.Copy, err = parseEmails(r.FormValue("copy")); err != nil {
		s.redirect(w, r, back, err.Error())
		return
	}
	cs, err := s.store.Customers(r.Context(), userFrom(r))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, c := range cs {
		id := strconv.FormatInt(c.ID, 10)
		list, err := parseEmails(r.FormValue("to_" + id))
		if err != nil {
			s.redirect(w, r, back, c.Name+": "+err.Error())
			return
		}
		if len(list) > 0 {
			x.Recipients[id] = list
		}
	}
	if err := s.updateReports(r.Context(), func(old *ReportSettings) {
		x.LastRun, x.Period, x.Done, x.Tries, x.Next = old.LastRun, old.Period, old.Done, old.Tries, old.Next
		if x.Mode != old.Mode || x.Day != old.Day || x.Hour != old.Hour {
			// A new schedule starts with its next time, not with an hour of
			// today that is over.
			if p := x.period(s.now().Local()); p != "" && s.now().Local().Hour() > x.Hour {
				x.LastRun = p
			}
		}
		*old = x
	}); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.reports", "settings", "reports: %s, day %d, %02d:00, %d customers with recipients, copy to %v", x.Mode, x.Day, x.Hour, len(x.Recipients), x.Copy)
	s.redirect(w, r, back, "Saved.")
}

// handleReportSend emails one customer's report now (to check the setup).
func (s *Server) handleReportSend(w http.ResponseWriter, r *http.Request) {
	cid, _ := strconv.ParseInt(r.FormValue("customer"), 10, 64)
	back := "/settings/reports"
	x := s.Reports(r.Context())
	to := append(append([]string{}, x.Recipients[strconv.FormatInt(cid, 10)]...), x.Copy...)
	if len(to) == 0 {
		s.redirect(w, r, back, "This customer has no report recipients.")
		return
	}
	refused, err := s.emailReport(r.Context(), cid, to, x.Mode)
	if err != nil {
		s.redirectErr(w, r, back, err)
		return
	}
	to = refused.accepted(to)
	if len(refused) > 0 {
		s.audit(r, "report.email", "customer:"+strconv.FormatInt(cid, 10), "report emailed to %s, refused for %s", strings.Join(to, ", "), refused)
		s.redirectErr(w, r, back, uiErrf("Report sent to %s, but the mail server refused these recipients: %s", strings.Join(to, ", "), refused.String()))
		return
	}
	s.audit(r, "report.email", "customer:"+strconv.FormatInt(cid, 10), "report emailed to %s", strings.Join(to, ", "))
	s.redirect(w, r, back, translate(s.lang(r, userFrom(r)), "Report sent to %s.", strings.Join(to, ", ")))
}

func modeDays(mode string) int {
	if mode == "monthly" {
		return 30
	}
	return 7
}

// emailReport renders and sends one customer's report.
func (s *Server) emailReport(ctx context.Context, cid int64, to []string, mode string) (refusedMails, error) {
	rep, err := s.buildReport(ctx, nil, cid, modeDays(mode))
	if err != nil {
		return nil, err
	}
	e := s.Email(ctx)
	lang := s.Reports(ctx).Language
	if !validLang(lang) {
		lang = "en"
	}
	p := &Page{Title: "Report", Lang: lang, Version: s.Version, Data: rep}
	html, err := s.renderString("reportmail", p)
	if err != nil {
		return nil, err
	}
	subject := p.T("RMMZit report: %s, last %d days", reportName(rep), rep.Days)
	text := p.T("The report is in the HTML part of this email.")
	return s.sendMail(ctx, e, to, subject, text, html)
}

// RunReports emails the scheduled reports that are due (monitor loop): from
// their hour on, also when the server was off then. A report that could not
// be sent is tried again on the same day.
func (s *Server) RunReports(ctx context.Context) {
	x, err := s.loadReports(ctx)
	now := s.now().Local()
	period := x.period(now)
	if err != nil || period == "" || x.LastRun == period || (x.Period == period && now.Before(x.Next)) {
		return
	}
	tries := 1
	if x.Period == period {
		tries = x.Tries + 1
	}
	// Stored before anything is sent: without it a mail could go out twice.
	if err := s.updateReports(ctx, func(x *ReportSettings) {
		if x.Period != period {
			x.Done = map[string]bool{}
		}
		x.Period, x.Tries, x.Next = period, tries, now.Add(reportRetry)
		if tries >= reportTries {
			x.LastRun = period
		}
	}); err != nil {
		s.log.Warn("reports: cannot save the run", "err", err)
		return
	}
	done := map[string]bool{}
	if x.Period == period {
		done = x.Done
	}
	cs, err := s.store.Customers(ctx, nil)
	if err != nil {
		s.log.Warn("reports: cannot list customers", "err", err)
		return
	}
	failed := 0
	for _, c := range cs {
		id := strconv.FormatInt(c.ID, 10)
		to := append(append([]string{}, x.Recipients[id]...), x.Copy...)
		if len(to) == 0 || done[id] {
			continue
		}
		target := "customer:" + strconv.FormatInt(c.ID, 10)
		refused, err := s.emailReport(ctx, c.ID, to, x.Mode)
		if err != nil {
			s.log.Warn("reports: email failed", "customer", c.Name, "err", err)
			_ = s.store.Audit(ctx, "system", "", "report.email", target, "scheduled report of "+c.Name+" failed: "+err.Error())
			failed++
			continue
		}
		if err := s.updateReports(ctx, func(x *ReportSettings) {
			if x.Done == nil {
				x.Done = map[string]bool{}
			}
			x.Done[id] = true
		}); err != nil {
			s.log.Warn("reports: cannot save the run", "err", err)
		}
		_ = s.store.Audit(ctx, "system", "", "report.email", target, "scheduled report of "+c.Name+" sent to "+strings.Join(refused.accepted(to), ", ")+refusedNote(refused))
	}
	if failed == 0 {
		if err := s.updateReports(ctx, func(x *ReportSettings) { x.LastRun, x.Done = period, nil }); err != nil {
			s.log.Warn("reports: cannot save the run", "err", err)
		}
	}
}

func refusedNote(l refusedMails) string {
	if len(l) == 0 {
		return ""
	}
	return ", refused for " + l.String()
}

// reportHealth adds the vulnerabilities, disk health and network checks of
// the report's devices.
func (s *Server) reportHealth(ctx context.Context, rep *Report, ids []int64) error {
	in := map[int64]bool{}
	for _, id := range ids {
		in[id] = true
	}
	var v VulnSettings
	if err := s.store.GetSetting(ctx, settingVulns, &v); err != nil {
		return err
	}
	rep.VulnOff = !v.Enabled || v.LastScan.IsZero()
	if !rep.VulnOff && (v.LastError != "" || rep.To.Sub(v.LastScan) > 2*24*time.Hour) {
		rep.VulnAt = v.LastScan
	}
	if vs, err := s.store.SevereVulns(ctx, []string{"critical", "high"}, true); err != nil {
		return err
	} else if !rep.VulnOff {
		devs := map[string]map[int64]bool{}
		for _, v := range vs {
			if !in[v.DeviceID] || v.Fix == "none" {
				continue
			}
			switch v.Severity {
			case "critical":
				rep.VulnCritical++
			case "high":
				rep.VulnHigh++
			default:
				continue
			}
			k := strings.TrimSpace(v.Product + " " + v.Version)
			if devs[k] == nil {
				devs[k] = map[int64]bool{}
			}
			devs[k][v.DeviceID] = true
		}
		for k, d := range devs {
			rep.VulnTop = append(rep.VulnTop, store.Counted{Name: k, Count: len(d)})
		}
		sort.Slice(rep.VulnTop, func(i, j int) bool {
			a, b := rep.VulnTop[i], rep.VulnTop[j]
			return a.Count > b.Count || a.Count == b.Count && a.Name < b.Name
		})
		if len(rep.VulnTop) > 10 {
			rep.VulnTop = rep.VulnTop[:10]
		}
	}
	hs, err := s.store.DiskHealth(ctx, 0)
	if err != nil {
		return err
	}
	{
		for id, h := range hs {
			if !in[id] {
				continue
			}
			rep.DisksChecked++
			bad := false
			for _, d := range h.Health.Disks {
				bad = bad || d.Health == proto.HealthWarning || d.Health == proto.HealthFailing
			}
			for _, a := range h.Health.Arrays {
				bad = bad || a.Health == proto.HealthWarning || a.Health == proto.HealthFailing
			}
			if bad {
				rep.DiskIssues++
			}
		}
	}
	cs, err := s.store.NetChecks(ctx, 0)
	if err != nil {
		return err
	}
	for _, c := range cs {
		if in[c.DeviceID] {
			rep.NetChecks++
			if !c.OK {
				rep.NetFailing++
			}
		}
	}
	return nil
}
