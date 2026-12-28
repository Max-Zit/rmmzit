package web

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// ---- the list

func (s *Server) handlePolicies(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if !u.CanWrite() {
		s.forbidden(w, r)
		return
	}
	all, err := s.store.Policies(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	list := []store.Policy{}
	for i := range all {
		if canManagePolicy(u, &all[i]) {
			list = append(list, all[i])
		}
	}
	s.render(w, r, http.StatusOK, "policies", &Page{Title: "Policies", Nav: "policies", Data: list})
}

// ---- one policy

type policyData struct {
	P           *store.Policy
	S           PolicySettings
	Updates     PatchPolicy // shown values (the policy's or the built-in ones)
	Alerts      AlertRules
	Services    string
	Apps        AppUpdatePolicy
	Excludes    string
	Maint       []MaintWindow // with an empty row to add
	NewMaint    MaintWindow   // the row "Add a window" adds
	Quiet       bool
	Nets        []NetCheckRule // with an empty row to add
	Blocked     []BlockedApp   // with an empty row to add
	NewBlocked  BlockedApp     // the row "Add a blocked program" adds
	NewNet      NetCheckRule   // the row "Add a check" adds
	Events      []EventRule    // event rules, with an empty row to add
	NewEvent    EventRule
	Procs       []ProcessRule
	NewProc     ProcessRule
	Checks      []ScriptRule // script checks, with an empty row to add
	NewCheck    ScriptRule
	CheckEvery  []int  // the intervals to choose, minutes
	Ignored     string // services left out of the rule for every service
	Logs        []string
	Required    []RequiredApp // with empty rows to add
	NewApp      RequiredApp   // the row "Add a program" adds
	NewRun      Automation    // the row "Add an automation" adds
	Runs        []Automation  // with empty rows to add
	Days        []int
	Hours       []int
	Assigned    []store.Assignment
	Customers   []store.Customer
	Sites       []store.Site
	Devices     []*store.Device
	Tags        []store.Tag // administrators assign policies to tags
	Packages    []store.SoftwarePackage
	Scripts     []store.LibScript
	Chocolatey  bool
	ScriptNames map[int64]string
}

func (s *Server) policyFor(w http.ResponseWriter, r *http.Request) *store.Policy {
	// Read-only users manage no policy: Forbidden, as on the policy pages,
	// before anything is looked up.
	if !userFrom(r).CanWrite() {
		s.forbidden(w, r)
		return nil
	}
	id, ok := pathID(r, "pid")
	if !ok {
		s.notFound(w, r)
		return nil
	}
	p, err := s.store.Policy(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || err == nil && !canManagePolicy(userFrom(r), p) {
		s.notFound(w, r)
		return nil
	}
	if err != nil {
		s.serverError(w, r, err)
		return nil
	}
	return p
}

func (s *Server) handlePolicy(w http.ResponseWriter, r *http.Request) {
	if !userFrom(r).CanWrite() {
		s.forbidden(w, r)
		return
	}
	p := &store.Policy{}
	if r.PathValue("pid") != "" {
		if p = s.policyFor(w, r); p == nil {
			return
		}
	}
	s.showPolicy(w, r, p, http.StatusOK, "")
}

// showPolicy renders the policy editor for p (with the values of a form that
// was refused, and its error).
func (s *Server) showPolicy(w http.ResponseWriter, r *http.Request, p *store.Policy, status int, errMsg string) {
	ctx := r.Context()
	d := &policyData{P: p, Days: weekdays, Chocolatey: s.softwareSettings(ctx).Chocolatey, ScriptNames: map[int64]string{}}
	for h := 0; h < 24; h++ {
		d.Hours = append(d.Hours, h)
	}
	_ = json.Unmarshal(p.Settings, &d.S)
	d.Updates = defaultPatchPolicy()
	if d.S.Updates != nil {
		d.Updates = *d.S.Updates
	}
	d.Updates.RestartMode = d.Updates.restartMode()
	if d.Updates.DeadlineDays == 0 {
		d.Updates.DeadlineDays = 3
	}
	d.Alerts = alertRulesOf(defaultMonitoring())
	if d.S.Alerts != nil {
		d.Alerts = *d.S.Alerts
	}
	d.Services = strings.Join(d.Alerts.WatchServices, "\n")
	d.Ignored = strings.Join(d.Alerts.IgnoreServices, "\n")
	if !d.Alerts.AnyService && len(d.Alerts.IgnoreServices) == 0 {
		d.Ignored = strings.Join(defaultIgnoreServices, "\n")
	}
	d.Apps = AppUpdatePolicy{Winget: true, Days: []int{3}, Hour: 12}
	if d.S.AppUpdates != nil {
		d.Apps = *d.S.AppUpdates
	}
	d.Excludes = strings.Join(d.Apps.Exclude, "\n")
	if d.S.Maintenance != nil {
		d.Maint, d.Quiet = append(d.Maint, d.S.Maintenance.Windows...), d.S.Maintenance.Quiet
	}
	if len(d.Maint) == 0 {
		d.Maint = append(d.Maint, MaintWindow{Days: []int{6}, Start: 22 * 60, Hours: 4})
	}
	for i := range d.Maint {
		d.Maint[i].Key = "w" + strconv.Itoa(i)
	}
	d.NewMaint = MaintWindow{Key: "__KEY__", Start: 22 * 60, Hours: 4}
	if d.S.NetChecks != nil {
		d.Nets = append(d.Nets, d.S.NetChecks.Checks...)
	}
	d.NewNet = NetCheckRule{NetCheck: proto.NetCheck{Kind: proto.NetPing}, FailMinutes: 3}
	if len(d.Nets) == 0 {
		d.Nets = append(d.Nets, d.NewNet)
	}
	d.Logs = proto.EventLogs
	d.NewEvent = EventRule{Log: "System", Count: 1, Minutes: 15, Severity: "warning"}
	d.NewProc = ProcessRule{Severity: "critical"}
	if d.S.Monitors != nil {
		d.Events = append(d.Events, d.S.Monitors.Events...)
		d.Procs = append(d.Procs, d.S.Monitors.Processes...)
		d.Checks = append(d.Checks, d.S.Monitors.Scripts...)
	}
	if len(d.Events) == 0 {
		d.Events = append(d.Events, d.NewEvent)
	}
	if len(d.Procs) == 0 {
		d.Procs = append(d.Procs, d.NewProc)
	}
	d.NewCheck, d.CheckEvery = ScriptRule{Minutes: 5, After: 1}, scriptCheckEvery
	if len(d.Checks) == 0 {
		d.Checks = append(d.Checks, d.NewCheck)
	}
	if d.S.Software != nil {
		d.Required = append(d.Required, d.S.Software.Required...)
	}
	if len(d.Required) == 0 {
		d.Required = append(d.Required, RequiredApp{Source: "winget"})
	}
	d.NewApp = RequiredApp{Source: "winget"}
	if d.S.Software != nil {
		d.Blocked = append(d.Blocked, d.S.Software.Blocked...)
	}
	if len(d.Blocked) == 0 {
		d.Blocked = append(d.Blocked, BlockedApp{})
	}
	if d.S.Automations != nil {
		d.Runs = append(d.Runs, d.S.Automations.Runs...)
	}
	if len(d.Runs) == 0 {
		d.Runs = append(d.Runs, Automation{Minute: 22 * 60})
	}
	for i := range d.Runs {
		d.Runs[i].Key = "r" + strconv.Itoa(i)
	}
	d.NewRun = Automation{Key: "__KEY__", Minute: 22 * 60}
	var err error
	if p.ID != 0 {
		if d.Assigned, err = s.store.PolicyAssignments(ctx, p.ID); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	u := userFrom(r)
	if !u.IsAdmin() && !u.AllCustomers {
		// Only the tags this user sees (a tag name can say something about
		// another customer).
		seen := map[int64]bool{}
		if tags, err := s.store.Tags(ctx, u); err == nil {
			for _, t := range tags {
				seen[t.ID] = true
			}
		}
		d.Assigned = slices.DeleteFunc(d.Assigned, func(a store.Assignment) bool { return a.TargetType == "tag" && !seen[a.TargetID] })
	}
	if d.Customers, err = s.store.Customers(ctx, u); err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, c := range d.Customers {
		sites, err := s.store.Sites(ctx, c.ID)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		d.Sites = append(d.Sites, sites...)
	}
	if d.Devices, err = s.store.Devices(ctx, u, store.DeviceFilter{Limit: 2000}); err != nil {
		s.serverError(w, r, err)
		return
	}
	if u.IsAdmin() {
		d.Tags, _ = s.store.Tags(ctx, u)
	}
	// A customer's policy is assigned only within that customer.
	if p.CustomerID != nil {
		cid := *p.CustomerID
		d.Customers = slices.DeleteFunc(d.Customers, func(c store.Customer) bool { return c.ID != cid })
		d.Sites = slices.DeleteFunc(d.Sites, func(x store.Site) bool { return x.CustomerID != cid })
		d.Devices = slices.DeleteFunc(d.Devices, func(x *store.Device) bool { return x.CustomerID != cid })
	}
	if d.Packages, err = s.store.SoftwarePackages(ctx); err != nil {
		s.serverError(w, r, err)
		return
	}
	if d.Scripts, err = s.store.LibScripts(ctx); err != nil {
		s.serverError(w, r, err)
		return
	}
	for _, x := range d.Scripts {
		d.ScriptNames[x.ID] = x.Name
	}
	title := p.Name
	if p.ID == 0 {
		title = "New policy"
	}
	page := &Page{Title: title, Nav: "policies", Data: d}
	if errMsg != "" {
		page.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "policy", page)
}

// policyForm reads the parts of a policy from the form.
func policyForm(r *http.Request) (PolicySettings, string) {
	var ps PolicySettings
	formErr := "" // an error found while reading; the form is read to its end
	if r.FormValue("updates_set") == "1" {
		u := PatchPolicy{Mode: r.FormValue("mode"), RestartMode: r.FormValue("restart_mode"), InWindow: r.FormValue("when") == "window",
			DelayDays: formInt(r, "delay_days"), DeadlineDays: formInt(r, "deadline_days")}
		u.Reboot = u.RestartMode == RestartAuto // for servers that read the older field
		u.Hour, _ = strconv.Atoi(r.FormValue("hour"))
		u.Days = formDays(r, "day")
		if u.Mode != PatchAutoOff && !u.InWindow && len(u.Days) == 0 {
			formErr = "Choose at least one day."
		}
		ps.Updates = &u
	}
	if r.FormValue("apps_set") == "1" {
		a := &AppUpdatePolicy{Winget: r.FormValue("apps_winget") == "1", Choco: r.FormValue("apps_choco") == "1",
			InWindow: r.FormValue("apps_when") == "window", DelayDays: formInt(r, "apps_delay"), Exclude: textLines(r.FormValue("apps_exclude"))}
		a.Hour, _ = strconv.Atoi(r.FormValue("apps_hour"))
		a.Days = formDays(r, "apps_day")
		ps.AppUpdates = a
	}
	if r.FormValue("net_set") == "1" {
		n := &NetCheckPolicy{Checks: []NetCheckRule{}}
		names, kinds, targets, ports, mins := r.Form["net_name"], r.Form["net_kind"], r.Form["net_target"], r.Form["net_port"], r.Form["net_minutes"]
		for i := range names {
			if i >= len(kinds) || i >= len(targets) || i >= len(ports) || i >= len(mins) {
				break
			}
			c := NetCheckRule{NetCheck: proto.NetCheck{Name: strings.TrimSpace(names[i]), Kind: kinds[i], Target: strings.TrimSpace(targets[i])}}
			if c.Name == "" && c.Target == "" {
				continue
			}
			c.Port, _ = strconv.Atoi(ports[i])
			c.FailMinutes, _ = strconv.Atoi(mins[i])
			n.Checks = append(n.Checks, c)
		}
		ps.NetChecks = n
	}
	if r.FormValue("mon_set") == "1" {
		m := &MonitorPolicy{}
		names, logs, ids, srcs, levels, counts, mins, sevs := r.Form["ev_name"], r.Form["ev_log"], r.Form["ev_ids"], r.Form["ev_source"],
			r.Form["ev_level"], r.Form["ev_count"], r.Form["ev_minutes"], r.Form["ev_severity"]
		for i := range names {
			if i >= len(logs) || i >= len(ids) || i >= len(srcs) || i >= len(levels) || i >= len(counts) || i >= len(mins) || i >= len(sevs) {
				break
			}
			e := EventRule{Name: strings.TrimSpace(names[i]), Log: logs[i], Source: strings.TrimSpace(srcs[i]), Severity: sevs[i]}
			if e.Name == "" && strings.TrimSpace(ids[i]) == "" && e.Source == "" {
				continue
			}
			var err error
			if e.IDs, err = parseEventIDs(ids[i]); err != nil {
				return ps, err.Error()
			}
			e.Level, _ = strconv.Atoi(levels[i])
			e.Count, _ = strconv.Atoi(counts[i])
			e.Minutes, _ = strconv.Atoi(mins[i])
			m.Events = append(m.Events, e)
		}
		pnames, psevs := r.Form["proc_name"], r.Form["proc_severity"]
		for i := range pnames {
			if i >= len(psevs) {
				break
			}
			if n := strings.TrimSpace(pnames[i]); n != "" {
				m.Processes = append(m.Processes, ProcessRule{Name: n, Severity: psevs[i]})
			}
		}
		scripts, every, after := r.Form["chk_script"], r.Form["chk_minutes"], r.Form["chk_after"]
		for i := range scripts {
			if i >= len(every) || i >= len(after) {
				break
			}
			c := ScriptRule{}
			var err error
			if c.ScriptID, err = strconv.ParseInt(scripts[i], 10, 64); err != nil || c.ScriptID <= 0 {
				continue
			}
			c.Minutes, _ = strconv.Atoi(every[i])
			c.After, _ = strconv.Atoi(after[i])
			m.Scripts = append(m.Scripts, c)
		}
		ps.Monitors = m
	}
	if r.FormValue("maint_set") == "1" {
		m := &MaintenancePolicy{Windows: []MaintWindow{}, Quiet: r.FormValue("maint_quiet") == "1"}
		days := keyedDays(r, "maint_day")
		keys, starts, hours := r.Form["maint_key"], r.Form["maint_time"], r.Form["maint_hours"]
		for i, k := range keys {
			if i >= len(starts) || i >= len(hours) {
				break
			}
			t, err := time.Parse("15:04", starts[i])
			if err != nil {
				formErr = "Enter the start time of each maintenance window."
			}
			w := MaintWindow{Days: days[k], Start: t.Hour()*60 + t.Minute()}
			w.Hours, _ = strconv.Atoi(hours[i])
			sort.Ints(w.Days)
			m.Windows = append(m.Windows, w)
		}
		ps.Maintenance = m
	}
	if r.FormValue("software_set") == "1" {
		sw := &SoftwarePolicy{Required: []RequiredApp{}}
		src, ids, match := r.Form["req_source"], r.Form["req_id"], r.Form["req_match"]
		for i := range src {
			if i >= len(ids) || i >= len(match) {
				break
			}
			a := RequiredApp{Source: src[i], ID: strings.TrimSpace(ids[i]), Match: strings.TrimSpace(match[i])}
			if a.ID == "" && a.Match == "" {
				continue
			}
			sw.Required = append(sw.Required, a)
		}
		acts := r.Form["blk_action"]
		for i, m := range r.Form["blk_match"] {
			if m = strings.TrimSpace(m); m == "" {
				continue
			}
			sw.Blocked = append(sw.Blocked, BlockedApp{Match: m, Remove: i < len(acts) && acts[i] == "remove"})
		}
		ps.Software = sw
	}
	if r.FormValue("alerts_set") == "1" {
		ps.Alerts = &AlertRules{CPUPercent: formInt(r, "cpu_percent"), CPUMinutes: formInt(r, "cpu_minutes"), MemPercent: formInt(r, "mem_percent"),
			MemMinutes: formInt(r, "mem_minutes"), DiskPercent: formInt(r, "disk_percent"), DiskMinFreeGB: formInt(r, "disk_min_free_gb"),
			OfflineMinutes: formInt(r, "offline_minutes"), RebootDays: formInt(r, "reboot_days"), DefenderOff: r.FormValue("defender_off") == "1",
			FirewallOff: r.FormValue("firewall_off") == "1", WatchServices: serviceLines(r.FormValue("watch_services")),
			AnyService: r.FormValue("any_service") == "1", IgnoreServices: serviceLines(r.FormValue("ignore_services")), DiskHealthOff: r.FormValue("disk_health") != "1", VulnAlerts: r.FormValue("vuln_alerts") == "1",
			DiskFullDays: formInt(r, "disk_full_days"), ScriptFailed: r.FormValue("script_failed") == "1", ScriptRuns: formInt(r, "script_runs"),
			ScriptExpired: r.FormValue("script_expired") == "1"}
	}
	if r.FormValue("automations_set") == "1" {
		au := &AutomationPolicy{Runs: []Automation{}}
		days := keyedDays(r, "auto_day")
		keys := r.Form["auto_key"]
		for i, v := range r.Form["auto_script"] {
			id, err := strconv.ParseInt(v, 10, 64)
			if err != nil || id <= 0 {
				continue
			}
			a := Automation{ScriptID: id}
			if i < len(keys) {
				a.Days = days[keys[i]]
			}
			times := r.Form["auto_time"]
			t, err := time.Parse("15:04", formAt(times, i))
			if err != nil {
				formErr = "Enter the time of each automation."
			}
			a.Minute = t.Hour()*60 + t.Minute()
			sort.Ints(a.Days)
			au.Runs = append(au.Runs, a)
		}
		ps.Automations = au
	}
	if r.FormValue("bitlocker_set") == "1" {
		ps.BitLocker = &BitLockerPolicy{Require: r.FormValue("bitlocker_require") == "1"}
	}
	if r.FormValue("remote_set") == "1" {
		ps.Remote = &RemotePolicy{Consent: r.FormValue("remote_consent") == "1"}
	}
	if formErr != "" {
		return ps, formErr
	}
	if err := ps.Validate(); err != nil {
		return ps, err.Error()
	}
	return ps, ""
}

func (s *Server) handlePolicySave(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if !u.CanWrite() {
		s.forbidden(w, r)
		return
	}
	p := &store.Policy{}
	back := "/policies/new"
	if r.PathValue("pid") != "" {
		if p = s.policyFor(w, r); p == nil {
			return
		}
		back = "/policies/" + strconv.FormatInt(p.ID, 10)
	}
	if err := r.ParseForm(); err != nil {
		s.redirect(w, r, back, "Unknown action.")
		return
	}
	if p.ID == 0 {
		// The owner is chosen once: a customer, or (administrators) the whole server.
		if cid, _ := strconv.ParseInt(r.FormValue("customer"), 10, 64); cid > 0 {
			if _, err := s.store.Customer(r.Context(), cid); err != nil || !u.SeesCustomer(cid) {
				s.redirect(w, r, back, "Choose the customer of the policy.")
				return
			}
			p.CustomerID = &cid
		} else if !u.IsAdmin() {
			s.redirect(w, r, back, "Choose the customer of the policy.")
			return
		}
	}
	var old PolicySettings
	_ = json.Unmarshal(p.Settings, &old)
	p.Name, p.Description = strings.TrimSpace(r.FormValue("name")), strings.TrimSpace(r.FormValue("description"))
	ps, msg := policyForm(r)
	if p.Name == "" || len(p.Name) > 120 || len(p.Description) > 1000 {
		msg = "Enter a name (up to 120 characters)."
	}
	if msg != "" {
		// Show the form again with what was entered.
		p.Settings, _ = json.Marshal(ps)
		s.showPolicy(w, r, p, http.StatusBadRequest, msg)
		return
	}
	if !u.IsAdmin() {
		ps.BitLocker = old.BitLocker // BitLocker is for administrators
		ps.Remote = old.Remote       // so is the remote desktop consent
	}
	if newChoco(ps, old) && !s.softwareSettings(r.Context()).Chocolatey {
		// The administrator switched Chocolatey off; parts the policy
		// already has stay (they do not run while it is off).
		p.Settings, _ = json.Marshal(ps)
		s.showPolicy(w, r, p, http.StatusBadRequest, "Chocolatey is off.")
		return
	}
	raw, err := json.Marshal(ps)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p.Settings, p.UpdatedBy = raw, s.issuer(r)
	// The parts of administrators come from the row as it is now, not as it
	// was when the form began to arrive.
	var merge func(json.RawMessage) (json.RawMessage, error)
	if !u.IsAdmin() {
		merge = func(now json.RawMessage) (json.RawMessage, error) {
			var cur PolicySettings
			if err := json.Unmarshal(now, &cur); err != nil {
				return nil, err
			}
			ps.BitLocker, ps.Remote = cur.BitLocker, cur.Remote
			return json.Marshal(ps)
		}
	}
	if err := s.store.SavePolicyWith(r.Context(), p, merge); errors.Is(err, store.ErrConflict) {
		s.showPolicy(w, r, p, http.StatusBadRequest, "A policy with this name already exists.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "policy.save", "policy:"+strconv.FormatInt(p.ID, 10), "saved policy %q: %s", p.Name, clip(string(p.Settings), 4000))
	s.policiesChanged()
	msg = "Saved."
	if ps.needsWindow() {
		msg = "Saved. This policy installs in the maintenance window but has none itself: nothing is installed on devices that get no maintenance window from another policy."
	}
	s.redirect(w, r, "/policies/"+strconv.FormatInt(p.ID, 10), msg)
}

// needsWindow reports whether the policy installs in the maintenance window
// and sets none (another policy of the device may).
func (ps PolicySettings) needsWindow() bool {
	if ps.Maintenance != nil && len(ps.Maintenance.Windows) > 0 {
		return false
	}
	return ps.Updates != nil && ps.Updates.InWindow && ps.Updates.Mode != PatchAutoOff ||
		ps.AppUpdates != nil && ps.AppUpdates.InWindow && (ps.AppUpdates.Winget || ps.AppUpdates.Choco)
}

// formAt is the i-th value of a form field ("" when there is none).
func formAt(list []string, i int) string {
	if i < len(list) {
		return list[i]
	}
	return ""
}

// newChoco reports Chocolatey parts in ps that old does not have.
func newChoco(ps, old PolicySettings) bool {
	had := map[string]bool{}
	if old.Software != nil {
		for _, a := range old.Software.Required {
			if a.Source == "choco" {
				had[strings.ToLower(a.ID)] = true
			}
		}
	}
	if ps.Software != nil {
		for _, a := range ps.Software.Required {
			if a.Source == "choco" && !had[strings.ToLower(a.ID)] {
				return true
			}
		}
	}
	return ps.AppUpdates != nil && ps.AppUpdates.Choco && (old.AppUpdates == nil || !old.AppUpdates.Choco)
}

func (s *Server) handlePolicyDelete(w http.ResponseWriter, r *http.Request) {
	p := s.policyFor(w, r)
	if p == nil {
		return
	}
	if !userFrom(r).IsAdmin() && hasAdminParts(p) {
		s.redirect(w, r, "/policies/"+strconv.FormatInt(p.ID, 10), "Only an administrator may delete a policy with remote desktop or BitLocker settings.")
		return
	}
	if err := s.store.DeletePolicy(r.Context(), p.ID); errors.Is(err, store.ErrPolicyOfLockedDevice) {
		s.redirect(w, r, "/policies/"+strconv.FormatInt(p.ID, 10), "This policy is the own policy of a locked device. Unlock the device first.")
		return
	} else if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "policy.delete", "policy:"+strconv.FormatInt(p.ID, 10), "deleted policy %q and its assignments", p.Name)
	s.policiesChanged()
	s.redirect(w, r, "/policies", translate(s.lang(r, userFrom(r)), "Policy %s deleted.", p.Name))
}

// parseTargetRef reads "customer:5", "site:3" or "device:9".
func parseTargetRef(v string) (string, int64, bool) {
	kind, id, ok := strings.Cut(v, ":")
	n, err := strconv.ParseInt(id, 10, 64)
	if !ok || err != nil || n <= 0 || (kind != "customer" && kind != "site" && kind != "device" && kind != "tag") {
		return "", 0, false
	}
	return kind, n, true
}

func (s *Server) handlePolicyAssign(w http.ResponseWriter, r *http.Request) {
	p := s.policyFor(w, r)
	if p == nil {
		return
	}
	back := "/policies/" + strconv.FormatInt(p.ID, 10)
	kind, id, ok := parseTargetRef(r.FormValue("target"))
	if !ok {
		s.redirect(w, r, back, "Choose a customer, site or device.")
		return
	}
	if ok, err := s.mayAssign(r.Context(), userFrom(r), p, kind, id); err != nil {
		s.serverError(w, r, err)
		return
	} else if !ok {
		s.redirect(w, r, back, "Choose a customer, site or device of this policy.")
		return
	}
	if !mayGiveAdminParts(userFrom(r), p) {
		s.redirect(w, r, back, "Only an administrator may assign a policy with remote desktop or BitLocker settings.")
		return
	}
	if ok, err := s.mayReplace(r.Context(), userFrom(r), kind, id); err != nil {
		s.serverError(w, r, err)
		return
	} else if !ok {
		s.redirect(w, r, back, "This target has a policy only an administrator may change.")
		return
	}
	if err := s.store.Assign(r.Context(), kind, id, p.ID, s.issuer(r)); err != nil {
		s.deviceChangeFailed(w, r, back, err)
		return
	}
	s.audit(r, "policy.assign", kind+":"+strconv.FormatInt(id, 10), "assigned policy %q to %s #%d", p.Name, kind, id)
	s.policiesChanged()
	s.redirect(w, r, back, "Saved.")
}

func (s *Server) handlePolicyUnassign(w http.ResponseWriter, r *http.Request) {
	p := s.policyFor(w, r)
	if p == nil {
		return
	}
	back := "/policies/" + strconv.FormatInt(p.ID, 10)
	kind, id, ok := parseTargetRef(r.FormValue("target"))
	if !ok {
		s.redirect(w, r, back, "Unknown action.")
		return
	}
	may, err := s.mayAssign(r.Context(), userFrom(r), p, kind, id)
	if err == nil && may {
		may, err = s.mayReplace(r.Context(), userFrom(r), kind, id)
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !may {
		s.redirect(w, r, back, "Unknown action.")
		return
	}
	if err := s.store.Unassign(r.Context(), kind, id, p.ID); err != nil {
		s.deviceChangeFailed(w, r, back, err)
		return
	}
	s.audit(r, "policy.unassign", kind+":"+strconv.FormatInt(id, 10), "removed policy %q from %s #%d", p.Name, kind, id)
	s.policiesChanged()
	s.redirect(w, r, back, "Saved.")
}

// ---- a device's effective policy

// policyPart is one part of a device's effective policy.
type policyPart struct {
	Name   string // translation key of the part
	Source *policyLevel
}

type devicePolicyData struct {
	CanChange      bool // the user may set the device's own policy
	D              *store.Device
	Chain          []*policyLevel
	Parts          []policyPart
	Updates        PatchPolicy
	Alerts         MonitoringSettings
	Required       []RequiredAppState
	Runs           []Automation
	ScriptNames    map[int64]string
	Assigned       *policyLevel // the device's own assignment
	BitLocker      bool         // the policy requires BitLocker
	Apps           *AppUpdatePolicy
	Maint          *MaintenancePolicy
	InWindow       bool                  // a maintenance window is open now
	Restart        *store.RestartRequest // a restart the policy asks for
	RestartGivenUp bool                  // the policy stopped forcing that restart
	Blocked        []blockedState
	Policies       []store.Policy
}

func (s *Server) handleDevicePolicy(w http.ResponseWriter, r *http.Request) {
	d := s.deviceFor(w, r)
	if d == nil {
		return
	}
	ctx := r.Context()
	pr, err := s.loadPolicies(ctx)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	dd := &devicePolicyData{D: d, Chain: pr.chain(d.ID), ScriptNames: map[int64]string{}}
	for _, l := range dd.Chain {
		if l.Level == "device" {
			dd.Assigned = l
		}
	}
	var src *policyLevel
	dd.Updates, src = pr.updates(d.ID, defaultPatchPolicy())
	dd.Updates.RestartMode = dd.Updates.restartMode()
	dd.Parts = append(dd.Parts, policyPart{Name: "Windows Update", Source: src})
	sw, src := pr.software(d.ID)
	dd.Parts = append(dd.Parts, policyPart{Name: "Required software", Source: src})
	if sw != nil {
		dd.Required = s.requiredStates(ctx, d, sw)
		for _, b := range sw.Blocked {
			dd.Blocked = append(dd.Blocked, blockedState{App: b, Found: matchingApps(d.Inventory, b.Match)})
		}
	}
	dd.Alerts, src = pr.alerts(d.ID, builtinAlerts(s.Monitoring(ctx)))
	dd.Parts = append(dd.Parts, policyPart{Name: "Alert rules", Source: src})
	bl, src := pr.bitlocker(d.ID)
	dd.Parts = append(dd.Parts, policyPart{Name: "BitLocker", Source: src})
	dd.BitLocker = bl != nil && bl.Require
	_, src = pr.remote(d.ID)
	dd.Parts = append(dd.Parts, policyPart{Name: "Remote desktop", Source: src})
	au, src := pr.automations(d.ID)
	dd.Parts = append(dd.Parts, policyPart{Name: "Automations", Source: src})
	dd.Apps, src = pr.appUpdates(d.ID)
	dd.Parts = append(dd.Parts, policyPart{Name: "Program updates", Source: src})
	dd.Maint, src = pr.maintenance(d.ID)
	dd.Parts = append(dd.Parts, policyPart{Name: "Maintenance windows", Source: src})
	_, src = pr.netChecks(d.ID)
	dd.Parts = append(dd.Parts, policyPart{Name: "Network checks", Source: src})
	_, src = pr.monitors(d.ID)
	dd.Parts = append(dd.Parts, policyPart{Name: "Monitors", Source: src})
	dd.InWindow = dd.Maint.active(s.now().Local())
	if reqs, err := s.store.RestartRequests(ctx); err == nil {
		if q, ok := reqs[d.ID]; ok {
			dd.Restart = &q
			dd.RestartGivenUp = s.restartsGivenUp(ctx, q)
		}
	}
	if au != nil {
		dd.Runs = au.Runs
		scripts, err := s.store.LibScripts(ctx)
		if err == nil {
			for _, x := range scripts {
				dd.ScriptNames[x.ID] = x.Name
			}
		}
	}
	if u := userFrom(r); u.CanWrite() {
		all, err := s.store.Policies(ctx)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		// The policies this user may give this device.
		for i := range all {
			p := &all[i]
			if canManagePolicy(u, p) && mayGiveAdminParts(u, p) && (p.CustomerID == nil || *p.CustomerID == d.CustomerID) {
				dd.Policies = append(dd.Policies, *p)
			}
		}
		dd.CanChange = dd.Assigned == nil || canManagePolicy(u, dd.Assigned.Policy)
	}
	s.render(w, r, http.StatusOK, "devicepolicy", &Page{Title: d.Hostname, Nav: "devices", Data: dd})
}

// handleDevicePolicyAssign sets or removes the device's own policy.
func (s *Server) handleDevicePolicyAssign(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r) // technicians and administrators
	if d == nil {
		return
	}
	u := userFrom(r)
	back := s.deviceURL(d, "/policy")
	id, err := strconv.ParseInt(r.FormValue("policy"), 10, 64)
	if err != nil || id == 0 {
		// Removing needs the right to manage the policy the device has.
		pr, err := s.loadPolicies(r.Context())
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		for _, l := range pr.chain(d.ID) {
			if l.Level == "device" && !canManagePolicy(u, l.Policy) {
				s.redirect(w, r, back, "Unknown action.")
				return
			}
		}
		if ok, err := s.mayReplace(r.Context(), u, "device", d.ID); err != nil {
			s.serverError(w, r, err)
			return
		} else if !ok {
			s.redirect(w, r, back, "Unknown action.")
			return
		}
		if err := s.store.Unassign(r.Context(), "device", d.ID, 0); err != nil {
			s.deviceChangeFailed(w, r, back, err)
			return
		}
		s.audit(r, "policy.unassign", deviceTarget(d), "removed the device policy of %q", d.Hostname)
		s.policiesChanged()
		s.redirect(w, r, back, "Saved.")
		return
	}
	p, err := s.store.Policy(r.Context(), id)
	may := false
	if err == nil {
		may, err = s.mayAssign(r.Context(), u, p, "device", d.ID)
	}
	if err == nil && may {
		may, err = s.mayReplace(r.Context(), u, "device", d.ID)
	}
	if s.dbFailed(w, r, err) {
		return
	}
	if !may {
		s.redirect(w, r, back, "Unknown action.")
		return
	}
	if !mayGiveAdminParts(u, p) {
		s.redirect(w, r, back, "Only an administrator may assign a policy with remote desktop or BitLocker settings.")
		return
	}
	if err := s.store.Assign(r.Context(), "device", d.ID, p.ID, s.issuer(r)); err != nil {
		s.deviceChangeFailed(w, r, back, err)
		return
	}
	s.audit(r, "policy.assign", deviceTarget(d), "assigned policy %q to %q", p.Name, d.Hostname)
	s.policiesChanged()
	s.redirect(w, r, back, "Saved.")
}

// ---- who may manage which policy

// canManagePolicy: administrators manage every policy; technicians the
// policies of their customers.
func canManagePolicy(u *store.User, p *store.Policy) bool {
	if u.IsAdmin() {
		return true
	}
	return u.CanWrite() && p.CustomerID != nil && u.SeesCustomer(*p.CustomerID)
}

// targetCustomer is the customer of a customer, site or device (false:
// there is no such target).
func (s *Server) targetCustomer(ctx context.Context, kind string, id int64) (cid int64, ok bool, err error) {
	switch kind {
	case "customer":
		_, err = s.store.Customer(ctx, id)
		cid = id
	case "site":
		var x *store.Site
		if x, err = s.store.Site(ctx, id); err == nil {
			cid = x.CustomerID
		}
	case "device":
		var d *store.Device
		if d, err = s.store.Device(ctx, id); err == nil {
			cid = d.CustomerID
		}
	default:
		return 0, false, nil
	}
	if errors.Is(err, store.ErrNotFound) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	return cid, true, nil
}

// mayAssign reports whether the user may give policy p to the target: the
// user sees the target, and a customer's policy stays within its customer.
func (s *Server) mayAssign(ctx context.Context, u *store.User, p *store.Policy, kind string, id int64) (bool, error) {
	if kind == "tag" {
		// Tags are shared by all customers and a tag has one policy, so
		// only administrators assign them (a customer's policy then applies
		// to that customer's devices with the tag only).
		_, err := s.store.TagByID(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			return false, nil
		}
		return u.IsAdmin() && err == nil, err
	}
	cid, ok, err := s.targetCustomer(ctx, kind, id)
	if err != nil || !ok || !u.SeesCustomer(cid) || !canManagePolicy(u, p) {
		return false, err
	}
	return p.CustomerID == nil || *p.CustomerID == cid, nil
}

// hasAdminParts reports a policy with parts only administrators set
// (remote desktop consent, BitLocker): technicians may not remove them by
// replacing, unassigning or deleting the policy.
func hasAdminParts(p *store.Policy) bool {
	var x PolicySettings
	if json.Unmarshal(p.Settings, &x) != nil {
		return true // unreadable: treat as protected
	}
	return x.BitLocker != nil || x.Remote != nil
}

// mayGiveAdminParts reports whether the user may assign policy p to a
// target: a policy with administrator-only parts (remote desktop consent,
// BitLocker) would bring them to other devices or override the ones a less
// specific level sets, so only administrators assign it. Policies without
// those parts never change them.
func mayGiveAdminParts(u *store.User, p *store.Policy) bool {
	return u.IsAdmin() || !hasAdminParts(p)
}

// mayReplace reports whether the user may replace or remove the policy now
// assigned to a target: administrators always; technicians only a policy
// they manage that has no administrator-only parts.
func (s *Server) mayReplace(ctx context.Context, u *store.User, kind string, id int64) (bool, error) {
	if u.IsAdmin() {
		return true, nil
	}
	cur, err := s.store.AssignedPolicy(ctx, kind, id)
	if err != nil {
		return false, err
	}
	if cur == 0 {
		return true, nil
	}
	p, err := s.store.Policy(ctx, cur)
	if err != nil {
		return false, err
	}
	if kind == "device" && p.CustomerID != nil {
		// Another customer's policy left on a moved device (before 0.22)
		// does not apply there: anyone who may manage the device may
		// replace it.
		cid, ok, err := s.targetCustomer(ctx, kind, id)
		if err != nil {
			return false, err
		}
		if ok && cid != *p.CustomerID {
			return true, nil
		}
	}
	return canManagePolicy(u, p) && !hasAdminParts(p), nil
}

// policiesChanged applies changed alert rules at once; the other parts
// follow their own schedules.
func (s *Server) policiesChanged() {
	go s.CheckAlerts(context.Background()) // #nosec G118 -- runs after the response; own work
}

// formDays reads the checked weekdays of a field.
func formDays(r *http.Request, name string) []int {
	var out []int
	for _, v := range r.Form[name] {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 6 && !containsInt(out, n) {
			out = append(out, n)
		}
	}
	sort.Ints(out)
	return out
}

// keyedDays reads weekdays checked per form row ("rowkey:day").
func keyedDays(r *http.Request, name string) map[string][]int {
	days := map[string][]int{}
	for _, v := range r.Form[name] {
		k, d, ok := strings.Cut(v, ":")
		if n, err := strconv.Atoi(d); ok && err == nil && n >= 0 && n <= 6 && !containsInt(days[k], n) {
			days[k] = append(days[k], n)
		}
	}
	return days
}

// assignedPolicy is the policy assigned to a customer or site (nil: none).
func (s *Server) assignedPolicy(ctx context.Context, kind string, id int64) *store.Policy {
	as, err := s.store.Assignments(ctx)
	if err != nil {
		return nil
	}
	for _, a := range as {
		if a.TargetType == kind && a.TargetID == id {
			if p, err := s.store.Policy(ctx, a.PolicyID); err == nil {
				return p
			}
		}
	}
	return nil
}

// errAdminParts refuses a technician's tag change or move that would
// change the administrator-only parts (remote desktop consent, BitLocker)
// a device gets from its policies.
var errAdminParts = uiErr("This would change the remote desktop or BitLocker settings the device gets from its policies. Only an administrator can do that.")

// adminPartsKept reports whether change leaves the administrator-only
// policy parts of every device as they are (administrators: always). A
// tag or another site brings other policies, so a technician could
// otherwise drop or swap those parts without touching a policy.
func (s *Server) adminPartsKept(ctx context.Context, u *store.User, ids []int64, change func(pr *policyResolver, id int64)) (bool, error) {
	if u.IsAdmin() {
		return true, nil
	}
	pr, err := s.loadPolicies(ctx) // fresh: the decision must not use a cached view
	if err != nil {
		return false, err
	}
	parts := func(id int64) [2]int64 {
		var out [2]int64
		for i, set := range []func(*PolicySettings) bool{
			func(p *PolicySettings) bool { return p.BitLocker != nil },
			func(p *PolicySettings) bool { return p.Remote != nil },
		} {
			if l := pr.part(id, set); l != nil {
				out[i] = l.Policy.ID
			}
		}
		return out
	}
	for _, id := range ids {
		before := parts(id)
		tags, scope := pr.tags[id], pr.scopes[id]
		change(pr, id)
		after := parts(id)
		pr.tags[id], pr.scopes[id] = tags, scope
		if before != after {
			return false, nil
		}
	}
	return true, nil
}

// withTag and withoutTag change the tags of a device in a resolver (kept
// in name order, as the store lists them).
func withTag(t *store.Tag) func(pr *policyResolver, id int64) {
	return func(pr *policyResolver, id int64) {
		out := make([]store.Tag, 0, len(pr.tags[id])+1)
		added := false
		for _, x := range pr.tags[id] {
			if x.ID == t.ID {
				return
			}
			if !added && strings.ToLower(t.Name) < strings.ToLower(x.Name) {
				out, added = append(out, *t), true
			}
			out = append(out, x)
		}
		if !added {
			out = append(out, *t)
		}
		pr.tags[id] = out
	}
}

func withoutTag(t *store.Tag) func(pr *policyResolver, id int64) {
	return func(pr *policyResolver, id int64) {
		var out []store.Tag
		for _, x := range pr.tags[id] {
			if x.ID != t.ID {
				out = append(out, x)
			}
		}
		pr.tags[id] = out
	}
}

func inSite(x *store.Site) func(pr *policyResolver, id int64) {
	return func(pr *policyResolver, id int64) {
		if sc, ok := pr.scopes[id]; ok {
			sc.SiteID, sc.CustomerID = x.ID, x.CustomerID
			pr.scopes[id] = sc
		}
	}
}
