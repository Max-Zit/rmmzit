package web

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// RunMonitor runs the background work of the server until ctx ends. Each
// part has its own loop, so a slow one (a mail server that does not answer,
// a large report) does not hold up the others.
func (s *Server) RunMonitor(ctx context.Context) {
	s.alerts.Lock()
	s.started = s.now()
	s.alerts.Unlock()
	if err := s.MigrateCustomerPolicies(ctx); err != nil {
		s.log.Error("cannot add the Default policies of the customers", "err", err)
	}
	if err := s.store.RetryScriptChecks(ctx); err != nil {
		s.log.Warn("script checks: cannot reset the interrupted ones", "err", err)
	}
	s.every(ctx, "alerts", time.Minute, s.CheckAlerts)
	// What a restored console does by itself waits (restored.go).
	s.every(ctx, "patch schedule", time.Minute, s.automatic(s.RunPatchSchedule))
	s.every(ctx, "script schedules", time.Minute, s.automatic(s.RunSchedules))
	s.every(ctx, "policy automations", time.Minute, s.automatic(s.RunPolicyAutomations))
	s.every(ctx, "program updates", time.Minute, s.automatic(s.RunAppUpdates))
	s.every(ctx, "restarts", time.Minute, s.automatic(s.RunRestarts))
	s.every(ctx, "jobs", time.Minute, s.DispatchJobs)
	s.every(ctx, "agent updates", 10*time.Minute, s.automatic(s.RunAgentUpdates))
	s.every(ctx, "network checks", time.Minute, s.RunNetChecks)
	s.every(ctx, "disk health", time.Minute, s.RunDiskHealth)
	s.every(ctx, "monitors", time.Minute, s.RunMonitorChecks)
	s.every(ctx, "script checks", time.Minute, s.automatic(s.RunScriptChecks))
	s.every(ctx, "vulnerability scan", time.Minute, s.RunVulnScan)
	s.every(ctx, "required software", requiredEvery, s.automatic(s.RunRequiredSoftware))
	s.every(ctx, "bitlocker", requiredEvery, s.automatic(s.RunBitLocker))
	s.every(ctx, "tasks", time.Minute, s.DispatchTasks)
	s.every(ctx, "network passages", 30*time.Second, s.RunPassages)
	s.every(ctx, "reports", time.Minute, s.automatic(s.RunReports))
	s.every(ctx, "metric history", 10*time.Minute, s.RunMetricHistory)
	// Also the backup: a copy of the console would prune the backups the
	// live one keeps in the same SFTP folder.
	s.every(ctx, "console backup", time.Minute, s.automatic(s.RunBackups))
	<-ctx.Done()
}

// every runs fn now and then every interval in its own goroutine until ctx
// ends; runs of one loop never overlap. A panic is logged and the loop goes
// on with its next run.
func (s *Server) every(ctx context.Context, name string, interval time.Duration, fn func(context.Context)) {
	go func() {
		t := time.NewTicker(interval)
		defer t.Stop()
		for {
			func() {
				defer func() {
					if r := recover(); r != nil {
						s.log.Error("background work failed", "part", name, "panic", fmt.Sprint(r))
					}
				}()
				fn(ctx)
			}()
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	}()
}

// CheckAlerts evaluates the rules once and sends the notifications.
func (s *Server) CheckAlerts(ctx context.Context) {
	s.alerts.Lock()
	defer s.alerts.Unlock()
	m := s.Monitoring(ctx)
	states, conds, keep, release, keepKinds, err := s.evaluatePolicies(ctx, m)
	if err != nil {
		s.log.Error("monitor: cannot load devices", "err", err)
		return
	}
	names := map[int64]store.MonitorState{}
	for _, d := range states {
		names[d.ID] = d
	}
	opened, resolved, err := s.store.SyncAlerts(ctx, conds, keep, release, keepKinds)
	var skipped *store.AlertsSkipped
	if err != nil && !errors.As(err, &skipped) {
		s.log.Error("monitor: cannot update alerts", "err", err)
		s.noteUnsaved(ctx, m, map[int64]error{0: err}, names)
		return
	}
	if skipped != nil {
		s.log.Error("monitor: cannot update the alerts of some devices", "devices", len(skipped.Devices))
		s.noteUnsaved(ctx, m, skipped.Devices, names)
	} else {
		s.noteUnsaved(ctx, m, nil, names)
	}
	if s.held(ctx) {
		// The alerts show in the console; nothing is sent, also not later
		// all at once.
		s.skipAlertMail(ctx, opened)
		return
	}
	s.retryAlertMail(ctx, m, names)
	if len(opened) == 0 && len(resolved) == 0 {
		return
	}
	s.notifyChannels(ctx, opened, resolved, names)
	if len(opened) == 0 && !m.EmailOnResolve {
		return
	}
	for _, a := range opened {
		d := names[a.DeviceID]
		s.log.Info("alert opened", "device", d.Hostname, "kind", a.Kind, "key", a.Key, "message", a.Message)
	}
	if !m.EmailOnOpen || len(m.Recipients) == 0 {
		s.skipAlertMail(ctx, opened)
		return
	}
	var send []store.Alert
	send = append(send, opened...)
	if m.EmailOnResolve {
		send = append(send, resolved...)
	}
	if len(send) == 0 {
		return
	}
	e := s.Email(ctx)
	if !e.Configured() {
		// No mail server (not a settings read that failed): no email to send later.
		var raw EmailSettings
		if s.store.GetSetting(ctx, settingEmail, &raw) == nil && !raw.Configured() {
			s.skipAlertMail(ctx, opened)
		}
		return
	}
	subject, body := alertEmail(send, names)
	ids := make([]int64, len(opened))
	for i, a := range opened {
		ids[i] = a.ID
	}
	// The mail goes out in the background: a slow mail server must not hold
	// the alert check (and everything waiting for its lock).
	go func() { // #nosec G118 -- the mail outlives this check; own timeout
		mctx, cancel := context.WithTimeout(context.Background(), alertMailTimeout)
		err := s.sendAlertMail(mctx, e, m.Recipients, subject, body)
		cancel()
		// A fresh context: a send that used up its time still gets written.
		actx, acancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer acancel()
		if err != nil {
			s.log.Error("alert email failed", "err", err)
			_ = s.store.Audit(actx, "-", "server", "alert.email.failed", "settings", "alert email could not be sent: "+err.Error())
			return
		}
		_ = s.store.MarkNotified(actx, ids)
	}()
}

// skipAlertMail marks alerts whose email is not sent on purpose (alert
// emails off, no recipients, no mail server) as handled: switching emails
// on later does not send them all at once.
func (s *Server) skipAlertMail(ctx context.Context, opened []store.Alert) {
	if len(opened) == 0 {
		return
	}
	ids := make([]int64, len(opened))
	for i, a := range opened {
		ids[i] = a.ID
	}
	if err := s.store.MarkNotified(ctx, ids); err != nil {
		s.log.Warn("alerts: cannot mark alerts without an email", "err", err)
	}
}

func (s *Server) sendAlertMail(ctx context.Context, e EmailSettings, to []string, subject, body string) error {
	if s.alertMail != nil {
		return s.alertMail(ctx, e, to, subject, body)
	}
	refused, err := s.sendMail(ctx, e, to, subject, body, "")
	if len(refused) > 0 {
		_ = s.store.Audit(context.WithoutCancel(ctx), "-", "server", "alert.email.failed", "settings", "alert email sent, but the mail server refused it for "+refused.String())
	}
	return err
}

// Alert emails that could not be sent go out again: open, unacknowledged
// alerts of the last alertMailRetryWindow whose email failed, in one email
// at most every alertMailRetryEvery (no email or audit entry a minute while
// the mail server is down).
const (
	alertMailRetryWindow = time.Hour
	alertMailRetryEvery  = 10 * time.Minute
	// alertMailFirstTry: younger alerts may still be in their first email
	// (it has 90 seconds).
	alertMailFirstTry = 3 * time.Minute
	// alertMailGiveUpFrom: alerts that left the window up to this old are
	// counted as given up (older ones are from before this check existed).
	alertMailGiveUpFrom = 2 * time.Hour
)

// alertMailTimeout is the time of one alert email (a variable for tests).
var alertMailTimeout = 90 * time.Second

// alertMailRetry is the state of the resending.
type alertMailRetry struct {
	sync.Mutex
	last time.Time // the last try
	busy bool      // a try is under way
}

// retryAlertMail sends the alerts whose email failed again, under the same
// settings as the first email: alert emails on, recipients, a mail server,
// and not for devices in a quiet maintenance window (an isolation excepted).
func (s *Server) retryAlertMail(ctx context.Context, m MonitoringSettings, names map[int64]store.MonitorState) {
	if !m.EmailOnOpen || len(m.Recipients) == 0 {
		return
	}
	now := s.now()
	s.mailRetry.Lock()
	wait := s.mailRetry.busy || (!s.mailRetry.last.IsZero() && now.Sub(s.mailRetry.last) < alertMailRetryEvery)
	s.mailRetry.Unlock()
	if wait {
		return
	}
	e := s.Email(ctx)
	if !e.Configured() {
		return
	}
	// Alerts that left the window without their email are given up: one
	// audit entry for all of them this round (each is counted once).
	if n, err := s.store.GiveUpAlertMail(ctx, now.Add(-alertMailGiveUpFrom), now.Add(-alertMailRetryWindow)); err != nil {
		s.log.Warn("alerts: cannot give up old alert emails", "err", err)
	} else if n > 0 {
		s.log.Warn("alert email given up", "alerts", n)
		_ = s.store.Audit(ctx, "-", "server", "alert.email.failed", "settings", fmt.Sprintf("alert email for %d alert(s) given up", n))
	}
	list, err := s.store.UnnotifiedAlerts(ctx, now.Add(-alertMailRetryWindow), now.Add(-alertMailFirstTry))
	if err != nil {
		s.log.Warn("alerts: cannot read the alerts to email again", "err", err)
		return
	}
	if len(list) == 0 {
		return
	}
	pr, err := s.cachedPolicies(ctx)
	if err != nil {
		return
	}
	quiet := s.quietDevices(pr)
	list = slices.DeleteFunc(list, func(a store.Alert) bool { return quiet[a.DeviceID] && a.Kind != AlertIsolated })
	if len(list) == 0 {
		return
	}
	s.mailRetry.Lock()
	s.mailRetry.busy, s.mailRetry.last = true, now
	s.mailRetry.Unlock()
	subject, body := alertEmail(list, names)
	ids := make([]int64, len(list))
	for i, a := range list {
		ids[i] = a.ID
	}
	go func() { // #nosec G118 -- the mail outlives this check; own timeout
		defer func() {
			s.mailRetry.Lock()
			s.mailRetry.busy = false
			s.mailRetry.Unlock()
		}()
		mctx, cancel := context.WithTimeout(context.Background(), alertMailTimeout)
		err := s.sendAlertMail(mctx, e, m.Recipients, subject, body)
		cancel()
		actx, acancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer acancel()
		if err != nil {
			s.log.Error("alert email failed again", "alerts", len(ids), "err", err)
			_ = s.store.Audit(actx, "-", "server", "alert.email.failed", "settings",
				fmt.Sprintf("alert email for %d alert(s) could not be sent again: %v", len(ids), err))
			return
		}
		_ = s.store.MarkNotified(actx, ids)
	}()
}

// alertEmail writes the notification text.
func alertEmail(alerts []store.Alert, devs map[int64]store.MonitorState) (subject, body string) {
	open, crit := 0, 0
	for _, a := range alerts {
		if a.ResolvedAt == nil {
			open++
			if a.Severity == "critical" {
				crit++
			}
		}
	}
	switch {
	case open == 0:
		subject = fmt.Sprintf("RMMZit: %d alert(s) resolved", len(alerts))
	case len(alerts) == 1:
		a := alerts[0]
		subject = fmt.Sprintf("RMMZit %s: %s on %s", a.Severity, alertTitles[a.Kind], devs[a.DeviceID].Hostname)
	default:
		subject = fmt.Sprintf("RMMZit: %d new alert(s), %d critical", open, crit)
	}
	var b strings.Builder
	for _, a := range alerts {
		d := devs[a.DeviceID]
		state := strings.ToUpper(a.Severity)
		if a.ResolvedAt != nil {
			state = "RESOLVED"
		}
		title := alertTitles[a.Kind]
		if a.Key != "" {
			title += " (" + store.CleanAlertText(a.Key, len(a.Key)) + ")"
		}
		fmt.Fprintf(&b, "[%s] %s\n  Device:   %s\n  Customer: %s / %s\n  Details:  %s\n  Since:    %s\n\n",
			state, title, d.Hostname, d.Customer, d.Site, store.CleanAlertText(a.Message, len(a.Message)), a.OpenedAt.Local().Format("2006-01-02 15:04"))
	}
	b.WriteString("-- \nRMMZit · sent because alert emails are switched on in Settings → Monitoring.\n")
	return subject, b.String()
}

// offlineStartGrace is how long after the server starts no offline alert
// opens: after a long stop (an update with a migration) every device looks
// offline until its agent reconnects, which takes up to about 90 seconds.
const offlineStartGrace = 3 * time.Minute

// offlineGrace reports whether the server started less than
// offlineStartGrace ago (the caller holds s.alerts).
func (s *Server) offlineGrace() bool {
	return !s.started.IsZero() && s.now().Sub(s.started) < offlineStartGrace
}

// evaluatePolicies applies to each device the alert rules of its policy (or
// the built-in ones). The load averages are computed per rule window.
// release names the alert kind of a kept (offline) device that closes anyway:
// its offline alert when the rule is switched off (0 minutes). keepKinds
// are the alert kinds whose source could not be read this round.
func (s *Server) evaluatePolicies(ctx context.Context, m MonitoringSettings) ([]store.MonitorState, []store.Condition, map[int64]bool, map[int64]string, map[string]bool, error) {
	pr, err := s.cachedPolicies(ctx)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	m = builtinAlerts(m)
	rules := map[int64]MonitoringSettings{}
	windows := map[int64]store.LoadWindow{}
	for id := range pr.scopes {
		r, _ := pr.alerts(id, m)
		rules[id] = r
		windows[id] = store.LoadWindow{CPUMinutes: r.CPUMinutes, MemMinutes: r.MemMinutes}
	}
	all, err := s.store.MonitorStates(ctx, store.LoadWindow{CPUMinutes: m.CPUMinutes, MemMinutes: m.MemMinutes}, windows)
	if err != nil {
		return nil, nil, nil, nil, nil, err
	}
	var conds []store.Condition
	keep, release := map[int64]bool{}, map[int64]string{}
	grace := s.offlineGrace()
	for _, st := range all {
		r, ok := rules[st.ID]
		if !ok {
			r = m
		}
		st.IsolationError = s.isoErrs.get(st.ID)
		c, k := evaluate(r, []store.MonitorState{st}, s.now())
		if grace {
			// The device still counts as offline (keep); only the alert waits.
			c = slices.DeleteFunc(c, func(c store.Condition) bool { return c.Kind == AlertOffline })
		}
		conds = append(conds, c...)
		for id := range k {
			keep[id] = true
			if r.OfflineMinutes == 0 {
				release[id] = AlertOffline
			}
		}
	}
	// A source that cannot be read keeps the open alerts of its kinds as
	// they are this round, instead of resolving them all. sources tells
	// which sources were read (forecasts not counted: they wait for their
	// hourly update after a start).
	keepKinds := map[string]bool{}
	sources := map[string]bool{}
	c, failed := s.healthConditions(ctx, pr, rules)
	conds = append(conds, c...)
	for _, k := range failed {
		keepKinds[k] = true
	}
	sources["network checks"] = !slices.Contains(failed, AlertNetCheck)
	sources["disk health"] = !slices.Contains(failed, AlertDiskHealth)
	source := func(name string, c []store.Condition, ok bool, kinds ...string) {
		conds = append(conds, c...)
		if name != "" {
			sources[name] = ok
		}
		if !ok {
			for _, k := range kinds {
				keepKinds[k] = true
			}
		}
	}
	c, ok := s.blockedConditions(ctx, pr)
	source("blocked programs", c, ok, AlertBlocked)
	c, ok = s.vulnConditions(ctx, rules)
	source("vulnerabilities", c, ok, AlertVuln)
	c, ok = s.scriptConditions(ctx, rules)
	source("script results", c, ok, AlertScript)
	c, ok = s.forecastConditions(rules, m)
	source("", c, ok, AlertDiskFull)
	c, ok = s.monitorConditions(ctx, pr)
	source("monitors", c, ok, AlertEvent, AlertProcess)
	c, ok = s.scriptCheckConditions(ctx, pr)
	source("script checks", c, ok, AlertScriptCheck)
	s.noteSources(ctx, sources)
	// Devices in a quiet maintenance window open no new alerts; their open
	// alerts stay as they are. An isolation alerts even then.
	quiet := s.quietDevices(pr)
	for id := range quiet {
		keep[id] = true
		delete(release, id) // open alerts stay as they are
	}
	if len(quiet) > 0 {
		conds = slices.DeleteFunc(conds, func(c store.Condition) bool { return quiet[c.DeviceID] && c.Kind != AlertIsolated })
	}
	return all, conds, keep, release, keepKinds, nil
}

// quietDevices are the devices in a quiet maintenance window now.
func (s *Server) quietDevices(pr *policyResolver) map[int64]bool {
	now := s.now().Local()
	quiet := map[int64]bool{}
	for id := range pr.scopes {
		if mw, _ := pr.maintenance(id); mw != nil && mw.Quiet && mw.active(now) {
			quiet[id] = true
		}
	}
	return quiet
}

// sourceFailLimit is how many alert checks in a row (one a minute) a source
// may fail before an audit entry says so.
const sourceFailLimit = 10

// noteUnsaved counts the alert checks in a row whose alerts could not be
// stored, per device (0: none at all): at sourceFailLimit one audit entry
// and, where alert emails are on, one email, because a computer without
// alerts looks like one without problems (the caller holds s.alerts).
func (s *Server) noteUnsaved(ctx context.Context, m MonitoringSettings, failed map[int64]error, names map[int64]store.MonitorState) {
	for id := range s.unsaved {
		if failed[id] == nil {
			delete(s.unsaved, id)
		}
	}
	var lines []string
	for id, err := range failed {
		if s.unsaved == nil {
			s.unsaved = map[int64]int{}
		}
		s.unsaved[id]++
		if s.unsaved[id] != sourceFailLimit {
			continue
		}
		what, target := "the alerts of all devices", "settings"
		if id != 0 {
			what, target = fmt.Sprintf("the alerts of %q", names[id].Hostname), "device:"+strconv.FormatInt(id, 10)
		}
		text := "alerts: " + what + " could not be stored for 10 minutes"
		s.log.Error(text, "err", err)
		_ = s.store.Audit(ctx, "-", "server", "alert.store.failed", target, text+": "+clipText(err.Error(), 500))
		lines = append(lines, text)
	}
	if len(lines) == 0 || !m.EmailOnOpen || len(m.Recipients) == 0 || s.held(ctx) {
		return
	}
	e := s.Email(ctx)
	if !e.Configured() {
		return
	}
	go func() { // #nosec G118 -- the mail outlives this check; own timeout
		mctx, cancel := context.WithTimeout(context.Background(), alertMailTimeout)
		defer cancel()
		if err := s.sendAlertMail(mctx, e, m.Recipients, "RMMZit: alerts cannot be stored", strings.Join(lines, "\n")+"\n\nNew alerts may be missing until this is solved. The server log has the reason.\n"); err != nil {
			s.log.Error("alert email failed", "err", err)
		}
	}()
}

// noteSources counts the alert checks in a row each source could not be
// read: at sourceFailLimit one audit entry, and one more when it reads
// again (the caller holds s.alerts).
func (s *Server) noteSources(ctx context.Context, read map[string]bool) {
	if s.srcFails == nil {
		s.srcFails = map[string]int{}
	}
	for name, ok := range read {
		n := s.srcFails[name]
		if ok {
			if n >= sourceFailLimit {
				s.log.Info("alerts: a source can be read again", "source", name)
				_ = s.store.Audit(ctx, "-", "server", "alert.source.recovered", "settings", "alerts: "+name+" can be read again")
			}
			delete(s.srcFails, name)
			continue
		}
		n++
		s.srcFails[name] = n
		if n == sourceFailLimit {
			s.log.Warn("alerts: a source could not be read for 10 minutes; its alerts are kept as they were", "source", name)
			_ = s.store.Audit(ctx, "-", "server", "alert.source.failed", "settings",
				"alerts: "+name+" could not be read for 10 minutes; its alerts are kept as they were")
		}
	}
}
