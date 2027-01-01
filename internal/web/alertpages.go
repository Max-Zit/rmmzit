package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/netacl"
	"github.com/max-zit/rmmzit/internal/store"
)

// AlertTitle is the translated name of an alert kind.
func (p *Page) AlertTitle(kind string) string {
	if t, ok := alertTitles[kind]; ok {
		return p.T(t)
	}
	return kind
}

type alertsData struct {
	Alerts []store.Alert
	All    bool
	Total  int // also those not shown (more than maxAlertRows)
}

// maxAlertRows is how many alerts the Alerts page shows.
const maxAlertRows = 1000

func (s *Server) handleAlerts(w http.ResponseWriter, r *http.Request) {
	all := r.FormValue("all") == "1"
	list, err := s.store.Alerts(r.Context(), userFrom(r), store.AlertFilter{Open: !all, Limit: maxAlertRows})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := &alertsData{Alerts: list, All: all, Total: len(list)}
	if len(list) == maxAlertRows {
		if _, d.Total, err = s.store.CountAlerts(r.Context(), userFrom(r), store.AlertFilter{Open: !all}); err != nil {
			s.serverError(w, r, err)
			return
		}
	}
	s.render(w, r, http.StatusOK, "alerts", &Page{Title: "Alerts", Nav: "alerts", Data: d})
}

func (s *Server) handleAlertAck(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	u := userFrom(r)
	if !ok || !u.CanWrite() {
		s.forbidden(w, r)
		return
	}
	_, cust, err := s.store.AlertDevice(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || err == nil && !u.SeesCustomer(cust) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	a, err := s.store.AckAlert(r.Context(), id, u.Username)
	back := safeNext(r.FormValue("back"))
	if back == "/" {
		back = "/alerts"
	}
	if s.dbFailed(w, r, err) {
		return
	}
	if err != nil {
		s.redirect(w, r, back, "The alert is already acknowledged or resolved.")
		return
	}
	s.audit(r, "alert.ack", "device:"+strconv.FormatInt(a.DeviceID, 10), "acknowledged alert %s %s: %s", a.Kind, a.Key, a.Message)
	s.redirect(w, r, back, "Alert acknowledged.")
}

// ---- settings: monitoring and email

type monitoringData struct {
	M        MonitoringSettings
	E        EmailSettings
	HasPass  bool
	Services string
	To       string
	Channels []map[string]string
	DL       DeviceListSettings
}

func (s *Server) handleMonitoringSettings(w http.ResponseWriter, r *http.Request) {
	s.showMonitoring(w, r, http.StatusOK, s.Monitoring(r.Context()), s.Email(r.Context()), "")
}

func (s *Server) showMonitoring(w http.ResponseWriter, r *http.Request, status int, m MonitoringSettings, e EmailSettings, errMsg string) {
	hasPass := s.Email(r.Context()).Password != ""
	e.Password = ""
	d := &monitoringData{M: m, E: e, HasPass: hasPass, Services: strings.Join(m.WatchServices, "\n"), To: strings.Join(m.Recipients, "\n"), Channels: s.channelRows(r.Context()), DL: s.deviceList(r.Context())}
	if d.E.Port == 0 {
		d.E.Port, d.E.Security = 587, "starttls"
	}
	p := &Page{Title: "Monitoring and alerts", Nav: "settings", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "monitoring", p)
}

func formInt(r *http.Request, k string) int {
	n, _ := strconv.Atoi(strings.TrimSpace(r.FormValue(k)))
	return n
}

// textLines reads a text area with one entry per line; entries may hold
// spaces, commas and # (names of programs do).
func textLines(s string) []string {
	var out []string
	for _, f := range strings.Split(s, "\n") {
		if f = strings.TrimSpace(f); f != "" && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// serviceLines reads a list of service names: one per line, or separated by
// commas or semicolons. A name may hold spaces (issue #42).
func serviceLines(s string) []string {
	return textLines(strings.NewReplacer(",", "\n", ";", "\n").Replace(s))
}

// lines reads a list of addresses, separated by lines, commas or spaces.
func lines(s string) []string {
	var out []string
	for _, f := range netacl.Split(s) {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func (s *Server) handleMonitoringSave(w http.ResponseWriter, r *http.Request) {
	// The alert rules are in the policies; here only the alert emails.
	m := s.Monitoring(r.Context())
	m.EmailOnOpen, m.EmailOnResolve, m.Recipients = r.FormValue("email_on_open") == "1", r.FormValue("email_on_resolve") == "1", lines(r.FormValue("recipients"))
	if err := m.Validate(); err != nil {
		s.showMonitoring(w, r, http.StatusBadRequest, m, s.Email(r.Context()), err.Error())
		return
	}
	if err := s.store.SetSetting(r.Context(), settingMonitoring, m); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.monitoring", "settings", "alert emails %v/%v to %v", m.EmailOnOpen, m.EmailOnResolve, m.Recipients)
	go s.CheckAlerts(context.Background()) // #nosec G118 -- runs after the response; own work
	s.redirect(w, r, "/settings/monitoring", "Saved.")
}

func (s *Server) emailFromForm(r *http.Request) EmailSettings {
	return EmailSettings{Host: strings.TrimSpace(r.FormValue("host")), Port: formInt(r, "port"), Security: r.FormValue("security"),
		Username: strings.TrimSpace(r.FormValue("username")), Password: r.FormValue("password"), From: strings.TrimSpace(r.FormValue("from"))}
}

func (s *Server) handleEmailSave(w http.ResponseWriter, r *http.Request) {
	e := s.emailFromForm(r)
	if err := s.SaveEmail(r.Context(), e); err != nil {
		s.showMonitoring(w, r, http.StatusBadRequest, s.Monitoring(r.Context()), e, err.Error())
		return
	}
	s.audit(r, "settings.email", "settings", "SMTP %s:%d (%s), user %q, from %q", e.Host, e.Port, e.Security, e.Username, e.From)
	s.redirect(w, r, "/settings/monitoring", "Saved.")
}

func (s *Server) handleEmailTest(w http.ResponseWriter, r *http.Request) {
	m := s.Monitoring(r.Context())
	e := s.Email(r.Context())
	to := m.Recipients
	if len(to) == 0 {
		s.redirect(w, r, "/settings/monitoring", "Add at least one recipient for alert emails first.")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	refused, err := sendMailParts(ctx, e, to, "RMMZit test email", "This is a test email from the RMMZit console.\nAlert emails will arrive like this one.\n", "")
	if err != nil {
		s.audit(r, "settings.email.test", "settings", "test email failed: %v", err)
		s.redirect(w, r, "/settings/monitoring", "The test email failed: "+err.Error())
		return
	}
	if len(refused) > 0 {
		msg := make([]string, len(refused))
		for i, x := range refused {
			msg[i] = x.Addr + ": " + x.Err.Error()
		}
		why := strings.Join(msg, "; ")
		s.audit(r, "settings.email.test", "settings", "test email sent, but refused for %s", why)
		s.redirectErr(w, r, "/settings/monitoring", uiErrf("The test email was sent, but the mail server refused these recipients: %s", why))
		return
	}
	s.audit(r, "settings.email.test", "settings", "test email sent to %v", to)
	s.redirect(w, r, "/settings/monitoring", "Test email sent.")
}
