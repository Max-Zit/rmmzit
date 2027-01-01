package web

import (
	"encoding/csv"
	"html/template"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// auditSearch is what the audit log page is narrowed to.
type auditSearch struct {
	Q        string
	Only     string // one target, exactly ("device:9")
	From, To string // days, 2006-01-02, both included
}

func auditSearchOf(r *http.Request) auditSearch {
	day := func(name string) string {
		v := strings.TrimSpace(r.FormValue(name))
		if _, err := time.ParseInLocation(time.DateOnly, v, time.Local); err != nil {
			return ""
		}
		return v
	}
	x := auditSearch{Q: strings.ToValidUTF8(strings.TrimSpace(r.FormValue("q")), ""), From: day("from"), To: day("to")}
	if len(x.Q) > 200 {
		x.Q = strings.ToValidUTF8(x.Q[:200], "")
	}
	x.Q = strings.ReplaceAll(x.Q, "\x00", "")
	// Only the kinds of targets with a number: nothing else links here.
	if kind, ref, ok := strings.Cut(r.FormValue("target"), ":"); ok {
		if id, err := strconv.ParseInt(ref, 10, 64); err == nil && id > 0 && auditKinds[kind] {
			x.Only = kind + ":" + strconv.FormatInt(id, 10)
		}
	}
	return x
}

var auditKinds = map[string]bool{"device": true, "site": true, "customer": true, "script": true, "job": true}

// filter turns the days into times of the server's time zone (the one the
// page shows); the last day counts as a whole.
func (x auditSearch) filter() store.AuditFilter {
	f := store.AuditFilter{Query: x.Q, Target: x.Only}
	if t, err := time.ParseInLocation(time.DateOnly, x.From, time.Local); err == nil {
		f.From = t
	}
	if t, err := time.ParseInLocation(time.DateOnly, x.To, time.Local); err == nil {
		f.To = t.AddDate(0, 0, 1)
	}
	return f
}

// Narrowed reports whether the page does not show everything.
func (x auditSearch) Narrowed() bool { return x != auditSearch{} }

// Query is the search as the query of a link.
func (x auditSearch) Query() string {
	v := url.Values{}
	for name, s := range map[string]string{"q": x.Q, "target": x.Only, "from": x.From, "to": x.To} {
		if s != "" {
			v.Set(name, s)
		}
	}
	return v.Encode()
}

// QueryURL is Query for a template (already escaped).
func (x auditSearch) QueryURL() template.URL { return template.URL(x.Query()) } // #nosec G203 -- url.Values.Encode escapes it

var auditColumns = []string{"id", "time", "user", "action", "target", "detail", "address"}

// auditRow is an entry for a file that leaves the console: without scripts,
// their output, values of the registry and anything that looks like a secret.
func auditRow(e *store.AuditEntry) []string {
	return []string{strconv.FormatInt(e.ID, 10), e.At.Format(time.RFC3339), csvCell(e.Username), csvCell(e.Action), csvCell(e.Target), csvCell(redact(auditDetail(e))), csvCell(e.IP)}
}

func auditDetail(e *store.AuditEntry) string {
	detail := e.Detail
	cut := -1
	for _, mark := range []string{"--- script ---", "--- output ---"} {
		if i := strings.Index(detail, mark); i >= 0 && (cut < 0 || i < cut) {
			cut = i
		}
	}
	if cut >= 0 {
		detail = strings.TrimSpace(detail[:cut]) + " (script not included)"
	}
	if e.Action == "registry.set" {
		// key\name on "computer": old value → new value
		i := strings.Index(detail, ` on "`)
		if i < 0 {
			return "(value not included)"
		}
		detail = detail[:i] + " (value not included)"
	}
	return detail
}

// auditPage is how many entries the export reads at a time: a slow download
// must not hold a connection to the database.
const auditPage = 1000

// handleAuditCSV writes the audit log as shown (search, days, target) as a
// CSV file, newest first.
func (s *Server) handleAuditCSV(w http.ResponseWriter, r *http.Request) {
	search := auditSearchOf(r)
	f := search.filter()
	f.Limit = auditPage
	list, err := s.store.AuditEntries(r.Context(), f)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="rmmzit-audit-`+s.now().Format("20060102-1504")+`.csv"`)
	c := csv.NewWriter(w)
	_ = c.Write(auditColumns)
	n := 0
	what := "everything"
	if search.Narrowed() {
		what = search.Query()
	}
	for {
		_ = rc.SetWriteDeadline(time.Now().Add(2 * time.Minute)) // for each part
		for i := range list {
			_ = c.Write(auditRow(&list[i]))
		}
		n += len(list)
		c.Flush()
		if err = c.Error(); err != nil || len(list) < auditPage {
			break
		}
		f.Before = list[len(list)-1].ID
		if list, err = s.store.AuditEntries(r.Context(), f); err != nil {
			break
		}
	}
	if err != nil {
		s.audit(r, "audit.export", "audit", "the export of the audit log as CSV stopped after %d entries (%s)", n, what)
		s.log.Warn("audit export stopped", "entries", n, "err", err)
		panic(http.ErrAbortHandler) // the browser must not take a part for the whole
	}
	s.audit(r, "audit.export", "audit", "exported %d entries of the audit log as CSV (%s)", n, what)
}
