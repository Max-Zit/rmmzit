package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/web"
)

type apiVulnItem struct {
	DeviceID    int64     `json:"device_id"`
	CVE         string    `json:"cve"`
	VulnID      string    `json:"vuln_id"`
	Product     string    `json:"product"`
	Version     string    `json:"version"`
	Score       float64   `json:"score"`
	Vector      *string   `json:"vector"`
	Severity    string    `json:"severity"`
	FixVersion  *string   `json:"fix_version"`
	Source      string    `json:"source"`
	FirstSeen   time.Time `json:"first_seen"`
	LastChanged time.Time `json:"last_changed"`
	KEV         bool      `json:"kev"`
	KEVDue      *string   `json:"kev_due"`
}

type apiVulnAnswer struct {
	KEVUpdatedAt    *time.Time    `json:"kev_updated_at"`
	Truncated       bool          `json:"truncated"`
	NextCursor      string        `json:"next_cursor"`
	Vulnerabilities []apiVulnItem `json:"vulnerabilities"`
}

func getVulns(t *testing.T, e *env, token, query string) apiVulnAnswer {
	t.Helper()
	w := apiCallH(e, token, "GET", "/api/v1/vulnerabilities"+query, "")
	if w.Code != http.StatusOK {
		t.Fatalf("GET %s: %d %s", query, w.Code, w.Body.String())
	}
	var a apiVulnAnswer
	if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil {
		t.Fatalf("%v: %s", err, w.Body.String())
	}
	return a
}

// GET /api/v1/vulnerabilities: read-only tokens may read it; the customer
// scope hides other customers' devices (404 for one named); bad filters
// 400; findings keep first_seen across scans and only changed ones move
// last_changed; vanished ones are dropped; long lists come in pages.
func TestAPIVulns(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	win := e.device(t, "PC-V1", "Microsoft Windows 11 Pro")
	deb := e.device(t, "deb-v1", "Debian GNU/Linux 12 (bookworm)")
	other, _ := e.st.CreateCustomer(ctx, "Other Ltd", "")
	admin.post("/users", "username", "techb", "password", "techb password 1", "role", "technician", "customers", itoa(other))
	ro := storeToken(t, e, "admin", "reader", "readonly")
	techB := storeToken(t, e, "techb", "other tool", "technician")

	a := getVulns(t, e, ro, "")
	if a.KEVUpdatedAt != nil || a.Truncated || a.Vulnerabilities == nil || len(a.Vulnerabilities) != 0 {
		t.Fatalf("empty: %+v", a)
	}
	if w := apiCallH(e, ro, "GET", "/api/v1/vulnerabilities", ""); !strings.Contains(w.Body.String(), `"kev_updated_at": null`) ||
		strings.Join(jsonKeys(t, w.Body.String()), ",") != "kev_updated_at,truncated,vulnerabilities" {
		t.Fatalf("answer: %s", w.Body.String())
	}

	vec := "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
	if err := e.st.ReplaceDeviceVulns(ctx, win.ID, []store.DeviceVuln{
		{ID: "CVE-2099-0001", Product: "Google Chrome", Version: "120.0.1", Severity: "critical", Score: 9.8, Vector: vec, Summary: "x", Source: "nvd", KEV: true, KEVDue: "2099-02-01"},
		{ID: "CVE-2099-0003", Product: "Google Chrome", Version: "120.0.1", Severity: "medium", Score: 6.1, Source: "nvd"},
	}, true); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReplaceDeviceVulns(ctx, deb.ID, []store.DeviceVuln{
		{ID: "DEBIAN-CVE-2099-0100", Product: "openssl", Version: "3.0.11", Severity: "high", Score: 7.5, Source: "osv", Fix: "3.0.15"},
		{ID: "DEBIAN-CVE-2099-0200", Product: "bash", Version: "5.2", Severity: "unknown", Source: "osv", Fix: "none"},
	}, true); err != nil {
		t.Fatal(err)
	}
	start := e.clock()

	a = getVulns(t, e, ro, "")
	if len(a.Vulnerabilities) != 4 {
		t.Fatalf("all: %+v", a)
	}
	byID := map[string]apiVulnItem{}
	for _, v := range a.Vulnerabilities {
		byID[v.VulnID] = v
	}
	c := byID["CVE-2099-0001"]
	if c.DeviceID != win.ID || c.CVE != "CVE-2099-0001" || c.Product != "Google Chrome" || c.Version != "120.0.1" || c.Score != 9.8 ||
		c.Vector == nil || *c.Vector != vec || c.Severity != "critical" || c.FixVersion != nil || c.Source != "nvd" || !c.KEV ||
		c.KEVDue == nil || *c.KEVDue != "2099-02-01" || !c.FirstSeen.Equal(start) || !c.LastChanged.Equal(start) {
		t.Fatalf("NVD finding: %+v", c)
	}
	o := byID["DEBIAN-CVE-2099-0100"]
	if o.CVE != "CVE-2099-0100" || o.FixVersion == nil || *o.FixVersion != "3.0.15" || o.Vector != nil || o.KEV || o.KEVDue != nil || o.Source != "osv" {
		t.Fatalf("OSV finding: %+v", o)
	}
	if b := byID["DEBIAN-CVE-2099-0200"]; b.FixVersion == nil || *b.FixVersion != "none" || b.Score != 0 {
		t.Fatalf("no fix: %+v", b)
	}
	w := apiCallH(e, ro, "GET", "/api/v1/vulnerabilities?device="+itoa(win.ID), "")
	var raw struct {
		Vulnerabilities []map[string]json.RawMessage `json:"vulnerabilities"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &raw)
	if len(raw.Vulnerabilities) != 2 || len(raw.Vulnerabilities[0]) != 14 || strings.Contains(w.Body.String(), `"summary"`) {
		t.Fatalf("device filter / fields: %s", w.Body.String())
	}

	// Filters.
	if a := getVulns(t, e, ro, "?min_score=7"); len(a.Vulnerabilities) != 2 {
		t.Fatalf("min_score=7: %+v", a.Vulnerabilities)
	}
	if a := getVulns(t, e, ro, "?min_score=6.1&device="+itoa(win.ID)); len(a.Vulnerabilities) != 2 {
		t.Fatalf("min_score=6.1 (a real score): %+v", a.Vulnerabilities)
	}
	for _, q := range []string{"?min_score=abc", "?min_score=11", "?min_score=-1", "?min_score=NaN", "?changed_since=yesterday",
		"?changed_since=2026-01-01", "?device=x", "?device=0", "?cursor=!!", "?cursor=" + url.QueryEscape("eyJ0IjoxfQ")} {
		if w := apiCallH(e, ro, "GET", "/api/v1/vulnerabilities"+q, ""); w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
	if w := apiCallH(e, ro, "GET", "/api/v1/vulnerabilities?device=999999", ""); w.Code != http.StatusNotFound {
		t.Fatalf("missing device: %d", w.Code)
	}
	// Customer scope: another customer's technician sees nothing of them.
	if w := apiCallH(e, techB, "GET", "/api/v1/vulnerabilities?device="+itoa(win.ID), ""); w.Code != http.StatusNotFound {
		t.Fatalf("other customer's device: %d", w.Code)
	}
	if a := getVulns(t, e, techB, ""); len(a.Vulnerabilities) != 0 {
		t.Fatalf("other customer's findings: %+v", a.Vulnerabilities)
	}
	if w := apiCallH(e, "", "GET", "/api/v1/vulnerabilities", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("no token: %d", w.Code)
	}

	// A later scan: one finding changes, one stays, one is gone, one is new.
	e.advance(time.Hour)
	later := e.clock()
	if err := e.st.ReplaceDeviceVulns(ctx, win.ID, []store.DeviceVuln{
		{ID: "CVE-2099-0001", Product: "Google Chrome", Version: "120.0.1", Severity: "critical", Score: 9.8, Vector: vec, Summary: "new text", Source: "nvd", KEV: true, KEVDue: "2099-02-01"},
		{ID: "CVE-2099-0004", Product: "Google Chrome", Version: "120.0.1", Severity: "high", Score: 8.8, Source: "nvd"},
	}, true); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReplaceDeviceVulns(ctx, deb.ID, []store.DeviceVuln{
		{ID: "DEBIAN-CVE-2099-0100", Product: "openssl", Version: "3.0.11", Severity: "high", Score: 7.5, Source: "osv", Fix: "3.0.15"},
		{ID: "DEBIAN-CVE-2099-0200", Product: "bash", Version: "5.2", Severity: "unknown", Source: "osv", Fix: "5.2.1"},
	}, true); err != nil {
		t.Fatal(err)
	}
	a = getVulns(t, e, ro, "")
	byID = map[string]apiVulnItem{}
	for _, v := range a.Vulnerabilities {
		byID[v.VulnID] = v
	}
	if _, ok := byID["CVE-2099-0003"]; ok || len(a.Vulnerabilities) != 4 {
		t.Fatalf("vanished finding kept: %+v", a.Vulnerabilities)
	}
	if v := byID["CVE-2099-0001"]; !v.FirstSeen.Equal(start) || !v.LastChanged.Equal(start) {
		t.Fatalf("unchanged finding: %+v", v)
	}
	if v := byID["DEBIAN-CVE-2099-0200"]; !v.FirstSeen.Equal(start) || !v.LastChanged.Equal(later) {
		t.Fatalf("changed finding: %+v", v)
	}
	if v := byID["CVE-2099-0004"]; !v.FirstSeen.Equal(later) || !v.LastChanged.Equal(later) {
		t.Fatalf("new finding: %+v", v)
	}
	a = getVulns(t, e, ro, "?changed_since="+url.QueryEscape(later.Format(time.RFC3339)))
	if len(a.Vulnerabilities) != 2 || a.Vulnerabilities[0].LastChanged.Before(later) {
		t.Fatalf("changed_since: %+v", a.Vulnerabilities)
	}

	// Pages: three answers of two (and the last one not truncated).
	defer web.SetAPIVulnMaxForTest(2)()
	var seen []string
	cursor := ""
	for i := 0; ; i++ {
		q := ""
		if cursor != "" {
			q = "?cursor=" + url.QueryEscape(cursor)
		}
		a := getVulns(t, e, ro, q)
		for _, v := range a.Vulnerabilities {
			seen = append(seen, v.VulnID)
		}
		if !a.Truncated {
			if a.NextCursor != "" || i != 1 {
				t.Fatalf("page %d: %+v", i, a)
			}
			break
		}
		if a.NextCursor == "" || len(a.Vulnerabilities) != 2 || i > 2 {
			t.Fatalf("page %d: %+v", i, a)
		}
		cursor = a.NextCursor
	}
	if len(seen) != 4 || strings.Join(seen, ",") != "CVE-2099-0001,DEBIAN-CVE-2099-0100,CVE-2099-0004,DEBIAN-CVE-2099-0200" {
		t.Fatalf("paged: %v", seen)
	}
}

// The scan marks findings in CISA's KEV list: a list that is no valid
// JSON, too large or empty is ignored (the scan says why), so the API
// answers kev_updated_at null and the page says the list was not fetched;
// a good list marks the findings and is fetched once a day. first_seen
// stays across scans.
func TestVulnScanKEV(t *testing.T) {
	e := newEnv(t)
	var kevBody atomic.Value
	kevBody.Store(`<html>not json</html>`)
	var kevCalls atomic.Int32
	db := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/kev.json":
			kevCalls.Add(1)
			_, _ = w.Write([]byte(kevBody.Load().(string)))
		case "/nvd":
			if !strings.HasPrefix(r.URL.Query().Get("virtualMatchString"), "cpe:2.3:a:google:chrome:") {
				_, _ = w.Write([]byte(`{"totalResults":0,"vulnerabilities":[]}`))
				return
			}
			_, _ = w.Write([]byte(`{"resultsPerPage":2,"startIndex":0,"totalResults":2,"vulnerabilities":[
				{"cve":{"id":"CVE-2099-0001","descriptions":[{"lang":"en","value":"Heap overflow"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"vectorString":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"}}]},
					"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*","versionEndExcluding":"121.0"}]}]}]}},
				{"cve":{"id":"CVE-2099-0005","descriptions":[{"lang":"en","value":"Other"}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":5.0}}]},
					"configurations":[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*","versionEndExcluding":"121.0"}]}]}]}}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer db.Close()
	e.srv.NVDURL, e.srv.OSVURL, e.srv.KEVURL, e.srv.NVDWait = db.URL+"/nvd", db.URL+"/osv", db.URL+"/kev.json", time.Millisecond
	admin, sec := e.setupAdmin("192.168.1.10")
	// signIn signs in again after the clock moved past the idle limit.
	signIn := func() {
		t.Helper()
		admin = e.client("192.168.1.10")
		admin.post("/login", "username", "admin", "password", "admin password 123")
		e.advance(30 * time.Second)
		if r := admin.post("/login/2fa", "code", e.code(sec)); r.code != http.StatusSeeOther {
			t.Fatalf("sign-in: %d", r.code)
		}
	}
	ctx := context.Background()
	ro := storeToken(t, e, "admin", "reader", "readonly")
	win := e.device(t, "PC-K1", "Microsoft Windows 11 Pro")
	if err := e.st.SaveInventory(ctx, win.ID, &proto.Inventory{OS: proto.OSInfo{Name: "Microsoft Windows 11 Pro"},
		Software: []proto.Software{{Name: "Google Chrome", Version: "120.0.1"}}}); err != nil {
		t.Fatal(err)
	}
	scan := func() {
		t.Helper()
		admin.post("/vulnerabilities/scan")
		time.Sleep(200 * time.Millisecond)
		waitFor(t, "scan", func() bool { return !strings.Contains(admin.get("/vulnerabilities").body, "scanning now") })
	}
	// Off: the list is never fetched.
	if kevCalls.Load() != 0 {
		t.Fatal("KEV fetched while the scan is off")
	}
	admin.post("/vulnerabilities/settings", "enabled", "1")
	waitFor(t, "first scan", func() bool { return strings.Contains(admin.get("/vulnerabilities?sev=unknown").body, "CVE-2099-0001") })
	waitFor(t, "first scan ends", func() bool { return !strings.Contains(admin.get("/vulnerabilities").body, "scanning now") })

	check := func(what, errText string) {
		t.Helper()
		b := admin.get("/vulnerabilities?sev=unknown").body
		if !strings.Contains(b, "KEV list not fetched") || !strings.Contains(b, errText) || strings.Contains(b, "1 KEV") {
			t.Fatalf("%s: page", what)
		}
		a := getVulns(t, e, ro, "")
		if a.KEVUpdatedAt != nil || len(a.Vulnerabilities) != 2 {
			t.Fatalf("%s: %+v", what, a)
		}
		for _, v := range a.Vulnerabilities {
			if v.KEV || v.KEVDue != nil {
				t.Fatalf("%s: marked %+v", what, v)
			}
		}
	}
	check("bad JSON", "KEV: not a valid list")
	first := getVulns(t, e, ro, "").Vulnerabilities[0]
	if first.Vector == nil || *first.Vector != "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" || first.Score != 9.8 {
		t.Fatalf("NVD vector: %+v", first)
	}

	kevBody.Store(`{"vulnerabilities":[{"cveID":"CVE-2099-0001","dueDate":"2099-02-01"}],"pad":"` + strings.Repeat("x", 16<<20) + `"}`)
	scan()
	check("oversized", "KEV: the list is larger than 16 MiB")
	kevBody.Store(`{"vulnerabilities":[]}`)
	scan()
	check("empty", "KEV: not a valid list")

	// A good list.
	e.advance(time.Hour)
	signIn()
	kevBody.Store(`{"catalogVersion":"x","vulnerabilities":[{"cveID":"CVE-2099-0001","dueDate":"2099-02-01"},{"cveID":"CVE-2099-9999","dueDate":"2099-03-01"}]}`)
	calls := kevCalls.Load()
	scan()
	a := getVulns(t, e, ro, "")
	if a.KEVUpdatedAt == nil || !a.KEVUpdatedAt.Equal(e.clock()) {
		t.Fatalf("kev_updated_at: %+v", a)
	}
	for _, v := range a.Vulnerabilities {
		if v.VulnID == "CVE-2099-0001" && (!v.KEV || v.KEVDue == nil || *v.KEVDue != "2099-02-01" || !v.FirstSeen.Equal(first.FirstSeen) || !v.LastChanged.Equal(e.clock())) {
			t.Fatalf("marked finding: %+v (first seen %v)", v, first.FirstSeen)
		}
		if v.VulnID == "CVE-2099-0005" && (v.KEV || !v.FirstSeen.Equal(first.FirstSeen) || !v.LastChanged.Equal(first.LastChanged)) {
			t.Fatalf("other finding: %+v", v)
		}
	}
	b := admin.get("/vulnerabilities?sev=unknown").body
	if strings.Contains(b, "KEV list not fetched") || !strings.Contains(b, "1 KEV") || !strings.Contains(b, "CISA KEV list") || strings.Contains(b, "KEV:") {
		t.Fatal("page with the KEV list")
	}
	if b := admin.get("/vulnerabilities?sev=unknown&kev=1").body; !strings.Contains(b, "Google Chrome") || !strings.Contains(b, "CVE-2099-0001") || strings.Contains(b, "CVE-2099-0005") {
		t.Fatal("KEV filter")
	}
	if b := admin.get("/devices/" + itoa(win.ID) + "/vulnerabilities").body; !strings.Contains(b, ">KEV</span>") || !strings.Contains(b, "fix by 2099-02-01") {
		t.Fatal("device page KEV badge")
	}
	// Within a day the cached list is used; the marks stay.
	scan()
	if kevCalls.Load() != calls+1 {
		t.Fatalf("KEV fetched %d times", kevCalls.Load()-calls)
	}
	// CISA down later: the last list stays in use.
	kevBody.Store(`garbage`)
	e.advance(25 * time.Hour)
	signIn()
	scan()
	a = getVulns(t, e, ro, "?min_score=9")
	if len(a.Vulnerabilities) != 1 || !a.Vulnerabilities[0].KEV || a.KEVUpdatedAt == nil {
		t.Fatalf("after a failed refresh: %+v", a)
	}
	// The cached list cannot be read: no list at all, so the marks stay
	// as they are (and so does last_changed).
	before := a.Vulnerabilities[0].LastChanged
	if err := e.st.SaveVulnSource(ctx, "kev", "not a list"); err != nil {
		t.Fatal(err)
	}
	e.advance(7 * time.Hour)
	signIn()
	scan()
	a = getVulns(t, e, ro, "?min_score=9")
	if len(a.Vulnerabilities) != 1 || !a.Vulnerabilities[0].KEV || a.Vulnerabilities[0].KEVDue == nil || !a.Vulnerabilities[0].LastChanged.Equal(before) {
		t.Fatalf("marks after an unreadable list: %+v", a)
	}
	// The KEV tab and the rows count the same thing: each vulnerability
	// once, however many devices have it.
	win2 := e.device(t, "PC-K2", "Microsoft Windows 11 Pro")
	if err := e.st.SaveInventory(ctx, win2.ID, &proto.Inventory{OS: proto.OSInfo{Name: "Microsoft Windows 11 Pro"},
		Software: []proto.Software{{Name: "Google Chrome", Version: "120.0.1"}}}); err != nil {
		t.Fatal(err)
	}
	e.advance(7 * time.Hour)
	signIn()
	scan()
	b = admin.get("/vulnerabilities?sev=unknown").body
	if !strings.Contains(b, "PC-K2") || !strings.Contains(b, "Known exploited (KEV) (1)</a>") || !strings.Contains(b, "<i></i>1 KEV</span>") ||
		!strings.Contains(b, "<i></i>1 critical</span>") {
		t.Fatalf("KEV counts: %s", b)
	}
}
