package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/helper"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/update"
)

// After single sign-on the browser must open the next page from this site:
// a redirect would not carry the SameSite=Strict session cookie.
func TestSSOGoesOnFromThisSite(t *testing.T) {
	e := newRestartEnv(t)
	r := httptest.NewRequest(http.MethodGet, "https://rmm.test/login/oidc/callback?code=x", nil)
	c := SSOSettings{Protocol: "oidc", Groups: GroupMapping{DefaultRole: "admin", AllByDefault: true}}
	for _, totp := range []bool{false, true} {
		c.RequireTOTP = totp
		w := httptest.NewRecorder()
		e.srv.ssoSignIn(w, r, c, "ana", "Ana", "", nil, `/devices?a=1&q="><script>`)
		b := w.Body.String()
		if w.Code != http.StatusOK || w.Header().Get("Location") != "" {
			t.Fatalf("totp %v: %d, redirect to %q", totp, w.Code, w.Header().Get("Location"))
		}
		want := `content="0;url=/devices?a=1&amp;q=&#34;&gt;&lt;script&gt;"`
		if totp {
			want = `content="0;url=/login/enroll?next=%2Fdevices%3Fa%3D1`
		}
		if !strings.Contains(b, want) || strings.Contains(b, "<script") {
			t.Fatalf("totp %v: %s", totp, b)
		}
		if ck := strings.Join(w.Header().Values("Set-Cookie"), ";"); !strings.Contains(ck, "SameSite=Strict") {
			t.Fatalf("no strict session cookie: %s", ck)
		}
	}
}

// A long OSV list is read to its end; a page that fails makes the lookup
// fail instead of returning half a list.
func TestOSVPages(t *testing.T) {
	e := newRestartEnv(t)
	var broken atomic.Bool
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		var q struct {
			Queries []struct {
				Package struct{ Name string } `json:"package"`
				Page    string                `json:"page_token"`
			} `json:"queries"`
		}
		_ = json.NewDecoder(r.Body).Decode(&q)
		var res []string
		for _, x := range q.Queries {
			switch {
			case x.Package.Name == "linux" && x.Page == "":
				res = append(res, `{"vulns":[{"id":"L1"}],"next_page_token":"p2"}`)
			case x.Package.Name == "linux" && x.Page == "p2":
				if broken.Load() {
					http.Error(w, "down", http.StatusServiceUnavailable)
					return
				}
				res = append(res, `{"vulns":[{"id":"L2"}],"next_page_token":"p3"}`)
			case x.Package.Name == "linux" && x.Page == "p3":
				res = append(res, `{"vulns":[{"id":"L3"}]}`)
			case x.Package.Name == "endless":
				res = append(res, `{"next_page_token":"again"}`)
			default:
				res = append(res, `{"vulns":[{"id":"B1"}]}`)
			}
		}
		_, _ = w.Write([]byte(`{"results":[` + strings.Join(res, ",") + `]}`))
	}))
	defer srv.Close()
	e.srv.OSVURL = srv.URL
	qs := []osvQuery{{"Debian:12", "bash", "1"}, {"Debian:12", "linux", "6.1"}}
	got, err := e.srv.osvBatch(e.ctx, qs)
	if err != nil || fmt.Sprint(got) != "[[B1] [L1 L2 L3]]" || calls != 3 {
		t.Fatalf("%v %v, %d calls", got, err, calls)
	}
	broken.Store(true)
	if got, err := e.srv.osvLookup(e.ctx, qs); err == nil || len(got) != 0 {
		t.Fatalf("half a list was used: %v %v", got, err)
	}
	if _, err := e.srv.osvBatch(e.ctx, []osvQuery{{"Debian:12", "endless", "1"}}); err == nil {
		t.Fatal("an endless list was accepted")
	}
}

// Old details stay in use while OSV does not answer, and old NVD data is
// used but reported.
func TestVulnOldDataIsKept(t *testing.T) {
	e := newRestartEnv(t)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "down", http.StatusServiceUnavailable)
	}))
	defer down.Close()
	e.srv.OSVURL, e.srv.NVDURL, e.srv.NVDWait = down.URL, down.URL, time.Millisecond
	if err := e.st.SaveVulnDetail(e.ctx, "X1", osvDetail{Severity: "critical", Score: 9.8, Ranges: true, Vec: true, Pkg: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveVulnSource(e.ctx, "nvd3:google:chrome", map[string]any{"cves": []cveEntry{{ID: "C1", Score: 9}}}); err != nil {
		t.Fatal(err)
	}
	day := e.now.UTC().Format("2006-01-02")
	e.now = e.now.Add(30 * 24 * time.Hour)
	d, err := e.srv.osvDetails(e.ctx, []string{"X1", "X2"})
	if err == nil || d["X1"].Severity != "critical" || d["X2"].Severity != "unknown" {
		t.Fatalf("%+v %v", d, err)
	}
	list, err := e.srv.productCVEs(e.ctx, "google", "chrome")
	if len(list) != 1 || err == nil || !strings.Contains(err.Error(), "the data of "+day+" is used") {
		t.Fatalf("%v %v", list, err)
	}
	// Never fetched and not reachable: the findings of the program stay.
	dev := e.device("w")
	inv := proto.Inventory{OS: proto.OSInfo{Name: "Microsoft Windows 11 Pro"}, Software: []proto.Software{{Name: "Mozilla Firefox (x64 en-US)", Version: "100.0"}}}
	if err := e.st.SaveInventory(e.ctx, dev.ID, &inv); err != nil {
		t.Fatal(err)
	}
	old := []store.DeviceVuln{{ID: "F1", Product: "Mozilla Firefox (x64 en-US)", Version: "100.0", Severity: "critical", Score: 9.8, Source: "nvd"},
		{ID: "F0", Product: "Gone", Version: "1", Severity: "critical", Score: 9.8, Source: "nvd"}}
	if err := e.st.ReplaceDeviceVulns(e.ctx, dev.ID, old, true); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.scanVulns(e.ctx); err == nil {
		t.Fatal("no problem reported")
	}
	vs, _ := e.st.DeviceVulns(e.ctx, dev.ID)
	if len(vs) != 1 || vs[0].ID != "F1" {
		t.Fatalf("findings: %+v", vs)
	}
}

// A version that was rolled back is not installed by itself again.
func TestNoAutoInstallAfterRollback(t *testing.T) {
	e := newRestartEnv(t)
	s := e.srv
	s.Version, s.DataDir, s.HelperAvailable = "0.29.0", t.TempDir(), func() bool { return true }
	latest := func(v string) {
		s.upd.mu.Lock()
		s.upd.latest = &update.Manifest{Product: update.ManifestProduct, Version: v}
		s.upd.mu.Unlock()
	}
	latest("0.30.0")
	if err := e.st.SetSetting(e.ctx, settingUpdates, UpdateSettings{Auto: true, Hour: e.now.Local().Hour()}); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(helper.Result{Action: helper.ActionUpdate, Status: "rolled-back", RolledBack: true, Version: "0.30.0", Started: e.now, Message: "did not come back"})
	_ = os.MkdirAll(filepath.Join(s.DataDir, "helper"), 0o750)
	if err := os.WriteFile(filepath.Join(s.DataDir, "helper", helper.ResultFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
	if s.autoInstall(e.ctx) || helper.Pending(s.DataDir) {
		t.Fatal("installed again by itself")
	}
	s.noteFailedUpdate(e.ctx)
	var n int
	_ = e.st.Pool().QueryRow(e.ctx, `SELECT count(*) FROM audit_log WHERE detail LIKE '%was rolled back%'`).Scan(&n)
	if n != 1 {
		t.Fatalf("%d audit entries", n)
	}
	latest("0.30.1") // the next version is tried
	if !s.autoInstall(e.ctx) {
		t.Fatal("the next version was not installed")
	}
}

// An installation that failed before the new version ran is tried once more.
func TestAutoInstallAfterBusyPackageManager(t *testing.T) {
	e := newRestartEnv(t)
	s := e.srv
	s.DataDir = t.TempDir()
	_ = os.MkdirAll(filepath.Join(s.DataDir, "helper"), 0o750)
	for i, stop := range []bool{false, true} {
		b, _ := json.Marshal(helper.Result{Action: helper.ActionUpdate, Status: "rolled-back", Version: "0.30.0", Started: e.now.Add(time.Duration(i) * time.Hour), Message: "locked"})
		if err := os.WriteFile(filepath.Join(s.DataDir, "helper", helper.ResultFile), b, 0o600); err != nil {
			t.Fatal(err)
		}
		s.noteFailedUpdate(e.ctx)
		s.noteFailedUpdate(e.ctx)
		var f failedUpdate
		_ = e.st.GetSetting(e.ctx, settingUpdateFailed, &f)
		if f.Stop != stop || f.Tries != i+1 {
			t.Fatalf("try %d: %+v", i+1, f)
		}
	}
}

// Many wrong passwords at once from one address do not pass the limit of
// attempts by much.
func TestSignInBurst(t *testing.T) {
	g := newLoginGuard(newRestartEnv(t).st, time.Now)
	var now, most atomic.Int32
	var wg sync.WaitGroup
	for range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			leave, ok := g.enter(context.Background(), "10.0.0.9", false)
			if !ok {
				t.Error("refused")
				return
			}
			defer leave()
			n := now.Add(1)
			for m := most.Load(); n > m && !most.CompareAndSwap(m, n); m = most.Load() {
			}
			time.Sleep(2 * time.Millisecond)
			now.Add(-1)
		}()
	}
	wg.Wait()
	if most.Load() > signInsAtOnce || len(g.busy) != 0 {
		t.Fatalf("%d at once, %d addresses left", most.Load(), len(g.busy))
	}
	leave := make([]func(), signInsAtOnce)
	for i := range leave {
		leave[i], _ = g.enter(context.Background(), "10.0.0.9", false)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, ok := g.enter(ctx, "10.0.0.9", false); ok {
		t.Fatal("entered without a free place")
	}
	if l, ok := g.enter(context.Background(), "10.0.0.10", false); !ok {
		t.Fatal("another address had to wait")
	} else {
		l()
	}
	for _, l := range leave {
		l()
	}
	if len(g.busy) != 0 {
		t.Fatal("addresses left behind")
	}
}

func TestWindowSpan(t *testing.T) {
	m := &MaintenancePolicy{Windows: []MaintWindow{{Days: []int{1}, Start: 20 * 60, Hours: 8}, {Days: []int{2}, Start: 0, Hours: 2}}}
	s, e, ok := m.windowSpan(dec(15, 1, 0)) // Tuesday 01:00, in both
	if !ok || !s.Equal(dec(15, 0, 0)) || !e.Equal(dec(15, 4, 0)) {
		t.Fatalf("%v %v %v", s, e, ok)
	}
	if _, _, ok := m.windowSpan(dec(15, 4, 0)); ok {
		t.Fatal("open after its end")
	}
	if _, _, ok := (*MaintenancePolicy)(nil).windowSpan(dec(15, 4, 0)); ok {
		t.Fatal("no policy, no window")
	}
}

// With a maintenance window nothing is queued for a device that is off, so
// it cannot run when the device comes on outside the window.
func TestWindowWorkNeedsTheDevice(t *testing.T) {
	e := newRestartEnv(t)
	d := e.device("off")
	p, err := e.st.Policy(e.ctx, e.pid)
	if err != nil {
		t.Fatal(err)
	}
	p.Settings = []byte(`{"updates":{"mode":"off","restart_mode":"deadline","deadline_days":1},"app_updates":{"winget":true,"in_window":true},"maintenance":{"windows":[{"days":[0,1,2,3,4,5,6],"start":600,"hours":2}]}}`)
	if err := e.st.SavePolicy(e.ctx, p); err != nil {
		t.Fatal(err)
	}
	e.at(dec(14, 10, 0))
	e.at(dec(15, 10, 30)) // the deadline is over, the window open
	e.srv.RunAppUpdates(e.ctx)
	list, _ := e.st.DeviceTasks(e.ctx, d.ID, 0)
	if len(list) != 0 {
		t.Fatalf("queued for a device that is off: %+v", list)
	}
}

// Work a policy queued does not run once the policy is gone from the device.
func TestPolicyTaskOfMovedDevice(t *testing.T) {
	e := newRestartEnv(t)
	d := e.device("moved")
	still := func(by, kind string) bool {
		ok, err := e.srv.policyStill(e.ctx, &store.DeviceTask{CreatedBy: by, Kind: kind}, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !still("policy Restarts", "power") || !still("admin", "power") || !still("system", "patch.install") {
		t.Fatal("refused work that is still wanted")
	}
	if still("policy Other", "power") || still("policy Restarts", "apps.update") || still("policy Restarts", "winget") {
		t.Fatal("work of a policy that does not ask for it")
	}
	if err := e.st.Unassign(e.ctx, "device", d.ID, e.pid); err != nil {
		t.Fatal(err)
	}
	if still("policy Restarts", "power") {
		t.Fatal("the policy was taken away, its restart still runs")
	}
}

// Reports: old or failed checks are not "up to date", a scan that is off is
// not "0 vulnerabilities".
func TestReportSaysNotChecked(t *testing.T) {
	e := newRestartEnv(t)
	fresh, old, failed := e.device("a"), e.device("b"), e.device("c")
	e.report(fresh, false)
	e.now = e.now.Add(-8 * 24 * time.Hour)
	e.report(old, false)
	e.now = e.now.Add(8 * 24 * time.Hour)
	if _, err := e.st.SavePatchReport(e.ctx, failed.ID, &proto.PatchReport{State: proto.PatchIdle, ScannedAt: e.now, ScanError: "no answer"}); err != nil {
		t.Fatal(err)
	}
	rep, err := e.srv.buildReport(e.ctx, nil, 0, 7)
	if err != nil || rep.UpToDate != 1 || rep.OldScan != 2 || !rep.VulnOff {
		t.Fatalf("%+v %v", rep, err)
	}
	_ = e.st.SetSetting(e.ctx, settingVulns, VulnSettings{Enabled: true, LastScan: e.now, LastError: "NVD answered 503"})
	if rep, err = e.srv.buildReport(e.ctx, nil, 0, 7); err != nil || rep.VulnOff || rep.VulnAt.IsZero() {
		t.Fatalf("%+v %v", rep, err)
	}
	if _, err := e.st.Pool().Exec(e.ctx, `ALTER TABLE device_vulns RENAME TO x_vulns`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.srv.buildReport(e.ctx, nil, 0, 7); err == nil {
		t.Fatal("a report without the vulnerabilities")
	}
}

// A report that could not be sent is tried again the same day; one that was
// sent is not sent twice.
func TestReportRetry(t *testing.T) {
	e := newRestartEnv(t)
	_ = e.st.UseSecretKey([]byte(strings.Repeat("k", 32)))
	d := e.device("a")
	id := strconv.FormatInt(d.CustomerID, 10)
	x := ReportSettings{Mode: "weekly", Day: 1, Hour: 7, Language: "en", Recipients: map[string][]string{id: {"it@files.example"}}}
	if err := e.st.SetSetting(e.ctx, settingReports, x); err != nil {
		t.Fatal(err)
	}
	e.now = dec(14, 9, 0) // the hour is over (the server was off)
	e.srv.RunReports(e.ctx)
	got := e.srv.Reports(e.ctx)
	if got.LastRun != "" || got.Tries != 1 || got.Next.IsZero() {
		t.Fatalf("without email set up: %+v", got)
	}
	addr, mails := fakeSMTP(t)
	host, port, _ := strings.Cut(addr, ":")
	n, _ := strconv.Atoi(port)
	if err := e.srv.SaveEmail(e.ctx, EmailSettings{Host: host, Port: n, Security: "none", From: "rmm@files.example"}); err != nil {
		t.Fatal(err)
	}
	e.srv.RunReports(e.ctx) // too early
	if g := e.srv.Reports(e.ctx); g.Tries != 1 {
		t.Fatalf("tried again at once: %+v", g)
	}
	e.now = e.now.Add(reportRetry + time.Minute)
	e.srv.RunReports(e.ctx)
	select {
	case <-mails:
	case <-time.After(10 * time.Second):
		t.Fatal("no report")
	}
	if g := e.srv.Reports(e.ctx); g.LastRun != "2026-W51" || g.Recipients[id] == nil {
		t.Fatalf("after sending: %+v", g)
	}
	e.now = e.now.Add(3 * time.Hour)
	e.srv.RunReports(e.ctx)
	if g := e.srv.Reports(e.ctx); g.Tries != 2 {
		t.Fatalf("sent twice: %+v", g)
	}
	if p := (ReportSettings{Mode: "weekly", Day: 1, Hour: 7}).period(dec(14, 6, 59)); p != "" {
		t.Fatalf("before its hour: %s", p)
	}
}

// The saved password does not go to another mail server.
func TestMailPasswordNewServer(t *testing.T) {
	e := newRestartEnv(t)
	if err := e.st.UseSecretKey([]byte(strings.Repeat("k", 32))); err != nil {
		t.Fatal(err)
	}
	m := EmailSettings{Host: "mail.example", Port: 587, Security: "starttls", Username: "u", Password: "secret", From: "a@b.example"}
	if err := e.srv.SaveEmail(e.ctx, m); err != nil {
		t.Fatal(err)
	}
	m.Password, m.From = "", "c@b.example"
	if err := e.srv.SaveEmail(e.ctx, m); err != nil || e.srv.Email(e.ctx).Password != "secret" {
		t.Fatalf("same server: %v", err)
	}
	m.Host = "evil.example"
	if err := e.srv.SaveEmail(e.ctx, m); err == nil {
		t.Fatal("the password would go to another server")
	}
	// Not in two steps either: without a user name first.
	m.Username = ""
	if err := e.srv.SaveEmail(e.ctx, m); err != nil || e.srv.Email(e.ctx).Password != "" {
		t.Fatalf("the password stays with another server: %v", err)
	}
	// An empty server switches the emails off.
	m.Host, m.Username, m.Password = "mail.example", "u", "secret"
	_ = e.srv.SaveEmail(e.ctx, m)
	m.Host, m.Password = "", ""
	if err := e.srv.SaveEmail(e.ctx, m); err != nil {
		t.Fatalf("emails cannot be switched off: %v", err)
	}
}

// An event log that cannot be read keeps the last count and so its alert.
func TestEventAlertStaysOnReadError(t *testing.T) {
	s := []store.MonitorResult{{Kind: AlertEvent, Key: "Disk", Count: 7}}
	got := keepCounts([]proto.EventCount{{Key: "Disk", Error: "denied"}, {Key: "New", Error: "denied"}, {Key: "Ok", Count: 2}}, s)
	if got[0].Count != 7 || got[1].Count != 0 || got[2].Count != 2 {
		t.Fatalf("%+v", got)
	}
}

func TestBackupNames(t *testing.T) {
	for n, want := range map[string]string{
		"rmmzit-backup-20261204-101010.rzb":          "20261204-101010",
		"rmmzit-backup-1a2b3c4d-20261204-101010.rzb": "20261204-101010",
		"controlzit-backup-20261204-101010.czb":      "20261204-101010",
		"other.rzb":                                  "",
	} {
		if got := backupStamp(n); got != want {
			t.Errorf("%s: %q", n, got)
		}
	}
}

// A forced restart that never ran (another task held the device until the
// window ended) does not count.
func TestExpiredRestartDoesNotCount(t *testing.T) {
	e := newRestartEnv(t)
	d := e.device("x")
	e.at(dec(14, 10, 0))
	e.at(dec(15, 10, 30)) // over the deadline: queued
	reqs, _ := e.st.RestartRequests(e.ctx)
	id := strconv.FormatInt(d.ID, 10)
	count := func() int {
		n, err := e.srv.forcedRestarts(e.ctx, id, reqs[d.ID])
		if err != nil {
			t.Fatal(err)
		}
		return n
	}
	if e.restarts(d) != 1 || count() != 1 {
		t.Fatalf("%d queued, %d counted", e.restarts(d), count())
	}
	if _, err := e.st.Pool().Exec(e.ctx, `UPDATE device_tasks SET expires_at=$1`, e.now); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ExpireTasks(e.ctx, false); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != 0 {
		t.Fatalf("a restart that never ran counts: %d", n)
	}
	e.at(dec(16, 10, 30))
	if e.restarts(d) != 2 || count() != 1 {
		t.Fatalf("next day: %d queued, %d counted", e.restarts(d), count())
	}
	if err := e.st.ExpireTasks(e.ctx, false); err != nil { // nothing expired now
		t.Fatal(err)
	}
	if n := count(); n != 1 {
		t.Fatalf("a waiting restart lost its mark: %d", n)
	}
}

// Scripts of an automation do not run on a device that left the policy.
func TestPolicyJobOfMovedDevice(t *testing.T) {
	e := newRestartEnv(t)
	d := e.device("j")
	still := func(by, shell string, scheduled bool) bool {
		ok, err := e.srv.policyJobStill(e.ctx, store.JobRun{DeviceID: d.ID, CreatedBy: by, Shell: shell, Scheduled: scheduled})
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !still("ana", "powershell", false) || still("policy Restarts", "powershell", false) || still("policy Restarts", "package", false) {
		t.Fatal("before")
	}
	p, _ := e.st.Policy(e.ctx, e.pid)
	p.Settings = []byte(`{"automations":{"runs":[{"script_id":1,"days":[1],"minute":60}]}}`)
	if err := e.st.SavePolicy(e.ctx, p); err != nil {
		t.Fatal(err)
	}
	if !still("policy Restarts", "powershell", false) || still("policy Old", "powershell", false) {
		t.Fatal("with an automation")
	}
}

// The stored details cannot be read: findings keep their severity.
func TestVulnDetailsUnreadable(t *testing.T) {
	e := newRestartEnv(t)
	d := e.device("l")
	if err := e.st.SaveInventory(e.ctx, d.ID, &proto.Inventory{OS: proto.OSInfo{Name: "Debian GNU/Linux", Version: "12"}, Software: []proto.Software{{Name: "bash", Version: "1"}}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ReplaceDeviceVulns(e.ctx, d.ID, []store.DeviceVuln{{ID: "B1", Product: "bash", Version: "1", Severity: "critical", Score: 9.8, Source: "osv"}}, true); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SaveVulnSource(e.ctx, osvKey(osvQuery{"Debian:12", "bash", "1"}), []string{"B1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.Pool().Exec(e.ctx, `ALTER TABLE vuln_details RENAME TO x_details`); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.scanVulns(e.ctx); err == nil {
		t.Fatal("no problem reported")
	}
	if vs, _ := e.st.DeviceVulns(e.ctx, d.ID); len(vs) != 1 || vs[0].Severity != "critical" {
		t.Fatalf("%+v", vs)
	}
}
