package web_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/web"
)

// A restored console says so on every page and answers the API only after an
// administrator confirmed it.
func TestRestoredConsoleNotice(t *testing.T) {
	e := newEnv(t)
	admin, sec := e.setupAdmin("192.168.1.10")
	d := e.device(t, "PC-R", "Microsoft Windows 11 Pro")
	tech := e.signedInFor(t, admin, "tech", d.CustomerID, "192.168.1.51")
	r := e.newToken(admin, sec, "name", "x", "role", "readonly", "days", "30")
	tok := tokenRE.FindString(r.body)
	if tok == "" {
		t.Fatalf("no token: %d", r.code)
	}
	if r := admin.api("GET", "/api/v1/devices", tok, ""); r.code != http.StatusOK {
		t.Fatalf("api: %d", r.code)
	}
	if err := e.st.SetSetting(context.Background(), store.SettingRestored, map[string]any{"held_since": e.clock()}); err != nil {
		t.Fatal(err)
	}
	web.ForgetRestoredForTest(e.srv)
	const text, button = "This console was restored from a backup.", `action="/settings/restored"`
	if b := admin.get("/devices").body; !strings.Contains(b, text) || !strings.Contains(b, button) {
		t.Fatal("no notice for the administrator")
	}
	if b := tech.get("/devices").body; !strings.Contains(b, text) || strings.Contains(b, button) {
		t.Fatal("notice of a technician")
	}
	if r := tech.post("/settings/restored"); r.code != http.StatusForbidden {
		t.Fatalf("a technician confirmed: %d", r.code)
	}
	if r := admin.api("GET", "/api/v1/devices", tok, ""); r.code != http.StatusServiceUnavailable {
		t.Fatalf("api of a restored console: %d", r.code)
	}
	if r := admin.post("/settings/restored"); r.code != http.StatusSeeOther {
		t.Fatalf("confirm: %d", r.code)
	}
	if strings.Contains(admin.get("/devices").body, text) || !e.audited(t, "restore.confirm") {
		t.Fatal("the notice stays, or nothing audited")
	}
	if r := admin.api("GET", "/api/v1/devices", tok, ""); r.code != http.StatusOK {
		t.Fatalf("api after the confirmation: %d", r.code)
	}
}

// More open alerts than one page shows are counted, not hidden; job counts
// hold only the devices the user sees.
func TestCountsOfAlertsAndJobs(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	d := e.device(t, "PC-MANY", "Microsoft Windows 11 Pro")
	var conds []store.Condition
	for i := range 1100 {
		conds = append(conds, store.Condition{DeviceID: d.ID, Kind: "service", Key: fmt.Sprint("svc", i), Severity: "warning", Message: "x"})
	}
	if _, _, err := e.st.SyncAlerts(ctx, conds, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	if by, n, err := e.st.CountAlerts(ctx, &store.User{Role: store.RoleAdmin}, store.AlertFilter{Open: true}); err != nil || n != 1100 || by[d.ID] != 1100 {
		t.Fatal(by, n, err)
	}
	if by, n, err := e.st.CountAlerts(ctx, &store.User{ID: 999, Role: store.RoleTechnician}, store.AlertFilter{Open: true}); err != nil || n != 0 || len(by) != 0 {
		t.Fatal(by, n, err)
	}
	if b := admin.get("/alerts").body; !strings.Contains(b, "The first 1000 of 1100 alerts are shown") {
		t.Fatal("hidden alerts are not mentioned")
	}

	other, _ := e.st.CreateCustomer(ctx, "Other", "")
	far := e.deviceIn(t, other, "PC-FAR")
	tech := e.signedInFor(t, admin, "jobtech", d.CustomerID, "192.168.1.51")
	j := &store.ScriptJob{Name: "both", Shell: "powershell", Body: "x", Timeout: 60, CreatedBy: "jobtech", ExpiresAt: e.clock().Add(time.Hour)}
	if err := e.st.CreateJob(ctx, j, []int64{d.ID, far.ID}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.FinishJobRun(ctx, j.ID, far.ID, "failed", nil); err != nil {
		t.Fatal(err)
	}
	if b := tech.get("/jobs/" + itoa(j.ID)).body; !strings.Contains(b, "<b>1 / 0</b>") || !strings.Contains(b, "<b>0</b><span>failed</span>") {
		t.Fatal("job page counts a device the user cannot see")
	}
	users, _ := e.st.Users(ctx)
	for _, u := range users {
		list, err := e.st.Jobs(ctx, u, "jobtech", 0, 10)
		want := map[string]int{"jobtech": 1, "admin": 2}[u.Username]
		if err != nil || len(list) != 1 || list[0].Total != want {
			t.Fatalf("%s: %+v %v", u.Username, list, err)
		}
	}
}

// The policy form refuses times it cannot read, and says when the policy
// waits for a window it does not have.
func TestPolicyFormTimes(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	x := &store.LibScript{Name: "s", Shell: "powershell", Body: "hostname", Timeout: 60}
	if err := e.st.SaveLibScript(context.Background(), x); err != nil {
		t.Fatal(err)
	}
	auto := func(at string) resp {
		return admin.post("/policies/new", "name", "A"+at, "automations_set", "1", "auto_key", "k", "auto_script", itoa(x.ID), "auto_time", at, "auto_day", "k:1")
	}
	if r := auto(""); r.code != http.StatusBadRequest || !strings.Contains(r.body, "Enter the time of each automation.") {
		t.Fatalf("empty time: %d", r.code)
	}
	if r := auto("02:30"); r.code != http.StatusSeeOther {
		t.Fatalf("good time: %d", r.code)
	}
	win := func(at string) resp {
		return admin.post("/policies/new", "name", "W"+at, "maint_set", "1", "maint_key", "k", "maint_time", at, "maint_hours", "2", "maint_day", "k:1")
	}
	if r := win("x"); r.code != http.StatusBadRequest || !strings.Contains(r.body, "Enter the start time of each maintenance window.") {
		t.Fatalf("bad window: %d", r.code)
	}
	if r := win("22:00"); r.code != http.StatusSeeOther {
		t.Fatalf("good window: %d", r.code)
	}
	r := admin.post("/policies/new", "name", "No window", "updates_set", "1", "mode", "all", "restart_mode", "never", "when", "window")
	if b := admin.get(r.loc).body; !strings.Contains(b, "has none itself") {
		t.Fatalf("no warning about the missing window: %d %s", r.code, r.loc)
	}
}
