package web_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// What the reviews of 0.28 found: Chocolatey upgrades wait on a domain
// controller, work queued before a computer became one waits too, a token
// has a limited number of waiting tasks, and what waits ends with its token
// or with the rights of the approver.
func TestApprovalGaps(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	d := e.device(t, "SRV-1", "Microsoft Windows Server 2022")
	id := itoa(d.ID)
	otto := e.signedIn(t, admin, "otto", "admin", "192.168.1.12")
	_ = otto
	u, _ := e.st.UserByName(ctx, "otto")
	token, tok, err := e.st.CreateAPIToken(ctx, u, "tool", store.RoleTechnician, 30)
	if err != nil {
		t.Fatal(err)
	}
	ask := func(tk, body string) (int, apiTask) {
		w := e.raw("POST", "/api/v1/devices/"+id+"/tasks", "10.1.1.1", tk, body, nil)
		var x apiTask
		_ = json.Unmarshal(w.Body.Bytes(), &x)
		return w.Code, x
	}
	setDC := func(dc *bool) {
		if err := e.st.AgentSeen(ctx, d.ID, &proto.Hello{OS: "Microsoft Windows Server 2022", DomainController: dc}, "10.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	yes, no := true, false
	const script = `{"kind":"script","shell":"powershell","script":"x"}`
	// Nothing is known about a server: it counts as a domain controller.
	if _, x := ask(token, script); x.Status != "pending_approval" {
		t.Fatalf("unknown server: %+v", x)
	}
	setDC(&no)
	_, early := ask(token, script)
	if early.Status != "queued" {
		t.Fatalf("ordinary server: %+v", early)
	}
	setDC(&yes)
	if err := e.st.SetSetting(ctx, "software", map[string]any{"chocolatey": true}); err != nil {
		t.Fatal(err)
	}
	if _, x := ask(token, `{"kind":"choco","action":"upgrade","id":"firefox"}`); x.Status != "pending_approval" {
		t.Fatalf("choco upgrade installs what is missing: %+v", x)
	}
	// The early script was queued before the promotion.
	list, err := e.st.ClaimTasks(ctx, []int64{d.ID})
	if err != nil || len(list) != 1 || list[0].ID != early.ID {
		t.Fatalf("claim: %+v %v", list, err)
	}
	e.srv.RunTaskForTest(&list[0])
	if x, _ := e.st.Task(ctx, early.ID); x.Status != store.StatusPending {
		t.Fatalf("ran without an approval: %s", x.Status)
	}
	code := 0
	for range 60 {
		code, _ = ask(token, script)
	}
	if code != 429 {
		t.Fatalf("no limit of waiting tasks: %d", code)
	}
	if n, _ := e.st.PendingTaskCount(ctx); n != 50 {
		t.Fatalf("%d wait", n)
	}
	if err := e.st.DeleteAPIToken(ctx, u.ID, tok.ID); err != nil {
		t.Fatal(err)
	}
	if n, _ := e.st.PendingTaskCount(ctx); n != 0 {
		t.Fatalf("%d of a deleted token wait", n)
	}
	e.srv.DispatchTasks(ctx)
	if x, _ := e.st.Task(ctx, early.ID); x.Status != "expired" {
		t.Fatalf("%s", x.Status)
	}

	// Demotion ends a FullZit connection for good.
	_, read, _, _, err := e.st.Connect(ctx, store.ConnectionGrant{Origin: fzOrigin, TokenName: "FullZit", Approver: u.ID, Actions: true})
	if err != nil {
		t.Fatal(err)
	}
	for _, role := range []string{store.RoleTechnician, store.RoleAdmin} {
		if err := e.st.UpdateUser(ctx, u.ID, "", role, true, false, nil); err != nil {
			t.Fatal(err)
		}
	}
	if w := e.raw("GET", "/api/v1/devices", "10.1.1.1", read, "", nil); w.Code != 401 {
		t.Fatalf("the connection came back: %d", w.Code)
	}
}

// Text cut in the middle of a character must not leave a task running.
func TestTaskResultText(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	d := e.device(t, "PC-1", "Microsoft Windows 11 Pro")
	x := &store.DeviceTask{DeviceID: d.ID, Kind: "patch.scan", Title: "x", CreatedBy: "system", ExpiresAt: e.clock().Add(time.Hour)}
	if err := e.st.AddTask(ctx, x); err != nil {
		t.Fatal(err)
	}
	if l, err := e.st.ClaimTasks(ctx, []int64{d.ID}); err != nil || len(l) != 1 {
		t.Fatal(l, err)
	}
	bad := strings.Repeat("č", 10)[:15]
	if err := e.st.FinishTask(ctx, x.ID, "done", "%s", []string{bad, "a\x00b"}, ""); err != nil {
		t.Fatal(err)
	}
	if y, _ := e.st.Task(ctx, x.ID); y.Status != "done" {
		t.Fatal(y.Status)
	}
}

// An alert that became worse is sent again by its own time, not by the time
// it opened.
func TestEscalatedAlertMailTime(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	d := e.device(t, "PC-1", "Microsoft Windows 11 Pro")
	c := store.Condition{DeviceID: d.ID, Kind: "scriptcheck", Key: "log", Severity: "warning", Message: "w", Escalates: true}
	sync := func() []store.Alert {
		t.Helper()
		opened, _, err := e.st.SyncAlerts(ctx, []store.Condition{c}, nil, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		return opened
	}
	first := sync()
	if len(first) != 1 {
		t.Fatal("not opened")
	}
	_ = e.st.MarkNotified(ctx, []int64{first[0].ID})
	e.advance(90 * time.Minute)
	c.Severity, c.Message = "critical", "c"
	if o := sync(); len(o) != 1 || o[0].ID != first[0].ID || o[0].Severity != "critical" {
		t.Fatalf("%+v", o)
	}
	now := e.clock()
	if n, _ := e.st.GiveUpAlertMail(ctx, now.Add(-24*time.Hour), now.Add(-time.Hour)); n != 0 {
		t.Fatal("given up at once")
	}
	if l, _ := e.st.UnnotifiedAlerts(ctx, now.Add(-time.Hour), now.Add(-3*time.Minute)); len(l) != 0 {
		t.Fatal("sent twice")
	}
	if l, _ := e.st.UnnotifiedAlerts(ctx, now.Add(-time.Hour), now); len(l) != 1 {
		t.Fatal("never sent again")
	}
	if o := sync(); len(o) != 0 {
		t.Fatal("still critical: nothing new")
	}
}
