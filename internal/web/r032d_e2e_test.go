package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/rmmzit/internal/agent"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// A new domain account over a FullZit connection: its own right, always an
// approval that shows what is made, no administrative groups, a limit, and a
// password that stays here.
func TestADCreateFullZit(t *testing.T) {
	e := newEnv(t)
	e.useRealClock()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	e.srv.CommandKey = key
	ad := &fakeAD{enabled: true}
	oldAD := agent.SetHandler(proto.KindAD, ad.handle)
	defer func() { agent.SetHandler(proto.KindAD, oldAD) }()
	d, stop := startAgent(t, e)
	defer stop()
	admin0, _ := e.setupAdmin("192.168.1.10")
	reader := e.signedIn(t, admin0, "rita", "readonly", "192.168.1.14")
	ctx := context.Background()
	bu, err := e.st.CreateUser(ctx, store.NewUser{Username: "boss", Password: "boss password 1", Role: store.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	admin := e.directoryClient(t, bu, "192.168.1.13")
	const fz = "10.9.8.7"
	id, page := itoa(d.ID), "/devices/"+itoa(d.ID)+"/ad"
	u, _ := e.st.UserByName(ctx, "admin")
	connect := func(manage, create bool) (string, string) {
		t.Helper()
		_, read, action, _, err := e.st.Connect(ctx, store.ConnectionGrant{Origin: fzOrigin, TokenName: "FullZit fz", Approver: u.ID, Actions: true, ManageAD: manage, CreateAD: create})
		if err != nil {
			t.Fatal(err)
		}
		return read, action
	}
	agentIs := func(v string) {
		t.Helper()
		dc := true
		if err := e.st.AgentSeen(ctx, d.ID, &proto.Hello{OS: "Windows Server 2022", AgentVersion: v, DomainController: &dc}, "10.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	agentIs("0.31.0")
	if err := e.st.SetADEnabled(ctx, d.ID, true); err != nil {
		t.Fatal(err)
	}
	post := func(tok, body string) (int, int64, string) {
		t.Helper()
		w := e.raw("POST", "/api/v1/devices/"+id+"/tasks", fz, tok, body, nil)
		var x struct {
			ID int64 `json:"id"`
		}
		_ = json.Unmarshal(w.Body.Bytes(), &x)
		return w.Code, x.ID, w.Body.String()
	}
	body := func(sam, more string) string {
		return `{"kind":"ad.user.create","sam_account_name":"` + sam + `","upn":"` + sam + `@bz.lab","given_name":"Mia","surname":"Nova","mail":"mia@example.com","ou":"OU=Sales,DC=bz,DC=lab"` + more + `,"note":"new employee"}`
	}
	from := `,"groups_from":"` + adGUID + `"`

	// The right to manage accounts is not the right to make them.
	_, action := connect(true, false)
	if n, _, b := post(action, body("mia", "")); n != 403 {
		t.Fatalf("without the right: %d %s", n, b)
	}
	read, action := connect(false, true)
	if n, _, _ := post(action, `{"kind":"ad.user.disable","guid":"`+adGUID+`"}`); n != 403 {
		t.Fatalf("disable with the right to create only: %d", n)
	}
	if w := e.raw("GET", "/api/v1/devices/"+id+"/ad/users?q=ana", fz, action, "", nil); w.Code != 200 {
		t.Fatalf("find the account to copy: %d", w.Code)
	}
	// Agents before 0.32 cannot say which groups are ordinary.
	if n, _, b := post(action, body("mia", from)); n != 409 || !strings.Contains(b, "0.32") {
		t.Fatalf("old agent: %d %s", n, b)
	}
	if n, _, b := post(action, body("ana", "")); n != 422 || !strings.Contains(b, "exists already") {
		t.Fatalf("old agent, taken name: %d %s", n, b)
	}
	agentIs("0.32.0")
	for what, b := range map[string]string{
		"groups of an administrator": body("mia", `,"groups_from":"`+adAdmin+`"`),
		"unit":                       strings.Replace(body("mia", ""), "OU=Sales", "OU=Domain Controllers", 1),
	} {
		if n, _, a := post(action, b); n != 422 {
			t.Errorf("%s: %d %s", what, n, a)
		}
	}
	if n, _, _ := post(action, `{"kind":"power","action":"restart","groups_from":"`+adGUID+`"}`); n != 400 {
		t.Errorf("groups_from of another kind: %d", n)
	}

	n, tid, b := post(action, body("mia", from))
	if n != 202 || !strings.Contains(b, `"status": "pending_approval"`) || !strings.Contains(b, "left_out_groups") || !strings.Contains(b, "Server Operators") {
		t.Fatalf("create: %d %s", n, b)
	}
	e.srv.DispatchTasks(ctx)
	time.Sleep(200 * time.Millisecond)
	if ad.count(proto.ADCreate) != 0 {
		t.Fatal("made without an approval")
	}
	p := admin.get("/approvals").body
	for _, want := range []string{"Mia Nova", "mia@bz.lab", "mia@example.com", "OU=Sales,DC=bz,DC=lab", "Sales, VPN", "ana (Ana Anić)", "Server Operators (administrative group)", "new employee"} {
		if !strings.Contains(p, want) {
			t.Errorf("the approval does not show %q", want)
		}
	}
	admin.post("/approvals/"+itoa(tid), "answer", "approve", "confirm", "boss password 1")
	waitFor(t, "the account", func() bool { x, _ := e.st.Task(ctx, tid); return x.Status == "done" })
	ad.mu.Lock()
	q := ad.last
	ad.mu.Unlock()
	if q.Action != proto.ADCreate || q.SAM != "mia" || q.GUID != "" || !slices.Equal(q.Groups, []string{"Sales", "VPN"}) {
		t.Fatalf("made: %+v", q)
	}
	own := e.raw("GET", "/api/v1/tasks/"+itoa(tid), fz, action, "", nil).Body.String()
	if strings.Contains(own, adSecret) || !strings.Contains(own, "Server Operators") {
		t.Fatalf("answer: %s", own)
	}
	if strings.Contains(admin.get("/audit").body, adSecret) {
		t.Fatal("the password is in the audit log")
	}
	if b := admin.post(page+"/password/"+itoa(tid), "password", "boss password 1").body; !strings.Contains(b, adSecret) {
		t.Fatal("the password is not shown to an administrator")
	}

	// Who may only read sees that something happened, not to whom.
	for what, s := range map[string]string{
		"API":  e.raw("GET", "/api/v1/tasks/"+itoa(tid), fz, read, "", nil).Body.String(),
		"list": e.raw("GET", "/api/v1/devices/"+id+"/tasks", fz, read, "", nil).Body.String(),
		"page": reader.get("/devices/" + id + "/activity").body,
	} {
		if !strings.Contains(s, "Create a domain account") || strings.Contains(s, "mia") || strings.Contains(s, "Server Operators") || strings.Contains(s, "new employee") {
			t.Errorf("read-only, %s: %s", what, s)
		}
	}
	if !strings.Contains(admin.get("/devices/"+id+"/activity").body, "Create the domain account mia") {
		t.Error("the title is gone for administrators too")
	}

	// The right is taken away after the approval: nothing is made.
	_, tid, _ = post(action, body("mia2", ""))
	if ok, err := e.st.ApproveTask(ctx, tid, "boss", time.Hour); err != nil || !ok {
		t.Fatal(ok, err)
	}
	connect(true, false)
	e.srv.DispatchTasks(ctx)
	waitFor(t, "the refusal", func() bool { x, _ := e.st.Task(ctx, tid); return x.Status == "failed" })
	if ad.count(proto.ADCreate) != 1 {
		t.Fatal("made without the right")
	}

	// At most ten an hour in a domain, whichever token asks.
	_, action = connect(true, true)
	token, _, err := e.st.CreateAPIToken(ctx, u, "tool", store.RoleTechnician, 30)
	if err != nil {
		t.Fatal(err)
	}
	made := 2
	for i := range 12 {
		tok := action
		if i%2 == 0 {
			tok = token
		}
		n, _, b := post(tok, body(fmt.Sprintf("new%d", i), ""))
		if n == 202 && strings.Contains(b, "pending_approval") {
			made++
		} else if n != 429 {
			t.Fatalf("%d %s", n, b)
		}
	}
	if made != 10 {
		t.Fatalf("%d accounts within an hour", made)
	}
}

// What takes a domain controller off the network waits for an administrator.
func TestDCApprovals(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	d := e.device(t, "DC1", "Microsoft Windows Server 2022")
	tok := storeToken(t, e, "admin", "tool", "technician")
	is := func(dc bool) {
		if err := e.st.AgentSeen(ctx, d.ID, &proto.Hello{OS: "Microsoft Windows Server 2022", AgentVersion: "0.32.0", DomainController: &dc}, "10.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		body string
		wait bool
	}{
		{`{"kind":"power","action":"shutdown"}`, true},
		{`{"kind":"power","action":"restart","delay":60}`, true},
		{`{"kind":"power","action":"cancel"}`, false},
		{`{"kind":"isolate"}`, true},
		{`{"kind":"service","action":"stop","name":"NTDS"}`, true},
		{`{"kind":"service","action":"start","name":"NTDS"}`, false},
		{`{"kind":"patch.scan"}`, false},
	} {
		for _, dc := range []bool{true, false} {
			is(dc)
			w := apiCallH(e, tok, "POST", "/api/v1/devices/"+itoa(d.ID)+"/tasks", c.body)
			if got := strings.Contains(w.Body.String(), `"pending_approval"`); w.Code != 202 || got != (c.wait && dc) {
				t.Errorf("%s, domain controller %v: %d %s", c.body, dc, w.Code, w.Body)
			}
		}
	}
}

// What a device did for its former customer is for administrators.
func TestMovedDeviceHistory(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	d := e.device(t, "moved-host", "Microsoft Windows 11 Pro")
	lab := d.CustomerID
	other, _ := e.st.CreateCustomer(ctx, "Other Ltd", "")
	site, _ := e.st.CreateSite(ctx, other, "HQ", "", "")
	oldSite2, _ := e.st.CreateSite(ctx, lab, "Second", "", "")
	techB := e.signedInFor(t, admin, "techb", other, "192.168.1.12")
	techA := e.signedInFor(t, admin, "techa", lab, "192.168.1.11")
	tokB := storeToken(t, e, "techb", "tool", "technician")
	id := itoa(d.ID)
	add := func(mark string) *store.ScriptRun {
		t.Helper()
		run := &store.ScriptRun{DeviceID: d.ID, Username: "admin", Shell: "powershell", Script: "echo " + mark, StartedAt: e.clock(), Output: mark + " output"}
		if err := e.st.AddScriptRun(ctx, run); err != nil {
			t.Fatal(err)
		}
		x := &store.DeviceTask{DeviceID: d.ID, Kind: "script", Title: mark + " task", CreatedBy: "admin", ExpiresAt: e.clock().Add(time.Hour)}
		if err := e.st.AddTask(ctx, x); err != nil {
			t.Fatal(err)
		}
		if _, err := e.st.Pool().Exec(ctx, `UPDATE device_tasks SET status='failed' WHERE id=$1`, x.ID); err != nil {
			t.Fatal(err)
		}
		e.advance(time.Minute)
		return run
	}
	before := add("OLDSECRET")
	// Inside the customer nothing changes.
	if _, err := e.st.MoveDevice(ctx, d.ID, oldSite2); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(techA.get("/devices/"+id+"/scripts").body, "OLDSECRET") {
		t.Fatal("hidden after a move inside the customer")
	}
	if _, _, err := e.st.SyncAlerts(ctx, []store.Condition{{DeviceID: d.ID, Kind: "script", Key: "x", Severity: "warning", Message: "OLDSECRET alert"}, {DeviceID: d.ID, Kind: "scriptcheck", Key: "y", Severity: "warning", Message: "OLDSECRET check"}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Minute)
	if _, err := e.st.MoveDevice(ctx, d.ID, site); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Minute)
	after := add("NEWRUN")
	pages := []string{"/devices/" + id + "/scripts", "/devices/" + id + "/scripts?from=" + itoa(before.ID), "/devices/" + id + "/scripts/" + itoa(before.ID), "/devices/" + id + "/activity", "/alerts?all=1", "/devices/" + id}
	for _, p := range pages {
		if strings.Contains(techB.get(p).body, "OLDSECRET") {
			t.Errorf("the new customer's technician reads it on %s", p)
		}
	}
	for _, p := range pages[:5] {
		if !strings.Contains(admin.get(p).body, "OLDSECRET") {
			t.Errorf("an administrator does not read it on %s", p)
		}
	}
	if b := techB.get(pages[0]).body; !strings.Contains(b, "NEWRUN") {
		t.Error("the new runs are missing")
	}
	if w := apiCallH(e, tokB, "GET", "/api/v1/script-runs/"+itoa(before.ID), ""); w.Code != 404 {
		t.Errorf("API, old run: %d", w.Code)
	}
	if w := apiCallH(e, tokB, "GET", "/api/v1/script-runs/"+itoa(after.ID), ""); w.Code != 200 {
		t.Errorf("API, new run: %d", w.Code)
	}
	if b := apiCallH(e, tokB, "GET", "/api/v1/devices/"+id+"/tasks", "").Body.String(); strings.Contains(b, "OLDSECRET") || !strings.Contains(b, "NEWRUN") {
		t.Errorf("API, tasks: %s", b)
	}
}

// adminMeanwhile changes a policy between the read of it and its save.
// Background work of the server makes queries too, so run is atomic.
type adminMeanwhile struct{ run atomic.Pointer[func()] }

type sqlKey struct{}

func (*adminMeanwhile) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, sqlKey{}, d.SQL)
}

func (a *adminMeanwhile) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryEndData) {
	q, _ := ctx.Value(sqlKey{}).(string)
	if strings.Contains(q, "FROM policies") && !strings.Contains(q, "UPDATE") {
		if f := a.run.Swap(nil); f != nil {
			(*f)()
		}
	}
}

// The parts of a policy that belong to administrators are those of the
// moment a technician saves it.
func TestPolicySaveKeepsAdminParts(t *testing.T) {
	tr := &adminMeanwhile{}
	store.Tracer = tr
	defer func() { store.Tracer = nil }()
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	d := e.device(t, "pc", "Microsoft Windows 11 Pro")
	tech := e.signedInFor(t, admin, "tina", d.CustomerID, "192.168.1.11")
	r := admin.post("/policies/new", "name", "Mine", "customer", itoa(d.CustomerID))
	exec := func(sql string) {
		if _, err := e.st.Pool().Exec(ctx, sql); err != nil {
			t.Error(err)
		}
	}
	run := func() {
		exec(`UPDATE policies SET settings = settings || '{"bitlocker":{"require":true}}' WHERE name='Mine'`)
	}
	tr.run.Store(&run)
	if r := tech.post(r.loc, "name", "Mine", "description", "changed"); r.code != 303 {
		t.Fatalf("save: %d", r.code)
	}
	var raw, desc string
	if err := e.st.Pool().QueryRow(ctx, `SELECT settings::text, description FROM policies WHERE name='Mine'`).Scan(&raw, &desc); err != nil {
		t.Fatal(err)
	}
	if tr.run.Load() != nil || desc != "changed" || !strings.Contains(raw, `"require": true`) {
		t.Fatalf("lost: %s %s", desc, raw)
	}
}
