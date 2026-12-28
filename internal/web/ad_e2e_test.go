package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/agent"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

const (
	adGUID   = "0f8fad5b-d9cb-469f-a165-70867728950e"
	adAdmin  = "1f8fad5b-d9cb-469f-a165-70867728950e"
	adSecret = "Fr!stPassw0rd-for-Ana"
)

// fakeAD is a domain with an ordinary and an administrative account.
type fakeAD struct {
	mu      sync.Mutex
	calls   []string
	enabled bool
	last    proto.ADRequest
}

func (f *fakeAD) handle(_ context.Context, raw json.RawMessage) (any, error) {
	var q proto.ADRequest
	if err := json.Unmarshal(raw, &q); err != nil {
		return nil, err
	}
	if err := q.Valid(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, q.Action)
	f.last = q
	ana := &proto.ADUser{GUID: adGUID, SAM: "ana", DisplayName: "Ana Anić", Enabled: f.enabled, OU: "OU=Sales,DC=bz,DC=lab", Groups: []string{"Sales", "VPN"}}
	root := &proto.ADUser{GUID: adAdmin, SAM: "root", Enabled: true, Privileged: true}
	switch q.Action {
	case proto.ADCheck:
		if q.OU != "OU=Sales,DC=bz,DC=lab" {
			return nil, errors.New("the organizational unit was not found or cannot be used")
		}
		res := proto.ADResult{Domain: "DC=bz,DC=lab"}
		if q.GUID != "" {
			res.Groups = []proto.ADGroup{{Name: "Sales"}, {Name: "VPN"}, {Name: "Server Operators", Why: "administrative group"}}
		}
		return res, nil
	case proto.ADFind:
		if q.Query == "ana" {
			return proto.ADResult{Domain: "DC=bz,DC=lab", Users: []proto.ADUser{*ana, *root}}, nil
		}
		return proto.ADResult{}, nil
	case proto.ADOUs:
		return proto.ADResult{OUs: []proto.ADOU{{Name: "Sales", DN: "OU=Sales,DC=bz,DC=lab"}}}, nil
	case proto.ADGet:
		if q.GUID == adAdmin {
			return proto.ADResult{User: root}, nil
		}
		return proto.ADResult{User: ana}, nil
	}
	if q.GUID == adAdmin {
		return nil, errors.New("the agent refuses by itself too")
	}
	switch q.Action {
	case proto.ADDisable:
		already := !f.enabled
		f.enabled, ana.Enabled = false, false
		return proto.ADResult{User: ana, Already: already}, nil
	case proto.ADReset, proto.ADCreate:
		return proto.ADResult{User: ana, Password: adSecret}, nil
	case proto.ADRemoveGroups:
		ana.Groups = nil
		return proto.ADResult{User: ana, Removed: []string{"Sales", "VPN"}}, nil
	}
	return proto.ADResult{User: ana}, nil
}

func (f *fakeAD) count(action string) (n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.calls {
		if c == action {
			n++
		}
	}
	return n
}

type apiTask struct {
	ID         int64  `json:"id"`
	Status     string `json:"status"`
	ApprovalID *int64 `json:"approval_id"`
	ApprovedBy string `json:"approved_by"`
	Title      string `json:"title"`
	Note       string `json:"note"`
	Data       struct {
		Already bool     `json:"already"`
		Removed []string `json:"removed_groups"`
	} `json:"data"`
}

func TestActiveDirectory(t *testing.T) {
	e := newEnv(t)
	e.useRealClock()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	e.srv.CommandKey = key
	ad := &fakeAD{enabled: true}
	oldAD := agent.SetHandler(proto.KindAD, ad.handle)
	defer func() { agent.SetHandler(proto.KindAD, oldAD) }()
	ran := make(chan string, 10)
	oldRun := agent.SetHandler(proto.KindScriptRun, func(_ context.Context, raw json.RawMessage) (any, error) {
		var q proto.ScriptRun
		_ = json.Unmarshal(raw, &q)
		ran <- q.Script
		return proto.ScriptResult{Output: "ok"}, nil
	})
	defer func() { agent.SetHandler(proto.KindScriptRun, oldRun) }()
	d, stop := startAgent(t, e)
	defer stop()
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	id := itoa(d.ID)
	page := "/devices/" + id + "/ad"
	const fz = "10.9.8.7"
	u, _ := e.st.UserByName(ctx, "admin")
	_, _, action, _, err := e.st.Connect(ctx, store.ConnectionGrant{Origin: fzOrigin, TokenName: "FullZit fz", Approver: u.ID, Actions: true, ManageAD: true})
	if err != nil {
		t.Fatal(err)
	}
	token, _, err := e.st.CreateAPIToken(ctx, u, "tool", store.RoleTechnician, 30)
	if err != nil {
		t.Fatal(err)
	}
	post := func(tok, body string) (int, apiTask, string) {
		t.Helper()
		w := e.raw("POST", "/api/v1/devices/"+id+"/tasks", fz, tok, body, nil)
		var x apiTask
		_ = json.Unmarshal(w.Body.Bytes(), &x)
		return w.Code, x, w.Body.String()
	}
	get := func(tok string, tid int64) apiTask {
		w := e.raw("GET", "/api/v1/tasks/"+itoa(tid), fz, tok, "", nil)
		var x apiTask
		_ = json.Unmarshal(w.Body.Bytes(), &x)
		return x
	}

	// Not a domain controller: no page, no tasks; scripts run at once.
	setDC := func(dc bool) {
		if err := e.st.AgentSeen(ctx, d.ID, &proto.Hello{OS: "Windows Server 2022", AgentVersion: "0.28.0", DomainController: &dc}, "10.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	setDC(false)
	if r := admin.get(page); r.code != http.StatusNotFound {
		t.Fatalf("page of an ordinary computer: %d", r.code)
	}
	if n, _, b := post(token, `{"kind":"ad.user.disable","guid":"`+adGUID+`"}`); n != http.StatusConflict {
		t.Fatalf("not a DC: %d %s", n, b)
	}
	if n, x, _ := post(token, `{"kind":"script","shell":"powershell","script":"first"}`); n != 202 || x.Status == "pending_approval" {
		t.Fatalf("script elsewhere: %d %+v", n, x)
	}
	if s := <-ran; s != "first" {
		t.Fatal(s)
	}

	// A domain controller: off until an administrator switches it on.
	setDC(true)
	if n, _, b := post(token, `{"kind":"ad.user.unlock","guid":"`+adGUID+`"}`); n != http.StatusConflict || !strings.Contains(b, "switched off") {
		t.Fatalf("switched off: %d %s", n, b)
	}
	tech := e.signedIn(t, admin, "tina", "technician", "192.168.1.11")
	if r := tech.post(page+"/switch", "on", "1", "confirm", "x"); r.code != http.StatusForbidden {
		t.Fatalf("a technician switched it on: %d", r.code)
	}
	admin.post(page+"/switch", "on", "1", "confirm", "000000")
	if x, _ := e.st.Device(ctx, d.ID); x.ADEnabled {
		t.Fatal("switched on with a wrong code")
	}
	// An administrator without a second factor confirms with the password.
	bu, err := e.st.CreateUser(ctx, store.NewUser{Username: "boss", Password: "boss password 1", Role: store.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	admin = e.directoryClient(t, bu, "192.168.1.13")
	admin.pass = "boss password 1"
	code := func() string { return "boss password 1" }
	admin.post(page+"/switch", "on", "1", "confirm", code())
	if x, _ := e.st.Device(ctx, d.ID); !x.ADEnabled {
		t.Fatal("not switched on")
	}
	b := tech.get(page + "?q=ana").body
	if !strings.Contains(b, "Ana Anić") || !strings.Contains(b, "RMMZit changes nothing on this account.") {
		t.Fatal("search page")
	}

	// The API: search, and only the kinds of the connection.
	w := e.raw("GET", "/api/v1/devices/"+id+"/ad/users?q=ana", fz, action, "", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"sam_account_name": "ana"`) {
		t.Fatalf("search: %d %s", w.Code, w.Body)
	}
	if w := e.raw("GET", "/api/v1/devices/"+id+"/ad/users", fz, action, "", nil); w.Code != 400 {
		t.Fatalf("search without a filter: %d", w.Code)
	}
	for _, k := range []string{"create", "enable", "reset_password", "move_ou"} {
		if n, _, _ := post(action, `{"kind":"ad.user.`+k+`","guid":"`+adGUID+`"}`); n != 403 {
			t.Errorf("connection, %s: %d", k, n)
		}
	}
	if n, _, _ := post(token, `{"kind":"ad.user.disable","guid":"`+adAdmin+`"}`); n != 403 {
		t.Errorf("administrative account: %d", n)
	}
	if n, _, _ := post(token, `{"kind":"power","action":"cancel","guid":"`+adGUID+`"}`); n != 400 {
		t.Errorf("guid for another kind: %d", n)
	}

	// At once: groups. Waits: disable, password, scripts and new programs.
	n, x, _ := post(action, `{"kind":"ad.user.remove_groups","guid":"`+adGUID+`","note":"left the company"}`)
	if n != 202 || x.ApprovalID != nil {
		t.Fatalf("remove_groups: %d %+v", n, x)
	}
	waitFor(t, "groups", func() bool { return get(action, x.ID).Status == "done" })
	if y := get(action, x.ID); len(y.Data.Removed) != 2 || y.Note != "left the company" {
		t.Fatalf("data: %+v", y)
	}
	n, dis, body := post(action, `{"kind":"ad.user.disable","guid":"`+adGUID+`","note":"HR\nticket 12"}`)
	if n != 202 || dis.Status != "pending_approval" || dis.ApprovalID == nil || *dis.ApprovalID != dis.ID || dis.Note != "HR ticket 12" || !strings.Contains(dis.Title, "ana (Ana Anić)") {
		t.Fatalf("disable: %d %s", n, body)
	}
	_, scr, _ := post(token, `{"kind":"script","shell":"powershell","script":"Get-ADUser <b>x</b>"}`)
	_, inst, _ := post(token, `{"kind":"winget","action":"install","id":"Some.RemoteTool"}`)
	_, upg, _ := post(token, `{"kind":"winget","action":"upgrade","id":"Some.Tool"}`)
	if scr.Status != "pending_approval" || inst.Status != "pending_approval" || upg.Status == "pending_approval" {
		t.Fatalf("waiting: %s %s %s", scr.Status, inst.Status, upg.Status)
	}
	e.srv.DispatchTasks(ctx)
	time.Sleep(300 * time.Millisecond)
	if ad.count("disable") != 0 || len(ran) != 0 {
		t.Fatal("ran without an approval")
	}

	// The page: administrators only, the script is shown escaped.
	if r := tech.get("/approvals"); r.code != http.StatusForbidden {
		t.Fatalf("approvals for a technician: %d", r.code)
	}
	if r := tech.post("/approvals/"+itoa(dis.ID), "answer", "approve", "confirm", "x"); r.code != http.StatusForbidden {
		t.Fatalf("approved by a technician: %d", r.code)
	}
	b = admin.get("/approvals").body
	if !strings.Contains(b, "HR ticket 12") || !strings.Contains(b, "Get-ADUser &lt;b&gt;x&lt;/b&gt;") {
		t.Fatal("approvals page")
	}
	if r := admin.post("/approvals/"+itoa(dis.ID), "answer", "approve", "confirm", "000000"); r.code != http.StatusBadRequest || get(action, dis.ID).Status != "pending_approval" {
		t.Fatalf("approved with a wrong code: %d", r.code)
	}
	if r := admin.post("/approvals/"+itoa(dis.ID), "answer", "approve", "confirm", code()); r.code != http.StatusSeeOther {
		t.Fatalf("approve: %d", r.code)
	}
	waitFor(t, "disable", func() bool { return get(action, dis.ID).Status == "done" })
	if y := get(action, dis.ID); y.ApprovedBy != "boss" || y.ApprovalID == nil || y.Data.Already {
		t.Fatalf("%+v", y)
	}
	admin.post("/approvals/"+itoa(scr.ID), "answer", "refuse")
	if y := get(token, scr.ID); y.Status != "refused" {
		t.Fatalf("refused: %+v", y)
	}
	if r := admin.post("/approvals/"+itoa(scr.ID), "answer", "approve", "confirm", code()); r.code != http.StatusSeeOther || get(token, scr.ID).Status != "refused" {
		t.Fatal("a refused request was approved")
	}

	// People in the console are not held up; the password is shown once, to
	// the one who asked or an administrator, and is nowhere else.
	r := tech.post(page, "action", "reset_password", "guid", adGUID)
	if r.code != http.StatusSeeOther {
		t.Fatalf("reset: %d", r.code)
	}
	list, _ := e.st.ADPasswords(ctx, d.ID)
	if len(list) != 1 || list[0].CreatedBy != "tina" {
		t.Fatalf("passwords: %+v", list)
	}
	tid := itoa(list[0].TaskID)
	other := e.signedIn(t, admin, "otto", "technician", "192.168.1.12")
	if b := other.post(page+"/password/"+tid, "password", "otto password 22").body; strings.Contains(b, adSecret) {
		t.Fatal("shown to somebody else")
	}
	if b := tech.post(page+"/password/"+tid, "password", "wrong").body; strings.Contains(b, adSecret) {
		t.Fatal("shown without the password")
	}
	if b := tech.post(page+"/password/"+tid, "password", "tina password 22").body; !strings.Contains(b, adSecret) {
		t.Fatal("not shown")
	}
	if b := tech.post(page+"/password/"+tid, "password", "tina password 22").body; strings.Contains(b, adSecret) {
		t.Fatal("shown twice")
	}
	for _, p := range []string{"/audit", "/devices/" + id + "/activity"} {
		if strings.Contains(admin.get(p).body, adSecret) {
			t.Fatalf("the password is on %s", p)
		}
	}
	if s := e.raw("GET", "/api/v1/tasks/"+tid, fz, token, "", nil).Body.String(); strings.Contains(s, adSecret) {
		t.Fatal("the password is in the API")
	}

	// At most 20 accounts an hour per token (one was asked for already).
	last := 0
	for range 20 {
		last, _, _ = post(action, `{"kind":"ad.user.disable","guid":"`+adGUID+`"}`)
	}
	if last != http.StatusTooManyRequests {
		t.Fatalf("no limit: %d", last)
	}

	// The end of the connection ends what waits.
	conns, _ := e.st.Connections(ctx)
	waiting, _ := e.st.PendingTasks(ctx)
	if len(waiting) < 2 {
		t.Fatal("nothing waits")
	}
	if err := e.st.EndConnection(ctx, conns[0].ID); err != nil {
		t.Fatal(err)
	}
	before := ad.count("disable")
	for _, x := range waiting {
		if x.Kind == "ad.user.disable" {
			admin.post("/approvals/"+itoa(x.ID), "answer", "approve", "confirm", code())
			waitFor(t, "refusal of a deleted token", func() bool { y, _ := e.st.Task(ctx, x.ID); return y.Status == "expired" })
			break
		}
	}
	if ad.count("disable") != before {
		t.Fatal("work of an ended connection ran")
	}
}

// An older agent does not say what it runs on: the services of a domain
// controller in its inventory count.
func TestOldAgentOnDomainController(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	_ = admin
	ctx := context.Background()
	d := e.device(t, "DC-1", "Microsoft Windows Server 2022")
	u, _ := e.st.UserByName(ctx, "admin")
	token, _, _ := e.st.CreateAPIToken(ctx, u, "tool", store.RoleTechnician, 30)
	ask := func() string {
		w := e.raw("POST", "/api/v1/devices/"+itoa(d.ID)+"/tasks", "10.1.1.1", token, `{"kind":"script","shell":"powershell","script":"x"}`, nil)
		var x apiTask
		_ = json.Unmarshal(w.Body.Bytes(), &x)
		return x.Status
	}
	if err := e.st.SaveInventory(ctx, d.ID, &proto.Inventory{OS: proto.OSInfo{Name: "Microsoft Windows Server 2022"}, ListeningPorts: []proto.ListenPort{{Proto: "tcp", Port: 443, Process: "w3wp.exe"}}}); err != nil {
		t.Fatal(err)
	}
	if s := ask(); s != "queued" {
		t.Fatal(s)
	}
	inv := &proto.Inventory{OS: proto.OSInfo{Name: "Microsoft Windows Server 2022"}, ListeningPorts: []proto.ListenPort{{Proto: "tcp", Port: 88, Process: "lsass.exe"}, {Proto: "tcp", Port: 389, Process: "lsass.exe"}}}
	if err := e.st.SaveInventory(ctx, d.ID, inv); err != nil {
		t.Fatal(err)
	}
	if s := ask(); s != "pending_approval" {
		t.Fatal(s)
	}
	e.advance(25 * time.Hour)
	e.srv.DispatchTasks(ctx)
	if n, _ := e.st.PendingTaskCount(ctx); n != 0 {
		t.Fatal("a request waits longer than a day")
	}
}
