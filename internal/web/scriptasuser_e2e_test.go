package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/agent"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/web"
)

// optInToken makes a token that may run scripts as the signed-in user.
func optInToken(t *testing.T, e *env, username, name, role string) string {
	t.Helper()
	u, err := e.st.UserByName(context.Background(), username)
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := e.st.CreateAPITokenWith(context.Background(), u, name, role, 30, store.APITokenOptions{RunAsUser: true})
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

// The console setting for scripts as the signed-in user (F5): off by
// default, only administrators change it, with their code, audited; the
// other security forms keep it; while it is off even an opted-in token
// gets 403.
func TestScriptAsUserSetting(t *testing.T) {
	e := newEnv(t)
	admin, sec := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	stored := func() bool {
		t.Helper()
		var x web.SecuritySettings
		if err := e.st.GetSetting(ctx, "security", &x); err != nil && err != store.ErrNotFound {
			t.Fatal(err)
		}
		return x.ScriptsAsUser
	}
	set := func(c *client, on bool, confirm string) resp {
		t.Helper()
		e.advance(31 * time.Second)
		v := ""
		if on {
			v = "on"
		}
		return c.post("/settings/security/scripts-as-user", "scripts_as_user", v, "confirm", confirm)
	}
	audited := func(part string) bool {
		es, _ := e.st.AuditEntries(ctx, store.AuditFilter{Limit: 50})
		for _, x := range es {
			if x.Action == "settings.scriptsasuser" && x.Username == "admin" && strings.Contains(x.Detail, part) {
				return true
			}
		}
		return false
	}

	b := admin.get("/settings/security").body
	if !strings.Contains(b, `id="scripts-as-user"`) || strings.Contains(b, `value="on" checked`) || stored() {
		t.Fatal("the setting is missing or on by default")
	}
	optIn := optInToken(t, e, "admin", "FullZit", "technician")
	d := e.device(t, "win-host", "Microsoft Windows 11 Pro")
	path := "/api/v1/devices/" + itoa(d.ID) + "/tasks"
	body := `{"kind":"script","shell":"powershell","script":"whoami","timeout":60,"run_as":"user"}`
	if c, out := apiCall(e, optIn, "POST", path, body); c != http.StatusForbidden || !strings.Contains(out, "switched off") {
		t.Fatalf("off by default: %d %s", c, out)
	}

	// Technicians cannot change it.
	if _, err := e.st.CreateUser(ctx, store.NewUser{Username: "tech", Password: "tech password 123", Role: store.RoleTechnician}); err != nil {
		t.Fatal(err)
	}
	e.trustedMode(t, "192.168.5.0/24")
	tech := e.client("192.168.5.5")
	if r := tech.post("/login", "username", "tech", "password", "tech password 123"); r.code != http.StatusSeeOther {
		t.Fatalf("tech login: %d", r.code)
	}
	if r := set(tech, true, "tech password 123"); r.code != http.StatusForbidden || stored() {
		t.Fatalf("technician switched it on: %d", r.code)
	}

	if r := set(admin, true, "000000"); r.code != http.StatusBadRequest || stored() {
		t.Fatalf("wrong code: %d", r.code)
	}
	if r := set(admin, true, e.code(sec)); r.code != http.StatusSeeOther || !stored() || !audited("switched on") {
		t.Fatalf("switch on: %d %s", r.code, r.body)
	}
	if b := admin.get("/settings/security").body; !strings.Contains(b, `name="scripts_as_user" value="on" checked`) {
		t.Fatal("not shown as on")
	}
	// The session settings form keeps it.
	if r := admin.post("/settings/security", "session_hours", "8", "idle_minutes", "30", "max_attempts", "5", "window_minutes", "15", "block_minutes", "30"); r.code != http.StatusSeeOther || !stored() {
		t.Fatalf("save sessions: %d, on %v", r.code, stored())
	}
	if r := set(admin, false, e.code(sec)); r.code != http.StatusSeeOther || stored() || !audited("switched off") {
		t.Fatalf("switch off: %d", r.code)
	}
	if c, _ := apiCall(e, optIn, "POST", path, body); c != http.StatusForbidden {
		t.Fatalf("after switching off: %d", c)
	}

	// The script history shows how a run ran.
	code := 0
	asUser := &store.ScriptRun{DeviceID: d.ID, Username: "admin", Shell: "powershell", Script: "whoami", StartedAt: e.clock(), ExitCode: &code,
		RunAs: "user", RunAsAccount: `CORP\ana`}
	plain := &store.ScriptRun{DeviceID: d.ID, Username: "admin", Shell: "cmd", Script: "ver", StartedAt: e.clock(), ExitCode: &code}
	for _, r := range []*store.ScriptRun{asUser, plain} {
		if err := e.st.AddScriptRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	base := "/devices/" + itoa(d.ID) + "/scripts"
	if b := admin.get(base).body; strings.Count(b, `as user CORP\ana`) != 1 {
		t.Fatal("the history does not show the user")
	}
	if b := admin.get(base + "/" + itoa(asUser.ID)).body; !strings.Contains(b, "Ran as") || !strings.Contains(b, `CORP\ana`) {
		t.Fatal("the run page does not show the user")
	}
	if b := admin.get(base + "/" + itoa(plain.ID)).body; strings.Contains(b, "Ran as") {
		t.Fatal("a SYSTEM run shows a user")
	}
}

// Token creation in the console: the opt-in is a checkbox, off by default,
// shown in the token lists and audited; read-only tokens cannot have it.
func TestScriptAsUserTokenCreation(t *testing.T) {
	e := newEnv(t)
	admin, sec := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	if b := admin.get("/account").body; !strings.Contains(b, `name="run_as_user" value="1">`) {
		t.Fatal("no unchecked opt-in on the account page")
	}
	e.advance(31 * time.Second)
	if r := admin.post("/account/tokens", "name", "reader", "role", "readonly", "days", "30", "run_as_user", "1", "code", e.code(sec)); r.code != http.StatusBadRequest {
		t.Fatalf("read-only with opt-in: %d", r.code)
	}
	e.advance(31 * time.Second)
	if r := admin.post("/account/tokens", "name", "plain", "role", "technician", "days", "30", "code", e.code(sec)); r.code != http.StatusOK {
		t.Fatalf("plain: %d", r.code)
	}
	e.advance(31 * time.Second)
	if r := admin.post("/account/tokens", "name", "FullZit", "role", "technician", "days", "30", "run_as_user", "1", "code", e.code(sec)); r.code != http.StatusOK {
		t.Fatalf("opt-in: %d", r.code)
	}
	u, _ := e.st.UserByName(ctx, "admin")
	toks, _ := e.st.APITokens(ctx, u.ID)
	opt := map[string]bool{}
	for _, x := range toks {
		opt[x.Name] = x.RunAsUser
	}
	if len(opt) != 2 || opt["plain"] || !opt["FullZit"] {
		t.Fatalf("tokens: %v", opt)
	}
	es, _ := e.st.AuditEntries(ctx, store.AuditFilter{Limit: 50})
	n := 0
	for _, x := range es {
		if x.Action == "token.create" && strings.Contains(x.Detail, "may run scripts as the signed-in user") {
			n++
			if !strings.Contains(x.Detail, `"FullZit"`) {
				t.Fatalf("audit: %s", x.Detail)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d audit entries with the opt-in", n)
	}
	for _, page := range []string{"/account", "/users/" + itoa(u.ID)} {
		if b := admin.get(page).body; strings.Count(b, `class="badge warn" title=`) != 1 {
			t.Fatalf("%s: opt-in badge count", page)
		}
	}
}

// Scripts as the signed-in user through the API (F5): the token's opt-in,
// Windows agents of 0.26+ only, the customer scope; the agent gets run_as
// and user in the signed command; the audit log names the user and the
// token; the setting is checked again when a waiting task runs.
func TestScriptAsUser(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	other, _ := e.st.CreateCustomer(ctx, "Other Ltd", "")
	if _, err := e.st.CreateUser(ctx, store.NewUser{Username: "techb", Password: "techb password 1", Role: store.RoleTechnician, CustomerIDs: []int64{other}}); err != nil {
		t.Fatal(err)
	}
	e.useRealClock()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	e.srv.CommandKey = key
	setOn := func(on bool) {
		t.Helper()
		var x web.SecuritySettings
		_ = e.st.GetSetting(ctx, "security", &x)
		if x.SessionHours == 0 {
			x = web.DefaultSecurity
		}
		x.ScriptsAsUser = on
		if err := e.st.SetSetting(ctx, "security", x); err != nil {
			t.Fatal(err)
		}
	}
	setOn(true)

	var mu sync.Mutex
	var got []proto.ScriptRun
	release := make(chan struct{})
	var releaseOnce sync.Once
	free := func() { releaseOnce.Do(func() { close(release) }) }
	release2 := make(chan struct{})
	var release2Once sync.Once
	free2 := func() { release2Once.Do(func() { close(release2) }) }
	old := agent.SetHandler(proto.KindScriptRun, func(_ context.Context, raw json.RawMessage) (any, error) {
		var a proto.ScriptRun
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, err
		}
		mu.Lock()
		got = append(got, a)
		mu.Unlock()
		if a.Script == "block" {
			<-release
		}
		if a.Script == "block2" {
			<-release2
		}
		user := ""
		if a.RunAs == proto.RunAsUser {
			user = "CORP\\ana\x07"
		}
		return proto.ScriptResult{Output: "as-user-ok", Duration: time.Millisecond, User: user}, nil
	})
	t.Cleanup(func() { agent.SetHandler(proto.KindScriptRun, old) })
	d, stop := startAgent(t, e)
	defer stop()
	defer free()
	defer free2()
	last := func() proto.ScriptRun {
		mu.Lock()
		defer mu.Unlock()
		if len(got) == 0 {
			return proto.ScriptRun{}
		}
		return got[len(got)-1]
	}

	plain := storeToken(t, e, "admin", "plain tool", "technician")
	optIn := optInToken(t, e, "admin", "FullZit", "technician")
	techB := optInToken(t, e, "techb", "other tool", "technician")
	path := "/api/v1/devices/" + itoa(d.ID) + "/tasks"
	body := `{"kind":"script","shell":"powershell","script":"whoami","timeout":60,"run_as":"user"}`

	// /zit/info: the feature, and the token's choice.
	w := apiCallH(e, "", "GET", "/api/v1/zit/info", "")
	if !strings.Contains(w.Body.String(), `"scripts.run_as_user"`) {
		t.Fatalf("feature missing: %s", w.Body.String())
	}
	for tok, want := range map[string]string{optIn: `"run_as_user": true`, plain: `"run_as_user": false`} {
		if w := apiCallH(e, tok, "GET", "/api/v1/zit/info", ""); !strings.Contains(w.Body.String(), want) {
			t.Fatalf("zit/info token block: %s", w.Body.String())
		}
	}

	// A token without the opt-in: 403.
	if c, b := apiCall(e, plain, "POST", path, body); c != http.StatusForbidden || !strings.Contains(b, "may not run scripts as the signed-in user") {
		t.Fatalf("token without opt-in: %d %s", c, b)
	}
	// Bad requests.
	for _, bad := range []string{
		`{"kind":"script","shell":"powershell","script":"x","run_as":"admin"}`,
		`{"kind":"script","shell":"powershell","script":"x","user":"ana"}`,
		`{"kind":"script","shell":"powershell","script":"x","run_as":"system","user":"ana"}`,
		`{"kind":"script","shell":"powershell","script":"x","run_as":"user","user":"a\nb"}`,
		`{"kind":"script","shell":"powershell","script":"x","run_as":"user","user":"a/b"}`,
		`{"kind":"script","shell":"powershell","script":"x","run_as":"user","user":"ana@corp.example"}`,
		`{"kind":"script","shell":"powershell","script":"x","run_as":"user","user":"` + strings.Repeat("x", 257) + `"}`,
		`{"kind":"script","shell":"bash","script":"x","run_as":"user"}`,
		`{"kind":"patch.scan","run_as":"user"}`,
	} {
		if c, b := apiCall(e, optIn, "POST", path, bad); c != http.StatusBadRequest {
			t.Errorf("%s: %d %s", bad, c, b)
		}
	}
	// Not on Linux, not with old agents.
	linux := e.device(t, "linux-host", "Ubuntu 24.04")
	oldWin := e.device(t, "old-win", "Microsoft Windows 11 Pro")
	if c, b := apiCall(e, optIn, "POST", "/api/v1/devices/"+itoa(linux.ID)+"/tasks", body); c != http.StatusBadRequest || !strings.Contains(b, "only on Windows") {
		t.Fatalf("linux: %d %s", c, b)
	}
	if c, b := apiCall(e, optIn, "POST", "/api/v1/devices/"+itoa(oldWin.ID)+"/tasks", body); c != http.StatusBadRequest || !strings.Contains(b, "too old") {
		t.Fatalf("old agent: %d %s", c, b)
	}
	// Another customer's technician with an opted-in token: 404.
	if c, _ := apiCall(e, techB, "POST", path, body); c != http.StatusNotFound {
		t.Fatalf("other customer: %d", c)
	}
	if a := last(); a.Script != "" {
		t.Fatalf("a refused request reached the agent: %+v", a)
	}

	// Allowed: queued, signed with run_as and user, audited with the
	// token's name and the user the agent ran it as.
	follow := func(out string) (string, string) {
		t.Helper()
		var task struct {
			ID     int64  `json:"id"`
			Title  string `json:"title"`
			Status string `json:"status"`
			Result string `json:"result"`
		}
		_ = json.Unmarshal([]byte(out), &task)
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) && task.Status != "done" && task.Status != "failed" {
			time.Sleep(100 * time.Millisecond)
			_, out = apiCall(e, optIn, "GET", "/api/v1/tasks/"+itoa(task.ID), "")
			_ = json.Unmarshal([]byte(out), &task)
		}
		if strings.Contains(out, "whoami") {
			t.Fatalf("the answer carries the script: %s", out)
		}
		return task.Status + " " + task.Result, task.Title
	}
	queue := func(b string) string {
		t.Helper()
		c, out := apiCall(e, optIn, "POST", path, b)
		if c != http.StatusAccepted {
			t.Fatalf("task: %d %s", c, out)
		}
		return out
	}
	res, title := follow(queue(`{"kind":"script","shell":"powershell","script":"whoami","timeout":60,"run_as":"user","user":"CORP\\ana"}`))
	if res != "done exit code 0" || title != "Run a PowerShell script as the signed-in user" {
		t.Fatalf("run: %q %q", res, title)
	}
	if a := last(); a.RunAs != proto.RunAsUser || a.User != `CORP\ana` || a.Script != "whoami" {
		t.Fatalf("agent got %+v", a)
	}
	// The run records how it ran; the API answer shows it.
	runs, _ := e.st.ScriptRuns(ctx, d.ID, 1)
	if len(runs) != 1 || runs[0].RunAs != "user" || runs[0].RunAsAccount != `CORP\ana` {
		t.Fatalf("stored run: %+v", runs)
	}
	var sr struct {
		RunAs   string `json:"run_as"`
		Account string `json:"run_as_account"`
	}
	c, out := apiCall(e, optIn, "GET", "/api/v1/script-runs/"+itoa(runs[0].ID), "")
	_ = json.Unmarshal([]byte(out), &sr)
	if c != http.StatusOK || sr.RunAs != "user" || sr.Account != `CORP\ana` {
		t.Fatalf("script run answer: %d %s", c, out)
	}
	es, _ := e.st.AuditEntries(ctx, store.AuditFilter{Limit: 100})
	queued, ran := false, false
	for _, x := range es {
		byToken := strings.Contains(x.Username, `API token "FullZit"`)
		queued = queued || x.Action == "task.queue" && byToken && strings.Contains(x.Detail, `script as user CORP\ana`)
		ran = ran || x.Action == "script.run" && byToken && strings.HasPrefix(x.Detail, `script as user CORP\ana: ran powershell script`)
	}
	if !queued || !ran {
		t.Fatalf("audit: queued %v, ran %v (the user cleaned of control characters, with the token)", queued, ran)
	}
	// A plain script of the same token still runs as SYSTEM: no run_as.
	if res, _ := follow(queue(`{"kind":"script","shell":"cmd","script":"echo x","timeout":60}`)); res != "done exit code 0" {
		t.Fatalf("plain: %s", res)
	}
	if a := last(); a.RunAs != "" || a.User != "" {
		t.Fatalf("plain script carried %+v", a)
	}
	runs, _ = e.st.ScriptRuns(ctx, d.ID, 1)
	if c, out := apiCall(e, optIn, "GET", "/api/v1/script-runs/"+itoa(runs[0].ID), ""); c != http.StatusOK || !strings.Contains(out, `"run_as": "system"`) || strings.Contains(out, "run_as_account") {
		t.Fatalf("plain script run answer: %d %s", c, out)
	}
	// The command of a plain script has no run_as field at all (agents
	// before 0.26 refuse unknown fields, so they keep working).
	if b, _ := json.Marshal(proto.ScriptRun{Shell: "cmd", Script: "x", Timeout: 5}); strings.Contains(string(b), "run_as") || strings.Contains(string(b), `"user"`) {
		t.Fatalf("plain command: %s", b)
	}

	// Switched off while the task waits behind another one: the task
	// fails, the agent never gets it.
	queue(`{"kind":"script","shell":"cmd","script":"block","timeout":60}`)
	waitFor(t, "blocking script started", func() bool { return last().Script == "block" })
	out = queue(body)
	setOn(false)
	if c, _ := apiCall(e, optIn, "POST", path, body); c != http.StatusForbidden {
		t.Fatalf("after switching off: %d", c)
	}
	free()
	if res, _ := follow(out); !strings.HasPrefix(res, "failed") || !strings.Contains(res, "switched off") {
		t.Fatalf("waiting task: %s", res)
	}
	if a := last(); a.Script != "block" {
		t.Fatalf("the agent got the task after the setting was switched off: %+v", a)
	}

	// The token that queued it is deleted while the task waits: the task
	// fails, the agent never gets it.
	setOn(true)
	second := optInToken(t, e, "admin", "second tool", "technician")
	queue(`{"kind":"script","shell":"cmd","script":"block2","timeout":60}`)
	waitFor(t, "second blocking script started", func() bool { return last().Script == "block2" })
	c, out = apiCall(e, second, "POST", path, `{"kind":"script","shell":"powershell","script":"whoami","timeout":60,"run_as":"user","user":"second"}`)
	if c != http.StatusAccepted {
		t.Fatalf("queue with the second token: %d %s", c, out)
	}
	admin, _ := e.st.UserByName(ctx, "admin")
	toks, _ := e.st.APITokens(ctx, admin.ID)
	for _, x := range toks {
		if x.Name == "second tool" {
			if err := e.st.DeleteAPIToken(ctx, admin.ID, x.ID); err != nil {
				t.Fatal(err)
			}
		}
	}
	free2()
	if res, _ := follow(out); !strings.HasPrefix(res, "failed") || !strings.Contains(res, "API token") {
		t.Fatalf("task of a deleted token: %s", res)
	}
	if a := last(); a.Script != "block2" {
		t.Fatalf("the agent got the task of a deleted token: %+v", a)
	}
	es, _ = e.st.AuditEntries(ctx, store.AuditFilter{Limit: 100})
	refused := false
	for _, x := range es {
		refused = refused || x.Action == "script.run" && strings.Contains(x.Detail, "script as user second") && strings.Contains(x.Detail, "API token was deleted")
	}
	if !refused {
		t.Fatal("the refusal is not audited")
	}
}
