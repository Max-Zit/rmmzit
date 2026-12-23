package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/agent"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// A script check of a policy: the exit code opens one alert, a worse state
// notifies again, OK closes it, and the runs are not in the history.
func TestScriptCheck(t *testing.T) {
	e := newEnv(t)
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	e.srv.CommandKey = key
	e.useRealClock()
	var code atomic.Int32
	var runs atomic.Int32
	var limit atomic.Int32
	// The runs are stored 5 minutes apart: the store runs behind the server.
	var offset atomic.Int64
	e.st.SetClock(func() time.Time { return time.Now().Add(-time.Duration(offset.Load())) })
	behind := func(d time.Duration) { offset.Store(int64(d)) }
	code.Store(1)
	old := agent.SetHandler(proto.KindScriptRun, func(_ context.Context, raw json.RawMessage) (any, error) {
		var q proto.ScriptRun
		_ = json.Unmarshal(raw, &q)
		limit.Store(int32(q.Timeout))
		runs.Add(1)
		return proto.ScriptResult{ExitCode: int(code.Load()), Output: "7 print errors\n"}, nil
	})
	defer func() { agent.SetHandler(proto.KindScriptRun, old) }()
	d, stop := startAgent(t, e)
	defer stop()
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	x := &store.LibScript{Name: "Printer log", Shell: "powershell", Body: "exit 1", Timeout: 900}
	if err := e.st.SaveLibScript(ctx, x); err != nil {
		t.Fatal(err)
	}
	lin := &store.LibScript{Name: "Linux only", Shell: "bash", Body: "exit 2", Timeout: 60}
	if err := e.st.SaveLibScript(ctx, lin); err != nil {
		t.Fatal(err)
	}
	if r := admin.post("/policies/new", "name", "Bad", "mon_set", "1", "chk_script", itoa(x.ID), "chk_minutes", "1", "chk_after", "1"); r.code != http.StatusBadRequest {
		t.Fatalf("every minute accepted: %d", r.code)
	}
	pid := customerPolicy(t, admin, d.CustomerID, "name", "Checks", "mon_set", "1",
		"chk_script", itoa(x.ID), "chk_minutes", "5", "chk_after", "2", "chk_script", itoa(lin.ID), "chk_minutes", "5", "chk_after", "1", "chk_script", "", "chk_minutes", "5", "chk_after", "1")
	if b := admin.get("/policies/" + pid).body; !strings.Contains(b, `name="chk_script"`) || !strings.Contains(b, `value="2" min="1" max="20"`) {
		t.Fatal("the policy page lacks the script checks")
	}
	e.srv.ChecksAtOnceForTest()
	round := func(n int32) {
		t.Helper()
		e.srv.RunScriptChecks(ctx)
		waitFor(t, "a script check", func() bool {
			list, _ := e.st.ScriptChecks(ctx, d.ID)
			return runs.Load() == n && len(list) == 1 && list[0].CheckedAt != nil && !list[0].CheckedAt.Before(list[0].RunAt)
		})
		e.srv.CheckAlerts(ctx)
	}
	open := func() *store.Alert {
		list, err := e.st.Alerts(ctx, &store.User{Role: store.RoleAdmin}, store.AlertFilter{DeviceID: d.ID, Open: true})
		if err != nil {
			t.Fatal(err)
		}
		for i := range list {
			if list[i].Kind == "scriptcheck" {
				return &list[i]
			}
		}
		return nil
	}
	behind(15 * time.Minute)
	round(1)
	if open() != nil {
		t.Fatal("alert after one result, two are asked for")
	}
	if limit.Load() != 270 {
		t.Fatalf("a check must end before the next one: limit %d s", limit.Load())
	}
	behind(10 * time.Minute)
	round(2)
	a := open()
	if a == nil || a.Severity != "warning" || !strings.Contains(a.Message, "Printer log: warning. 7 print errors") {
		t.Fatalf("alert %+v", a)
	}
	if _, err := e.st.AckAlert(ctx, a.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	code.Store(2)
	behind(5 * time.Minute)
	round(3)
	if b := open(); b == nil || b.ID != a.ID || b.Severity != "critical" || b.AckedAt != nil {
		t.Fatalf("a worse state must be the same alert, open again: %+v", b)
	}
	if b := admin.get("/devices/" + itoa(d.ID)).body; !strings.Contains(b, "Printer log") || !strings.Contains(b, "7 print errors") || strings.Contains(b, "Linux only") {
		t.Fatal("the device page lacks the check")
	}
	code.Store(0)
	behind(0)
	round(4)
	e.srv.RunScriptChecks(ctx) // not due yet
	time.Sleep(200 * time.Millisecond)
	if runs.Load() != 4 {
		t.Fatal("ran again before the interval")
	}
	if open() != nil {
		t.Fatal("the alert stays open after OK")
	}
	if b := admin.get("/devices/" + itoa(d.ID) + "/scripts").body; strings.Contains(b, "exit 1") {
		t.Fatal("a check is in the script history")
	}
	// Taken out of the policy: the result goes too.
	admin.post("/policies/"+pid, "name", "Checks", "mon_set", "1")
	e.srv.RunScriptChecks(ctx)
	if list, _ := e.st.ScriptChecks(ctx, 0); len(list) != 0 {
		t.Fatalf("results left: %+v", list)
	}
}

// The agent's list of stopped services over the real channel data: since
// when is kept, an empty list clears it, and the API shows it.
func TestStoppedServicesAPI(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	_ = admin
	ctx := context.Background()
	d := e.device(t, "PC-1", "Microsoft Windows 11 Pro")
	t0 := e.clock()
	save := func(at time.Time, names ...string) {
		t.Helper()
		m := &proto.Metrics{StoppedServices: append([]string{}, names...)}
		if err := e.st.SaveMetricsAt(ctx, d.ID, m, at); err != nil {
			t.Fatal(err)
		}
	}
	save(t0, "Spooler")
	save(t0.Add(5*time.Minute), "Spooler", "W3SVC")
	list, at, err := e.st.StoppedServices(ctx, d.ID)
	if err != nil || !at.Equal(t0.Add(5*time.Minute)) || !list["Spooler"].Equal(t0) || !list["W3SVC"].Equal(t0.Add(5*time.Minute)) {
		t.Fatalf("%v %v %v", list, at, err)
	}
	// Off for a night: the services start again, their time too.
	save(t0.Add(10*time.Hour), "Spooler")
	if list, _, _ = e.st.StoppedServices(ctx, d.ID); len(list) != 1 || !list["Spooler"].Equal(t0.Add(10*time.Hour)) {
		t.Fatalf("after a long pause: %v", list)
	}
	save(t0.Add(10*time.Hour + 5*time.Minute))
	if list, _, _ = e.st.StoppedServices(ctx, d.ID); len(list) != 0 {
		t.Fatalf("not cleared: %v", list)
	}
}
