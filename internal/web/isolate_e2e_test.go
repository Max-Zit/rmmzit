package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/agent"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/web"
)

// Network isolation: the task kinds isolate and release through the API
// and the device page, refused for read-only tokens and older agents; the
// device's state, its alert and the audit log follow; the agent's own
// report keeps the console right.
func TestIsolation(t *testing.T) {
	e := newEnv(t)
	e.useRealClock()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	e.srv.CommandKey = key

	// The agent's firewall and messages are fakes; the computer starts with
	// rules of the agent in place (as after a restart that lost the record).
	var mu sync.Mutex
	active, applied, removed := true, 0, 0
	var shown []string
	oldF, oldM, oldD := agent.Firewall, agent.ShowMessage, agent.DNSServers
	agent.Firewall = agent.FirewallOps{
		Apply:  func(agent.NetPolicy) error { mu.Lock(); defer mu.Unlock(); active = true; applied++; return nil },
		Remove: func() error { mu.Lock(); defer mu.Unlock(); active = false; removed++; return nil },
		Active: func() (bool, error) { mu.Lock(); defer mu.Unlock(); return active, nil },
	}
	agent.ShowMessage = func(m string) { mu.Lock(); defer mu.Unlock(); shown = append(shown, m) }
	agent.DNSServers = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("192.0.2.1")} }
	t.Cleanup(func() { agent.Firewall, agent.ShowMessage, agent.DNSServers = oldF, oldM, oldD })

	d, stop := startAgent(t, e)
	defer stop()
	admin, sec := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	id := itoa(d.ID)
	dev := func() *store.Device {
		t.Helper()
		x, err := e.st.Device(ctx, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		return x
	}
	// The hello reports the rules: the console shows the device isolated.
	waitFor(t, "isolation from hello", func() bool { return dev().Isolated })
	if dev().IsolatedAt == nil || !e.audited(t, "device.isolation") {
		t.Fatal("reported isolation without time or audit")
	}

	tok := func(role string) string {
		t.Helper()
		x := tokenRE.FindString(e.newToken(admin, sec, "name", "iso "+role, "role", role, "days", "30").body)
		if x == "" {
			t.Fatal("no token")
		}
		return x
	}
	tech, ro := tok("technician"), tok("readonly")
	tasks := "/api/v1/devices/" + id + "/tasks"
	run := func(token, body string) (string, string) {
		t.Helper()
		c, b := apiCall(e, token, "POST", tasks, body)
		if c != http.StatusAccepted {
			t.Fatalf("%s: %d %s", body, c, b)
		}
		var task struct {
			ID     int64  `json:"id"`
			Status string `json:"status"`
			Result string `json:"result"`
		}
		_ = json.Unmarshal([]byte(b), &task)
		deadline := time.Now().Add(30 * time.Second)
		for time.Now().Before(deadline) && task.Status != "done" && task.Status != "failed" {
			time.Sleep(100 * time.Millisecond)
			_, b = apiCall(e, ro, "GET", "/api/v1/tasks/"+itoa(task.ID), "")
			_ = json.Unmarshal([]byte(b), &task)
		}
		return task.Status, task.Result
	}

	// Release first (the reported rules go).
	if st, res := run(tech, `{"kind":"release"}`); st != "done" || res != "The network isolation is released." {
		t.Fatalf("release: %s %s", st, res)
	}
	if x := dev(); x.Isolated || x.IsolatedAt != nil || removed != 1 {
		t.Fatalf("after release: %+v, removed %d", x, removed)
	}

	// Refusals: read-only token, too long message, older agent.
	if c, _ := apiCall(e, ro, "POST", tasks, `{"kind":"isolate"}`); c != http.StatusForbidden {
		t.Fatalf("read-only token: %d", c)
	}
	if c, b := apiCall(e, tech, "POST", tasks, `{"kind":"isolate","message":"`+strings.Repeat("x", 501)+`"}`); c != http.StatusBadRequest || !strings.Contains(b, "500 characters") {
		t.Fatalf("long message: %d %s", c, b)
	}
	seen := func(v string) {
		t.Helper()
		if err := e.st.AgentSeen(ctx, d.ID, &proto.Hello{AgentVersion: v, Hostname: d.Hostname, OS: "Windows"}, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	seen("0.23.1")
	for _, k := range []string{"isolate", "release"} {
		if c, b := apiCall(e, tech, "POST", tasks, `{"kind":"`+k+`"}`); c != http.StatusBadRequest || !strings.Contains(b, "Update the agent to 0.24 or newer") {
			t.Fatalf("%s on a 0.23 agent: %d %s", k, c, b)
		}
	}
	if r := admin.post("/devices/"+id+"/isolate", "action", "isolate"); r.code != http.StatusSeeOther || !strings.Contains(admin.get(r.loc).body, "Update the agent to 0.24 or newer") {
		t.Fatal("console isolate on a 0.23 agent not refused")
	}
	if b := admin.get("/devices/" + id).body; !strings.Contains(b, `value="isolate" disabled`) {
		t.Error("isolate button enabled for an old agent")
	}
	seen("0.24.0")

	// Isolate through the API with a message.
	before := time.Now().Add(-time.Second)
	if st, res := run(tech, `{"kind":"isolate","message":"IT is checking this computer."}`); st != "done" || !strings.Contains(res, "isolated") {
		t.Fatalf("isolate: %s %s", st, res)
	}
	x := dev()
	if !x.Isolated || x.IsolatedAt == nil || x.IsolatedAt.Before(before) {
		t.Fatalf("not isolated: %+v", x)
	}
	waitFor(t, "message shown", func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(shown) == 1 && shown[0] == "IT is checking this computer."
	})
	if !e.audited(t, "device.isolate") || !strings.Contains(admin.get("/audit?q=device.isolate").body, "IT is checking this computer.") {
		t.Error("isolate not audited with the message")
	}

	// The API shows the state; nothing else of the device JSON changed.
	_, b := apiCall(e, ro, "GET", "/api/v1/devices/"+id, "")
	var wrap struct{ Device map[string]any }
	_ = json.Unmarshal([]byte(b), &wrap)
	one := wrap.Device
	if one["isolated"] != true || one["isolated_at"] == nil {
		t.Fatalf("device JSON: %s", b)
	}
	keys := make([]string, 0, len(one))
	for k := range one {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if got := strings.Join(keys, " "); got != "agent_version customer customer_id hostname id isolated isolated_at last_seen locked name online os site site_id" {
		t.Errorf("device JSON keys: %s", got)
	}
	_, b = apiCall(e, ro, "GET", "/api/v1/devices", "")
	if !strings.Contains(b, `"isolated": true`) || !strings.Contains(b, `"isolated_at"`) {
		t.Errorf("device list: %s", b)
	}

	// The alert opens; the device page shows the state and Release.
	e.srv.CheckAlerts(ctx)
	open := func() []store.Alert {
		as, _ := e.st.Alerts(ctx, mustUser(t, e, "admin"), store.AlertFilter{DeviceID: d.ID, Open: true})
		var out []store.Alert
		for _, a := range as {
			if a.Kind == web.AlertIsolated {
				out = append(out, a)
			}
		}
		return out
	}
	if a := open(); len(a) != 1 || a[0].Severity != "critical" {
		t.Fatalf("isolation alert: %+v", a)
	}
	page := admin.get("/devices/" + id).body
	for _, want := range []string{"Isolated since", `name="action" value="release"`, "badge bad iso"} {
		if !strings.Contains(page, want) {
			t.Errorf("device page lacks %q", want)
		}
	}
	if strings.Contains(page, `value="isolate"`) {
		t.Error("isolate offered while isolated")
	}

	// Release from the device page: state, alert and audit.
	if r := admin.post("/devices/"+id+"/isolate", "action", "release"); r.code != http.StatusSeeOther {
		t.Fatalf("release: %d", r.code)
	}
	waitFor(t, "released", func() bool { return !dev().Isolated })
	e.srv.CheckAlerts(ctx)
	if a := open(); len(a) != 0 {
		t.Fatalf("alert still open: %+v", a)
	}
	if !e.audited(t, "device.release") {
		t.Error("release not audited")
	}
	if strings.Contains(admin.get("/devices/"+id).body, "Isolated since") {
		t.Error("page still shows the isolation")
	}

	// A change outside RMMZit, reported by the agent, is recorded once.
	if err := e.srv.AgentIsolationForTest(ctx, dev(), &proto.Isolation{Isolated: true}); err != nil {
		t.Fatal(err)
	}
	if err := e.srv.AgentIsolationForTest(ctx, dev(), nil); err != nil || !dev().Isolated {
		t.Fatal("an agent without a report changed the state", err)
	}
	if err := e.srv.AgentIsolationForTest(ctx, dev(), &proto.Isolation{Isolated: false}); err != nil || dev().Isolated {
		t.Fatal("reported release not recorded", err)
	}
}

func mustUser(t *testing.T, e *env, name string) *store.User {
	t.Helper()
	u, err := e.st.UserByName(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
