package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/agent"
	"github.com/max-zit/rmmzit/internal/proto"
)

// The task kind service through the API: list (the list in the task's
// answer), start, stop and restart; refused for read-only tokens, bad
// names, the agent's own and the protected services, and while the device
// is isolated for anything but start and list. The console's Services page
// refuses the same. The device answer carries the boot time, the uptime
// and the new inventory lists.
func TestServiceTasks(t *testing.T) {
	e := newEnv(t)
	e.useRealClock()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	e.srv.CommandKey = key

	// The agent's service actions are fakes that record what reaches them.
	var mu sync.Mutex
	var calls []proto.SvcControl
	var block chan struct{} // set: the list waits for it
	empty := false          // the list is empty
	oldList := agent.SetHandler(proto.KindSvcList, func(context.Context, json.RawMessage) (any, error) {
		mu.Lock()
		b := block
		mu.Unlock()
		if b != nil {
			<-b
		}
		mu.Lock()
		e := empty
		mu.Unlock()
		if e {
			return []proto.Service{}, nil
		}
		return []proto.Service{{Name: "Spooler", Display: "Print Spooler", State: "running", StartType: "automatic", PID: 1234},
			{Name: "W32Time", Display: "Windows Time", State: "stopped", StartType: "manual"}}, nil
	})
	oldCtl := agent.SetHandler(proto.KindSvcCtl, func(_ context.Context, raw json.RawMessage) (any, error) {
		var a proto.SvcControl
		if err := json.Unmarshal(raw, &a); err != nil {
			return nil, err
		}
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, a)
		return nil, nil
	})
	t.Cleanup(func() { agent.SetHandler(proto.KindSvcList, oldList); agent.SetHandler(proto.KindSvcCtl, oldCtl) })
	sent := func() []proto.SvcControl {
		mu.Lock()
		defer mu.Unlock()
		return append([]proto.SvcControl(nil), calls...)
	}

	d, stop := startAgent(t, e)
	defer stop()
	admin, sec := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	id := itoa(d.ID)

	tok := func(name, role string) string {
		t.Helper()
		x := tokenRE.FindString(e.newToken(admin, sec, "name", name, "role", role, "days", "30").body)
		if x == "" {
			t.Fatal("no token")
		}
		return x
	}
	tech, ro := tok("svc tech", "technician"), tok("svc ro", "readonly")
	tasks := "/api/v1/devices/" + id + "/tasks"
	type taskAnswer struct {
		ID       int64           `json:"id"`
		Status   string          `json:"status"`
		Title    string          `json:"title"`
		Result   string          `json:"result"`
		Services []proto.Service `json:"services"`
	}
	run := func(body string) taskAnswer {
		t.Helper()
		c, b := apiCall(e, tech, "POST", tasks, body)
		if c != http.StatusAccepted {
			t.Fatalf("%s: %d %s", body, c, b)
		}
		var task taskAnswer
		_ = json.Unmarshal([]byte(b), &task)
		for end := time.Now().Add(30 * time.Second); time.Now().Before(end) && task.Status != "done" && task.Status != "failed"; {
			time.Sleep(100 * time.Millisecond)
			_, b = apiCall(e, tech, "GET", "/api/v1/tasks/"+itoa(task.ID), "")
			_ = json.Unmarshal([]byte(b), &task)
		}
		return task
	}
	refused := func(body, want string) {
		t.Helper()
		if c, b := apiCall(e, tech, "POST", tasks, body); c != http.StatusBadRequest || !strings.Contains(b, want) {
			t.Errorf("%s: %d %s, want 400 with %q", body, c, b, want)
		}
	}

	// The feature is listed.
	if c, b := apiCall(e, "", "GET", "/api/v1/zit/info", ""); c != http.StatusOK || !strings.Contains(b, `"services.control"`) {
		t.Fatalf("features: %d %s", c, b)
	}

	// List: a short result, the list itself in services.
	x := run(`{"kind":"service","action":"list"}`)
	if x.Status != "done" || x.Result != "2 services listed" || x.Title != "List the services" || len(x.Services) != 2 ||
		x.Services[0].Name != "Spooler" || x.Services[0].State != "running" || x.Services[1].StartType != "manual" {
		t.Fatalf("list: %+v", x)
	}
	if b := admin.get("/devices/" + id + "/activity").body; !strings.Contains(b, "2 services listed") || strings.Contains(b, "Print Spooler") {
		t.Error("the activity page shows the list instead of its length")
	}

	// An empty list is "services": [], other kinds have no "services".
	mu.Lock()
	empty = true
	mu.Unlock()
	x = run(`{"kind":"service","action":"list"}`)
	if _, b := apiCall(e, ro, "GET", "/api/v1/tasks/"+itoa(x.ID), ""); !strings.Contains(b, `"services": []`) {
		t.Errorf("a read-only token sees the list: %s", b)
	}
	_, raw := apiCall(e, tech, "GET", "/api/v1/tasks/"+itoa(x.ID), "")
	if x.Status != "done" || !strings.Contains(raw, `"services": []`) || x.Result != "0 services listed" {
		t.Fatalf("empty list: %s", raw)
	}
	mu.Lock()
	empty = false
	mu.Unlock()

	// Stop, start, restart reach the agent; audited with the token's name.
	for _, a := range []string{"stop", "start", "restart"} {
		x := run(`{"kind":"service","action":"` + a + `","name":"Spooler"}`)
		if x.Status != "done" || !strings.HasPrefix(x.Result, "Service Spooler ") {
			t.Fatalf("%s: %+v", a, x)
		}
		if _, raw := apiCall(e, ro, "GET", "/api/v1/tasks/"+itoa(x.ID), ""); strings.Contains(raw, `"services"`) {
			t.Errorf("%s task carries services: %s", a, raw)
		}
		if !e.audited(t, "service."+a) {
			t.Errorf("service.%s not audited", a)
		}
	}
	if got := sent(); len(got) != 3 || got[0] != (proto.SvcControl{Name: "Spooler", Action: "stop"}) || got[2].Action != "restart" {
		t.Fatalf("sent to the agent: %+v", got)
	}
	if b := admin.get("/audit?q=service.stop").body; !strings.Contains(b, "svc tech") || !strings.Contains(b, "Spooler") {
		t.Error("the audit entry lacks the token name or the service")
	}

	// Refusals before anything is sent.
	refused(`{"kind":"service","action":"stop","name":"RMMZitAgent"}`, proto.SvcRefusedAgent)
	refused(`{"kind":"service","action":"restart","name":"rmmzit-agent.service"}`, proto.SvcRefusedAgent)
	for _, n := range []string{"MpsSvc", "BFE", "EventLog", "WinDefend", "Sense", "WdNisSvc", "rmmzit-helper.path", "nftables", "firewalld", "auditd", "systemd-journald"} {
		refused(`{"kind":"service","action":"stop","name":"`+n+`"}`, proto.SvcRefusedProtected)
	}
	refused(`{"kind":"service","action":"stop","name":"a/b"}`, "A service name has")
	// Patterns of systemctl, a stray backslash and names other than ASCII.
	for _, n := range []string{"ssh*", "*", "nginx?", "a[b]", "[", `a\b`, "Dienst_\u00e4", "\u212a"} {
		refused(`{"kind":"service","action":"stop","name":`+strconv.Quote(n)+`}`, "A service name has")
		refused(`{"kind":"service","action":"start","name":`+strconv.Quote(n)+`}`, "A service name has")
	}
	refused(`{"kind":"service","action":"stop","name":""}`, "A service name has")
	refused(`{"kind":"service","action":"stop","name":"`+strings.Repeat("x", 257)+`"}`, "A service name has")
	refused(`{"kind":"service","action":"delete","name":"Spooler"}`, "service needs action")
	refused(`{"kind":"service"}`, "service needs action")
	if c, _ := apiCall(e, ro, "POST", tasks, `{"kind":"service","action":"list"}`); c != http.StatusForbidden {
		t.Errorf("read-only token: %d", c)
	}
	if c, _ := apiCall(e, tech, "POST", tasks, `{"kind":"service","action":"list","nme":"x"}`); c != http.StatusBadRequest {
		t.Errorf("unknown field: %d", c)
	}
	if got := sent(); len(got) != 3 {
		t.Fatalf("a refused request reached the agent: %+v", got)
	}
	// Starting a protected service is allowed.
	if x := run(`{"kind":"service","action":"start","name":"MpsSvc"}`); x.Status != "done" {
		t.Fatalf("start of a protected service: %+v", x)
	}

	// Isolated: only start and list.
	if _, err := e.st.SetIsolation(ctx, d.ID, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	refused(`{"kind":"service","action":"stop","name":"Spooler"}`, proto.SvcRefusedIsolated)
	refused(`{"kind":"service","action":"restart","name":"Spooler"}`, proto.SvcRefusedIsolated)
	if x := run(`{"kind":"service","action":"start","name":"Spooler"}`); x.Status != "done" {
		t.Fatalf("start while isolated: %+v", x)
	}
	if x := run(`{"kind":"service","action":"list"}`); x.Status != "done" || len(x.Services) != 2 {
		t.Fatalf("list while isolated: %+v", x)
	}
	// Firewall services do not start: they could load rules of their own.
	for _, n := range []string{"nftables", "firewalld.service", "ufw", "iptables", "netfilter-persistent", "shorewall"} {
		refused(`{"kind":"service","action":"start","name":"`+n+`"}`, proto.SvcRefusedIsolatedFW)
	}
	// The console refuses the same, with the same text, and says why.
	base := "/devices/" + id + "/services"
	if b := admin.get(base).body; !strings.Contains(b, "services can only be started now") {
		t.Error("the Services page does not show the isolation")
	}
	if r := admin.post(base, "name", "Spooler", "action", "stop"); r.code != http.StatusSeeOther || !strings.Contains(admin.get(r.loc).body, proto.SvcRefusedIsolated) {
		t.Error("console stop while isolated not refused")
	}
	if r := admin.post(base, "name", "nftables", "action", "start"); r.code != http.StatusSeeOther || !strings.Contains(admin.get(r.loc).body, "firewall services cannot be started") {
		t.Error("console start of a firewall service while isolated not refused")
	}
	if _, err := e.st.SetIsolation(ctx, d.ID, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"ssh*", "a[b]", "Dienst_\u00e4"} {
		if r := admin.post(base, "name", n, "action", "stop"); r.code != http.StatusSeeOther || !strings.Contains(admin.get(r.loc).body, "A service name has") {
			t.Errorf("console stop of %q not refused", n)
		}
	}
	if r := admin.post(base, "name", "WinDefend", "action", "stop"); r.code != http.StatusSeeOther || !strings.Contains(admin.get(r.loc).body, proto.SvcRefusedProtected) {
		t.Error("console stop of a protected service not refused")
	}
	if got := sent(); len(got) != 5 {
		t.Fatalf("calls after the refusals: %+v", got)
	}
	if !strings.Contains(admin.get("/audit?q=service.stop").body, "refused") {
		t.Error("console refusal not audited")
	}

	// A stop queued before the isolation is refused when it runs: a slow
	// list keeps it waiting while the device is isolated.
	mu.Lock()
	block = make(chan struct{})
	mu.Unlock()
	post := func(body string) int64 {
		t.Helper()
		c, b := apiCall(e, tech, "POST", tasks, body)
		var x taskAnswer
		if c != http.StatusAccepted || json.Unmarshal([]byte(b), &x) != nil {
			t.Fatalf("%s: %d %s", body, c, b)
		}
		return x.ID
	}
	slow := post(`{"kind":"service","action":"list"}`)
	if _, raw := apiCall(e, ro, "GET", "/api/v1/tasks/"+itoa(slow), ""); !strings.Contains(raw, `"services": []`) {
		t.Errorf("a list task that has not ended: %s", raw)
	}
	later := post(`{"kind":"service","action":"stop","name":"Spooler"}`)
	if _, err := e.st.SetIsolation(ctx, d.ID, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	close(block)
	block = nil
	mu.Unlock()
	waitForUpTo(t, "the queued stop", 30*time.Second, func() bool {
		x, err := e.st.Task(ctx, later)
		return err == nil && !x.Active()
	})
	if x, _ := e.st.Task(ctx, later); x.Status != "failed" || x.Result != proto.SvcRefusedIsolated {
		t.Errorf("queued stop after the isolation: %s %q", x.Status, x.Result)
	}
	if got := sent(); len(got) != 5 {
		t.Fatalf("the queued stop reached the agent: %+v", got)
	}
	if _, err := e.st.SetIsolation(ctx, d.ID, false, time.Time{}); err != nil {
		t.Fatal(err)
	}
	offline := e.device(t, "PC-OFF", "Windows 11")

	// The device answer: boot time, uptime while online, the new lists.
	boot := time.Now().Add(-3 * time.Hour).UTC().Truncate(time.Second)
	if err := e.st.AgentSeen(ctx, d.ID, &proto.Hello{AgentVersion: d.AgentVersion, Hostname: d.Hostname, OS: d.OS, BootTime: boot}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the agent's inventory", func() bool {
		x, err := e.st.Device(ctx, d.ID)
		return err == nil && x.InventoryAt != nil
	})
	inv := &proto.Inventory{CollectedAt: time.Now().UTC(), Hostname: d.Hostname,
		ListeningPorts: []proto.ListenPort{{Proto: "tcp", Port: 3389, Address: "0.0.0.0", Process: "svchost.exe"}, {Proto: "udp", Port: 5353, Address: "::"}},
		StoppedAuto:    []string{"gupdate"}}
	if err := e.st.SaveInventory(ctx, d.ID, inv); err != nil {
		t.Fatal(err)
	}
	_, b := apiCall(e, ro, "GET", "/api/v1/devices/"+id, "")
	var ans struct {
		Device struct {
			BootTime *time.Time `json:"boot_time"`
			Uptime   int64      `json:"uptime_seconds"`
		}
		Inventory struct {
			ListeningPorts []proto.ListenPort `json:"listening_ports"`
			StoppedAuto    []string           `json:"stopped_auto"`
		}
	}
	if err := json.Unmarshal([]byte(b), &ans); err != nil {
		t.Fatal(err)
	}
	if ans.Device.BootTime == nil || !ans.Device.BootTime.Equal(boot) || ans.Device.Uptime < 3*3600-60 || ans.Device.Uptime > 3*3600+600 {
		t.Errorf("boot time and uptime: %s", b)
	}
	if len(ans.Inventory.ListeningPorts) != 2 || ans.Inventory.ListeningPorts[0].Process != "svchost.exe" || len(ans.Inventory.StoppedAuto) != 1 {
		t.Errorf("inventory lists: %s", b)
	}
	// The device page shows the ports.
	page := admin.get("/devices/" + id).body
	for _, want := range []string{"Listening ports", "3389", "svchost.exe", "5353"} {
		if !strings.Contains(page, want) {
			t.Errorf("device page lacks %q", want)
		}
	}
	// Offline: no uptime.
	_, b = apiCall(e, ro, "GET", "/api/v1/devices/"+itoa(offline.ID), "")
	if strings.Contains(b, "uptime_seconds") {
		t.Errorf("uptime of an offline device: %s", b)
	}
}
