package web

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// online connects d to the server; without a command key every command fails
// at once.
func (e *restartEnv) online(d *store.Device) {
	e.srv.hub.mu.Lock()
	defer e.srv.hub.mu.Unlock()
	e.srv.hub.conns[d.ID] = &agentConn{deviceID: d.ID, ctx: e.ctx, calls: newCallSet(), msgBudget: &msgBudget{}}
}

func (e *restartEnv) policy(settings string) {
	e.t.Helper()
	p, err := e.st.Policy(e.ctx, e.pid)
	if err != nil {
		e.t.Fatal(err)
	}
	p.Settings = []byte(settings)
	if err := e.st.SavePolicy(e.ctx, p); err != nil {
		e.t.Fatal(err)
	}
	e.srv.policiesChanged()
}

func (e *restartEnv) sql(q string, args ...any) {
	e.t.Helper()
	if _, err := e.st.Pool().Exec(e.ctx, q, args...); err != nil {
		e.t.Fatal(err)
	}
}

func (e *restartEnv) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.st.Pool().QueryRow(e.ctx, q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// idle waits until no task of d is queued or running.
func (e *restartEnv) idle(d *store.Device) {
	e.t.Helper()
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if n, err := e.st.ActiveTasks(e.ctx, d.ID); err == nil && n == 0 {
			return
		}
	}
	e.t.Fatal("tasks still active")
}

const nightPolicy = `{"updates":{"mode":"all","restart_mode":"deadline","deadline_days":1,"in_window":true},"app_updates":{"winget":true,"in_window":true},"maintenance":{"windows":[{"days":[0,1,2,3,4,5,6],"start":1320,"hours":2}]}}`

// At the start of a window the installations come first, then the restart;
// and nothing is installed between the order and the restart.
func TestInstallAndRestartDoNotMeet(t *testing.T) {
	e := newRestartEnv(t)
	e.policy(nightPolicy)
	d := e.device("night")
	e.online(d)
	report := func() {
		if _, err := e.st.SavePatchReport(e.ctx, d.ID, &proto.PatchReport{State: proto.PatchIdle, ScannedAt: e.now, RebootRequired: true,
			Updates: []proto.PatchUpdate{{ID: "11111111-2222-3333-4444-555555555555", Title: "KB1", Categories: []string{"Security Updates"}}}}); err != nil {
			t.Fatal(err)
		}
	}
	report()
	installs := func() int {
		return e.count(`SELECT count(*) FROM device_tasks WHERE device_id=$1 AND kind IN ('patch.install','apps.update')`, d.ID)
	}
	e.at(dec(14, 10, 0)) // the request
	e.at(dec(15, 22, 0)) // the restart loop is first in the window
	if n := e.restarts(d); n != 0 {
		t.Fatalf("restart ordered before the installations of the window: %d", n)
	}
	e.srv.RunPatchSchedule(e.ctx)
	e.srv.RunAppUpdates(e.ctx)
	if n := installs(); n != 2 {
		t.Fatalf("%d installations, want 2", n)
	}
	e.idle(d)
	// While the device installs, no restart.
	e.sql(`UPDATE device_patches SET report=jsonb_set(report, '{state}', '"installing"') WHERE device_id=$1`, d.ID)
	e.at(dec(15, 22, 1))
	if n := e.restarts(d); n != 0 {
		t.Fatal("restart during an installation")
	}
	e.sql(`UPDATE device_patches SET report=jsonb_set(report, '{state}', '"idle"') WHERE device_id=$1`, d.ID)
	e.at(dec(15, 22, 2))
	if n := e.restarts(d); n != 1 {
		t.Fatalf("%d restarts after the installations, want 1", n)
	}
	// The restart was given to the device: installations wait for it.
	e.idle(d)
	e.sql(`UPDATE device_tasks SET status='done', finished_at=$2 WHERE device_id=$1 AND kind='power'`, d.ID, e.now)
	e.sql(`UPDATE device_patches SET auto_install_on=NULL WHERE device_id=$1`, d.ID)
	e.sql(`DELETE FROM policy_marks WHERE key LIKE 'apps:%'`)
	e.setNow(dec(15, 22, 5))
	e.srv.RunPatchSchedule(e.ctx)
	e.srv.RunAppUpdates(e.ctx)
	if n := installs(); n != 2 {
		t.Fatalf("installations started before the ordered restart: %d", n)
	}
	if err := e.st.AgentHeartbeat(e.ctx, d.ID, proto.Heartbeat{BootTime: dec(15, 22, 13)}); err != nil {
		t.Fatal(err)
	}
	e.setNow(dec(15, 22, 14))
	e.srv.RunPatchSchedule(e.ctx)
	e.srv.RunAppUpdates(e.ctx)
	if n := installs(); n != 4 {
		t.Fatalf("%d installations after the restart, want 4", n)
	}
	e.idle(d)
}

// Program updates wait for the restart the installation before them asked for.
func TestAppsAfterRestartOfInstallation(t *testing.T) {
	e := newRestartEnv(t)
	d := e.device("wait")
	old := restartPoll
	restartPoll = 10 * time.Millisecond
	t.Cleanup(func() { restartPoll = old })
	run := proto.PatchInstallRun{By: "automatic", Finished: e.now, RebootRequired: true, Rebooting: true}
	if _, err := e.st.SavePatchReport(e.ctx, d.ID, &proto.PatchReport{State: proto.PatchIdle, ScannedAt: e.now, Install: &run}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- e.srv.afterRestart(e.ctx, d) }()
	select {
	case err := <-done:
		t.Fatal("did not wait for the restart", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := e.st.AgentHeartbeat(e.ctx, d.ID, proto.Heartbeat{BootTime: run.Finished.Add(6 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("still waits after the restart")
	}
}

// A policy's restart that waited for the device: not when it has started
// since, and not into an installation; then it is decided again.
func TestWaitingRestart(t *testing.T) {
	e := newRestartEnv(t)
	d := e.device("monday")
	task := &store.DeviceTask{DeviceID: d.ID, Kind: "power", Title: "Restart in %s seconds", TitleArgs: []string{"600"}, Args: []byte(`{"action":"restart","delay":600}`), CreatedBy: "policy Restarts", ExpiresAt: e.now.Add(24 * time.Hour)}
	if err := e.st.AddTask(e.ctx, task); err != nil {
		t.Fatal(err)
	}
	run := func(by string) (taskOutcome, error) {
		x, err := e.st.Device(e.ctx, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		y := *task
		y.CreatedBy = by
		return taskPower(e.srv, e.ctx, x, &y)
	}
	if _, err := run("policy Restarts"); !errors.Is(err, ErrOffline) {
		t.Fatalf("a restart that is still needed: %v", err)
	}
	e.sql(`UPDATE device_patches SET report=jsonb_set(report, '{state}', '"installing"') WHERE device_id=$1`, d.ID)
	if _, err := run("policy Restarts"); !errors.Is(err, errNotNow) {
		t.Fatalf("restart into an installation: %v", err)
	}
	if err := e.st.AgentHeartbeat(e.ctx, d.ID, proto.Heartbeat{BootTime: e.now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if o, err := run("policy Restarts"); err != nil || !o.OK || !strings.HasPrefix(o.Result, "Not restarted") {
		t.Fatalf("restart after the device started: %+v %v", o, err)
	}
	if _, err := run("ana"); !errors.Is(err, ErrOffline) {
		t.Fatalf("a restart ordered by a person was dropped: %v", err)
	}
	// Given back: expired in the next round, with the marks of the restart.
	id := strconv.FormatInt(d.ID, 10)
	for _, k := range []string{"restart:", "restart1:", "restartlate:"} {
		if err := e.st.Mark(e.ctx, k+id); err != nil {
			t.Fatal(err)
		}
	}
	e.sql(`UPDATE device_tasks SET status='running', started_at=$2 WHERE id=$1`, task.ID, e.now)
	if err := e.st.ReleaseTask(e.ctx, task.ID, errNotNow.Error()); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ExpireTasks(e.ctx, false); err != nil {
		t.Fatal(err)
	}
	if x, err := e.st.Task(e.ctx, task.ID); err != nil || x.Status != "expired" || x.Result == "" {
		t.Fatalf("%+v %v", x, err)
	}
	if n := e.count(`SELECT count(*) FROM policy_marks WHERE key LIKE 'restart%'`); n != 0 {
		t.Fatalf("%d marks left of a restart that did not run", n)
	}
}

// Work that counts as running although nothing runs it does not hold up its
// device for ever.
func TestLostResults(t *testing.T) {
	e := newRestartEnv(t)
	d := e.device("lost")
	lib := &store.LibScript{Name: "x", Shell: "powershell", Body: "hostname", Timeout: 60}
	if err := e.st.SaveLibScript(e.ctx, lib); err != nil {
		t.Fatal(err)
	}
	j := &store.ScriptJob{ScriptID: &lib.ID, Name: "x", Shell: "powershell", Body: "hostname", Timeout: 60, CreatedBy: "admin", ExpiresAt: e.now.Add(time.Hour)}
	if err := e.st.CreateJob(e.ctx, j, []int64{d.ID}); err != nil {
		t.Fatal(err)
	}
	var ids []int64
	for range 2 {
		x := &store.DeviceTask{DeviceID: d.ID, Kind: "script", Title: "x", CreatedBy: "admin", ExpiresAt: e.now.Add(time.Hour)}
		if err := e.st.AddTask(e.ctx, x); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, x.ID)
	}
	e.sql(`UPDATE device_tasks SET status='running', started_at=$1`, e.now)
	e.sql(`UPDATE script_job_devices SET status='running', updated_at=$1`, e.now)
	e.srv.tasks.add(ids[1], func(error) {}) // this one has a runner
	status := func(id int64) string {
		x, err := e.st.Task(e.ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return x.Status
	}
	e.srv.DispatchTasks(e.ctx)
	e.srv.DispatchJobs(e.ctx)
	if status(ids[0]) != "running" || e.count(`SELECT count(*) FROM script_job_devices WHERE status='running'`) != 1 {
		t.Fatal("closed at once")
	}
	e.setNow(e.now.Add(lostAfter + time.Second))
	e.srv.jobs.live = map[[2]int64]bool{{j.ID, d.ID}: true}
	e.srv.DispatchTasks(e.ctx)
	e.srv.DispatchJobs(e.ctx)
	if status(ids[0]) != "failed" || status(ids[1]) != "running" || e.count(`SELECT count(*) FROM script_job_devices WHERE status='running'`) != 1 {
		t.Fatalf("%s %s", status(ids[0]), status(ids[1]))
	}
	e.srv.jobs.live = nil
	e.srv.DispatchJobs(e.ctx)
	if e.count(`SELECT count(*) FROM script_job_devices WHERE status='failed'`) != 1 {
		t.Fatal("a job run without a runner stays running")
	}
	// A short failure of the database does not lose the result.
	old := againAfter
	againAfter = []time.Duration{time.Millisecond, time.Millisecond}
	t.Cleanup(func() { againAfter = old })
	n := 0
	if err := again(func() error {
		if n++; n < 3 {
			return errors.New("down")
		}
		return nil
	}); err != nil || n != 3 {
		t.Fatal(n, err)
	}
}

// Scripts of policies and schedules run only where their shell exists, once
// per time slot whatever is removed from the list, and a slot whose job
// could not be stored is tried again.
func TestAutomationsAndSchedules(t *testing.T) {
	e := newRestartEnv(t)
	win, lin := e.device("win"), e.device("lin")
	e.sql(`UPDATE devices SET os='Debian GNU/Linux 12' WHERE id=$1`, lin.ID)
	var sid [2]int64
	for i := range sid {
		x := &store.LibScript{Name: "s" + strconv.Itoa(i), Shell: "powershell", Body: "hostname", Timeout: 60}
		if err := e.st.SaveLibScript(e.ctx, x); err != nil {
			t.Fatal(err)
		}
		sid[i] = x.ID
	}
	run := func(i int) string {
		return `{"script_id":` + strconv.FormatInt(sid[i], 10) + `,"days":[1],"minute":600}`
	}
	jobs := func() int { return e.count(`SELECT count(*) FROM script_jobs`) }
	devices := func() int { return e.count(`SELECT count(DISTINCT device_id) FROM script_job_devices`) }
	e.policy(`{"automations":{"runs":[` + run(0) + `,` + run(1) + `]}}`)
	e.setNow(dec(14, 10, 1)) // Monday
	// 0.31 marked the position in the list.
	if _, err := e.st.MarkOnce(e.ctx, "automation:"+strconv.FormatInt(e.pid, 10)+":0:"+strconv.FormatInt(sid[0], 10), dec(14, 10, 0)); err != nil {
		t.Fatal(err)
	}
	e.sql(`ALTER TABLE script_job_devices RENAME TO gone`)
	e.srv.RunPolicyAutomations(e.ctx)
	e.sql(`ALTER TABLE gone RENAME TO script_job_devices`)
	if n := jobs(); n != 0 {
		t.Fatalf("%d jobs without devices", n)
	}
	e.srv.RunPolicyAutomations(e.ctx)
	if n := jobs(); n != 1 || devices() != 1 {
		t.Fatalf("%d jobs on %d devices, want the second script on the Windows device", n, devices())
	}
	e.policy(`{"automations":{"runs":[` + run(1) + `]}}`)
	e.setNow(dec(14, 10, 4))
	e.srv.RunPolicyAutomations(e.ctx)
	if n := jobs(); n != 1 {
		t.Fatal("ran again because another automation was removed")
	}

	e.sql(`DELETE FROM script_jobs`)
	if err := e.st.AddSchedule(e.ctx, &store.ScriptSchedule{ScriptID: sid[0], Target: store.ScriptTarget{All: true}, Days: []int{1}, Minute: 603, CreatedBy: "admin"}); err != nil {
		t.Fatal(err)
	}
	e.sql(`UPDATE script_schedules SET enabled=true`)
	e.sql(`ALTER TABLE script_job_devices RENAME TO gone`)
	e.srv.RunSchedules(e.ctx)
	e.sql(`ALTER TABLE gone RENAME TO script_job_devices`)
	e.srv.RunSchedules(e.ctx)
	e.srv.RunSchedules(e.ctx)
	if jobs() != 1 || e.count(`SELECT count(*) FROM script_job_devices WHERE device_id=$1`, win.ID) != 1 || devices() != 1 {
		t.Fatalf("schedule: %d jobs on %d devices", jobs(), devices())
	}
}

// The message budget belongs to the device: connecting again gives no new
// one, and costs.
func TestConnectBudget(t *testing.T) {
	h := newHub()
	now := time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)
	n := 0
	for range 1000 {
		if h.budgetOf(1).enter(now) {
			n++
		}
	}
	if n < 10 || n > int(agentBurst/connectCost) {
		t.Fatalf("%d connections at once", n)
	}
	c := &agentConn{msgBudget: h.budgetOf(1)}
	if !c.admit(now, 300) { // the hello of the last one
		t.Fatal("no room for the hello")
	}
	if !h.budgetOf(2).enter(now) {
		t.Fatal("another device pays for it")
	}
	if !h.budgetOf(1).enter(now.Add(time.Minute)) {
		t.Fatal("refused for good")
	}
	// A newer connection ends the wait of an older one.
	old := idleEvery
	idleEvery = time.Millisecond
	t.Cleanup(func() { idleEvery = old })
	s := &Server{hub: h}
	h.conns[1] = &agentConn{deviceID: 1}
	h.callsOf(1).add("busy", make(chan proto.Result))
	if s.waitIdle(1, func() bool { return false }) {
		t.Fatal("waited on")
	}
}

// The installer download waits for a free place and is not cut by the
// server's write limit; a device gets two at most.
func TestPackageDownloadTime(t *testing.T) {
	e := newRestartEnv(t)
	d := e.device("dl")
	dir := t.TempDir()
	e.srv.DownloadsDir = dir
	body := strings.Repeat("installer", 1000)
	if err := errors.Join(os.WriteFile(filepath.Join(dir, AgentMSIName), []byte(body), 0o600),
		os.WriteFile(filepath.Join(dir, "rmmzit-agent-x64.json"), []byte(`{"version":"9.9.9"}`), 0o600)); err != nil {
		t.Fatal(err)
	}
	key := ed25519.PublicKey(strings.Repeat("d", 32))
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{PublicKey: key}}}
		e.srv.handlePackage(w, r)
	}))
	ts.Config.WriteTimeout = 300 * time.Millisecond
	ts.Start()
	defer ts.Close()
	for range cap(packageSlots) {
		packageSlots <- struct{}{}
	}
	var free atomic.Bool
	time.AfterFunc(time.Second, func() {
		free.Store(true)
		for range cap(packageSlots) {
			<-packageSlots
		}
	})
	r, err := http.Get(ts.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	if free.Load() {
		t.Fatal("the answer began only after the wait: agents would have given up")
	}
	if got, err := io.ReadAll(r.Body); err != nil || string(got) != body || !free.Load() {
		t.Fatalf("%d bytes, %v", len(got), err)
	}
	open := func() int {
		e.srv.pkg.mu.Lock()
		defer e.srv.pkg.mu.Unlock()
		return len(e.srv.pkg.downloads)
	}
	for end := time.Now().Add(10 * time.Second); open() != 0 && time.Now().Before(end); {
		time.Sleep(10 * time.Millisecond) // the server is about to end it
	}
	if r.StatusCode != http.StatusOK || r.ContentLength != int64(len(body)) {
		t.Fatalf("%d, %d bytes", r.StatusCode, r.ContentLength)
	}
	a, ok := e.srv.pkg.download(d.ID)
	b, ok2 := e.srv.pkg.download(d.ID)
	if _, third := e.srv.pkg.download(d.ID); !ok || !ok2 || third {
		t.Fatal("downloads of one device", ok, ok2, third)
	}
	a()
	b()
	if len(e.srv.pkg.downloads) != 0 {
		t.Fatal("downloads left")
	}
}

// Devices that do not answer do not hold up the key collection of the others.
func TestBitLockerKeysSilentDevices(t *testing.T) {
	e := newRestartEnv(t)
	old := keysWait
	keysWait = time.Second
	t.Cleanup(func() { keysWait = old })
	_, e.srv.CommandKey, _ = ed25519.GenerateKey(nil)
	ctx, cancel := context.WithCancel(e.ctx)
	defer cancel()
	accepted := make(chan *websocket.Conn, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if ws, err := websocket.Accept(w, r, nil); err == nil {
			accepted <- ws
			<-ctx.Done()
		}
	}))
	defer ts.Close()
	defer cancel()
	const n = 5
	for i := range n {
		d := e.device(string(rune('a'+i)) + "-silent")
		if err := e.st.SaveInventory(e.ctx, d.ID, &proto.Inventory{BitLocker: []proto.BitLocker{{Drive: "C:", Protection: "on"}}}); err != nil {
			t.Fatal(err)
		}
		c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http"), nil)
		if err != nil {
			t.Fatal(err)
		}
		defer c.CloseNow()
		e.srv.hub.conns[d.ID] = &agentConn{deviceID: d.ID, ws: <-accepted, ctx: ctx, cancel: func() {}, calls: e.srv.hub.callsOf(d.ID), msgBudget: &msgBudget{}}
	}
	start := time.Now()
	e.srv.RunBitLocker(e.ctx)
	if took := time.Since(start); took > n*time.Second*7/10 {
		t.Fatalf("one after the other: %s", took)
	}
	if m := e.count(`SELECT count(*) FROM policy_marks WHERE key LIKE 'bitlocker-keys:%'`); m != n {
		t.Fatalf("%d of %d devices asked", m, n)
	}
}

// A restored console does nothing by itself until it is confirmed, and does
// not make up the time slots before that.
func TestRestoredConsoleWaits(t *testing.T) {
	e := newRestartEnv(t)
	// Set first, as at a restore: the server reads it once.
	if err := e.st.SetSetting(e.ctx, store.SettingRestored, restoredSetting{HeldSince: e.now}); err != nil {
		t.Fatal(err)
	}
	d := e.device("restored")
	x := &store.LibScript{Name: "s", Shell: "powershell", Body: "hostname", Timeout: 60}
	if err := e.st.SaveLibScript(e.ctx, x); err != nil {
		t.Fatal(err)
	}
	e.policy(`{"automations":{"runs":[{"script_id":` + strconv.FormatInt(x.ID, 10) + `,"days":[1],"minute":600}]}}`)
	ran := 0
	auto := e.srv.automatic(func(context.Context) { ran++ })
	auto(e.ctx)
	if ran != 0 || !e.srv.held(e.ctx) {
		t.Fatal("automatic work runs on a restored console")
	}
	// Alerts are kept, nothing is sent later.
	if _, _, err := e.st.SyncAlerts(e.ctx, []store.Condition{{DeviceID: d.ID, Kind: AlertOffline, Severity: "critical", Message: "x"}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	e.setNow(dec(14, 10, 3))
	w := httptest.NewRecorder()
	e.srv.handleRestored(w, httptest.NewRequest(http.MethodPost, "http://x/settings/restored", nil))
	if auto(e.ctx); ran != 1 || e.srv.held(e.ctx) {
		t.Fatalf("still held after the confirmation (%d)", w.Code)
	}
	e.srv.RunPolicyAutomations(e.ctx) // the slot of 10:00
	if n := e.count(`SELECT count(*) FROM script_jobs`); n != 0 {
		t.Fatal("a slot from before the confirmation ran")
	}
	// Read again at the next start.
	ForgetRestoredForTest(e.srv)
	if e.srv.held(e.ctx) || !e.srv.slotGone(e.ctx, dec(14, 10, 0)) || e.srv.slotGone(e.ctx, dec(14, 10, 5)) {
		t.Fatal("the state is not kept")
	}
}
