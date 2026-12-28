package web

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Work of a policy belongs to that policy, not to one of the same name:
// after a move to another customer it does not run.
func TestPolicyWorkByID(t *testing.T) {
	e := newRestartEnv(t)
	d := e.device("p")
	set := func(id int64, settings string) {
		t.Helper()
		p, err := e.st.Policy(e.ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		p.Settings = []byte(settings)
		if err := e.st.SavePolicy(e.ctx, p); err != nil {
			t.Fatal(err)
		}
		e.srv.policiesChanged()
	}
	const all = `{"updates":{"mode":"all","restart_mode":"deadline","deadline_days":1},"bitlocker":{"require":true},"automations":{"runs":[{"script_id":7,"days":[1],"minute":60}]}}`
	set(e.pid, all)
	other := e.pid + 1000
	task := func(kind, by string, policy *int64) bool {
		t.Helper()
		ok, err := e.srv.policyStill(e.ctx, &store.DeviceTask{Kind: kind, CreatedBy: by, PolicyID: policy, Args: json.RawMessage("{}")}, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	for _, kind := range []string{"bitlocker.enable", "power"} {
		if !task(kind, "policy Restarts", &e.pid) || !task(kind, "policy Old name", &e.pid) {
			t.Errorf("%s: work of the device's policy refused", kind)
		}
		if task(kind, "policy Restarts", &other) {
			t.Errorf("%s: work of another policy with the same name runs", kind)
		}
		if !task(kind, "policy Restarts", nil) || task(kind, "policy Old name", nil) {
			t.Errorf("%s: work from before the update", kind)
		}
	}
	// Automatic updates (B13).
	if !task("patch.install", "system", &e.pid) || task("patch.install", "system", &other) || !task("patch.install", "system", nil) || !task("patch.install", "ana", nil) {
		t.Error("automatic updates")
	}
	script, gone := int64(7), int64(8)
	job := func(policy, script *int64) bool {
		t.Helper()
		ok, err := e.srv.policyJobStill(e.ctx, store.JobRun{DeviceID: d.ID, CreatedBy: "policy Restarts", Shell: "powershell", PolicyID: policy, ScriptID: script})
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !job(&e.pid, &script) || job(&other, &script) || job(&e.pid, &gone) || job(&e.pid, nil) {
		t.Error("jobs")
	}
	set(e.pid, `{"updates":{"mode":"off"}}`)
	if task("patch.install", "system", &e.pid) || task("bitlocker.enable", "policy Restarts", &e.pid) || job(&e.pid, &script) {
		t.Error("work runs after the policy stopped asking for it")
	}
}

// The ID is stored with the work and read back.
func TestPolicyIDStored(t *testing.T) {
	e := newRestartEnv(t)
	d := e.device("s")
	ctx := withPolicy(e.ctx, &store.Policy{ID: e.pid})
	q, err := e.srv.queueTask(ctx, d, "policy Restarts", "bitlocker.enable", "Switch on BitLocker", nil, struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	if x, err := e.st.Task(e.ctx, q.ID); err != nil || x.PolicyID == nil || *x.PolicyID != e.pid {
		t.Fatalf("task: %+v, %v", x, err)
	}
	lib := &store.LibScript{Name: "x", Shell: "powershell", Body: "hostname", Timeout: 60}
	if err := e.st.SaveLibScript(e.ctx, lib); err != nil {
		t.Fatal(err)
	}
	if err := e.st.CreateJob(e.ctx, &store.ScriptJob{ScriptID: &lib.ID, PolicyID: &e.pid, Name: "x", Shell: "powershell", Body: "hostname", Timeout: 60, CreatedBy: "policy Restarts", ExpiresAt: e.now.Add(time.Hour)}, []int64{d.ID}); err != nil {
		t.Fatal(err)
	}
	runs, err := e.st.ClaimJobRuns(e.ctx, []int64{d.ID}, 1)
	if err != nil || len(runs) != 1 || runs[0].PolicyID == nil || *runs[0].PolicyID != e.pid || runs[0].ScriptID == nil || *runs[0].ScriptID != lib.ID {
		t.Fatalf("job: %+v, %v", runs, err)
	}
}

// A required library package is recognized by its file.
func TestRequiresPackage(t *testing.T) {
	e := newRestartEnv(t)
	p := &store.SoftwarePackage{Name: "Tool", Version: "1", Kind: "msi", FileName: "tool.msi", Size: 5, SuccessCodes: []int{}, SHA256: strings.Repeat("ab", 32), UpdatedBy: "admin"}
	if err := e.st.SaveSoftwarePackage(e.ctx, p); err != nil {
		t.Fatal(err)
	}
	sw := &SoftwarePolicy{Required: []RequiredApp{{Source: "library", ID: "999"}, {Source: "library", ID: strconv.FormatInt(p.ID, 10)}}}
	body := func(sha string) string {
		b, _ := json.Marshal(proto.PackageInstall{Name: "Tool", SHA256: sha})
		return string(b)
	}
	if ok, err := e.srv.requiresPackage(e.ctx, sw, body(p.SHA256)); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if ok, err := e.srv.requiresPackage(e.ctx, sw, body(strings.Repeat("cd", 32))); err != nil || ok {
		t.Fatal(ok, err)
	}
	if ok, err := e.srv.requiresPackage(e.ctx, &SoftwarePolicy{}, body(p.SHA256)); err != nil || ok {
		t.Fatal(ok, err)
	}
}

// A waiting run of a schedule asks again which devices the schedule covers.
func TestScheduleCoversDeviceStill(t *testing.T) {
	e := newRestartEnv(t)
	d, other := e.device("a"), e.device("b")
	lib := &store.LibScript{Name: "x", Shell: "powershell", Body: "hostname", Timeout: 60}
	if err := e.st.SaveLibScript(e.ctx, lib); err != nil {
		t.Fatal(err)
	}
	sc := &store.ScriptSchedule{ScriptID: lib.ID, Days: []int{1}, CreatedBy: "ana", Target: store.ScriptTarget{Customers: []int64{d.CustomerID}}}
	if err := e.st.AddSchedule(e.ctx, sc); err != nil {
		t.Fatal(err)
	}
	still := func(dev, schedule int64) bool {
		ok, err := e.srv.scheduleStill(e.ctx, store.JobRun{DeviceID: dev, ScheduleID: &schedule})
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !still(d.ID, sc.ID) || still(other.ID, sc.ID) || still(d.ID, sc.ID+1) {
		t.Fatal("wrong devices")
	}
	if _, err := e.st.MoveDevice(e.ctx, d.ID, other.SiteID); err != nil {
		t.Fatal(err)
	}
	if still(d.ID, sc.ID) {
		t.Fatal("a moved device still runs the script")
	}
	if _, err := e.st.MoveDevice(e.ctx, d.ID, d.SiteID); err != nil || !still(d.ID, sc.ID) {
		t.Fatal("back again:", err)
	}
	if err := e.st.SetScheduleEnabled(e.ctx, sc.ID, false); err != nil || still(d.ID, sc.ID) {
		t.Fatal("a schedule that is off still runs:", err)
	}
	// Deleting a schedule cancels what still waits.
	j := &store.ScriptJob{ScriptID: &lib.ID, ScheduleID: &sc.ID, Name: "x", Shell: "powershell", Body: "x", Timeout: 60, CreatedBy: "ana", ExpiresAt: e.now.Add(time.Hour)}
	if err := e.st.CreateJob(e.ctx, j, []int64{d.ID}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.DeleteSchedule(e.ctx, sc.ID); err != nil {
		t.Fatal(err)
	}
	if runs, err := e.st.ClaimJobRuns(e.ctx, []int64{d.ID}, 5); err != nil || len(runs) != 0 {
		t.Fatal("a run of a deleted schedule starts:", runs, err)
	}
}

// A reset or disabled account takes its waiting work with it; other
// people's work, schedules and what already runs stay.
func TestAccountResetCancelsWork(t *testing.T) {
	for _, how := range []string{"password", "2fa", "disabled", "own password", "changed"} {
		t.Run(how, func(t *testing.T) {
			e := newRestartEnv(t)
			d := e.device("w")
			ids := map[string]int64{}
			for _, n := range []string{"ana", "ana_b", "boss"} {
				u, err := e.st.CreateUser(e.ctx, store.NewUser{Username: n, DisplayName: n, Password: "Long enough 123!", Role: store.RoleAdmin, AllCustomers: true})
				if err != nil {
					t.Fatal(err)
				}
				ids[n] = u.ID
			}
			add := func(by, status string) int64 {
				x := &store.DeviceTask{DeviceID: d.ID, Kind: "power", Title: "x", CreatedBy: by, Status: status, ExpiresAt: e.now.Add(time.Hour)}
				var err error
				if status == "running" {
					err = e.st.AddRunningTask(e.ctx, x)
				} else {
					err = e.st.AddTask(e.ctx, x)
				}
				if err != nil {
					t.Fatal(err)
				}
				return x.ID
			}
			mine := []int64{add("ana", ""), add(`Ana (API token "x")`, ""), add(`ana (API token "x")`, store.StatusPending)}
			others := []int64{add("ana_b", ""), add("policy ana", ""), add("boss", ""), add("ana", "running")}
			job := func(by string, schedule *int64) int64 {
				j := &store.ScriptJob{Name: "x", Shell: "powershell", Body: "x", Timeout: 60, CreatedBy: by, ScheduleID: schedule, ExpiresAt: e.now.Add(time.Hour)}
				if err := e.st.CreateJob(e.ctx, j, []int64{d.ID}); err != nil {
					t.Fatal(err)
				}
				return j.ID
			}
			lib := &store.LibScript{Name: "x", Shell: "powershell", Body: "hostname", Timeout: 60}
			if err := e.st.SaveLibScript(e.ctx, lib); err != nil {
				t.Fatal(err)
			}
			sc := &store.ScriptSchedule{ScriptID: lib.ID, Days: []int{1}, CreatedBy: "ana"}
			if err := e.st.AddSchedule(e.ctx, sc); err != nil {
				t.Fatal(err)
			}
			myJob, bossJob, schedJob := job("ana", nil), job("boss", nil), job("ana", &sc.ID)

			var err error
			gone := true
			switch how {
			case "password":
				err = e.st.SetPassword(e.ctx, ids["ana"], "Another long 123!", true, "")
			case "2fa":
				err = e.st.ResetTwoFactor(e.ctx, ids["ana"])
			case "disabled":
				err = e.st.UpdateUser(e.ctx, ids["ana"], "Ana", store.RoleAdmin, true, true, nil)
			case "own password":
				gone = false
				_, x, serr := e.st.CreateSession(e.ctx, ids["ana"], store.StageFull, time.Hour, "192.0.2.1", "test")
				if serr != nil {
					t.Fatal(serr)
				}
				err = e.st.SetPassword(e.ctx, ids["ana"], "Another long 123!", false, x.Hash)
			case "changed":
				gone = false
				err = e.st.UpdateUser(e.ctx, ids["ana"], "Ana B", store.RoleAdmin, true, false, nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			for _, id := range mine {
				if x, _ := e.st.Task(e.ctx, id); (x.Status == "cancelled") != gone {
					t.Errorf("task of %s: %s", x.CreatedBy, x.Status)
				}
			}
			for _, id := range others {
				if x, _ := e.st.Task(e.ctx, id); x.Status == "cancelled" {
					t.Errorf("task of %s (%s) cancelled", x.CreatedBy, x.Kind)
				}
			}
			for id, want := range map[int64]bool{myJob: gone, bossJob: false, schedJob: false} {
				var st string
				if err := e.st.Pool().QueryRow(e.ctx, `SELECT status FROM script_job_devices WHERE job_id=$1`, id).Scan(&st); err != nil {
					t.Fatal(err)
				}
				if (st == "cancelled") != want {
					t.Errorf("job %d: %s", id, st)
				}
			}
		})
	}
}
