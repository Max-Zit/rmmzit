package web

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/testdb"
)

// Queued work runs only while its creator may still manage the device: not
// after the account was disabled, made read-only, deleted or moved away
// from the device's customer. Work of the server itself (automatic
// updates, policies, schedules) runs anyway.
func TestQueuedWorkNeedsItsCreator(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := New(ctx, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	cid, _ := st.CreateCustomer(ctx, "Owner Ltd", "")
	other, _ := st.CreateCustomer(ctx, "Other Ltd", "")
	site, _ := st.CreateSite(ctx, cid, "Main", "", "")
	tok, _ := st.CreateEnrollToken(ctx, site, "t", "admin", time.Hour, 1)
	d, err := st.EnrollDevice(ctx, tok, bytes.Repeat([]byte{5}, 32), "pc", "", "Windows 11", "0.21.0", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	tech := func(name string, customers ...int64) *store.User {
		t.Helper()
		u, err := st.CreateUser(ctx, store.NewUser{Username: name, Password: "a long password 123", Role: store.RoleTechnician, CustomerIDs: customers})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	if _, err := st.CreateUser(ctx, store.NewUser{Username: "admin", Password: "a long password 123", Role: store.RoleAdmin}); err != nil {
		t.Fatal(err)
	}
	active := tech("active", cid)
	disabled := tech("disabled", cid)
	readonly := tech("readonly", cid)
	moved := tech("moved", cid)
	for _, x := range []struct {
		u        *store.User
		role     string
		disabled bool
		cs       []int64
	}{{disabled, store.RoleTechnician, true, []int64{cid}}, {readonly, store.RoleReadOnly, false, []int64{cid}}, {moved, store.RoleTechnician, false, []int64{other}}} {
		if err := st.UpdateUser(ctx, x.u.ID, "", x.role, false, x.disabled, x.cs); err != nil {
			t.Fatal(err)
		}
	}
	for by, want := range map[string]bool{"system": true, "policy Office": true, active.Username: true, active.Username + ` (API token "ci")`: true, disabled.Username + ` (API token "ci")`: false,
		disabled.Username: false, readonly.Username: false, moved.Username: false, "deleted-user": false} {
		if ok, err := srv.creatorMayRun(ctx, by, d); err != nil || ok != want {
			t.Errorf("%s: %v %v", by, ok, err)
		}
	}

	// A task of the disabled user ends as expired, with the reason.
	args, _ := json.Marshal(scriptTask{Shell: "powershell", Script: "hostname", Timeout: 60})
	task := &store.DeviceTask{DeviceID: d.ID, Kind: "script", Title: "Run a %s script", Args: args, CreatedBy: disabled.Username, ExpiresAt: time.Now().Add(time.Hour)}
	if err := st.AddTask(ctx, task); err != nil {
		t.Fatal(err)
	}
	claimed, err := st.ClaimTasks(ctx, []int64{d.ID})
	if err != nil || len(claimed) != 1 {
		t.Fatalf("claim: %v %v", claimed, err)
	}
	srv.runTask(&claimed[0])
	if x, err := st.Task(ctx, task.ID); err != nil || x.Status != "expired" || x.Result != errCreatorGone.Error() {
		t.Fatalf("task: %+v %v", x, err)
	}

	// A job run of a deleted user expires; a scheduled one still runs
	// (here: fails at once, the device is offline).
	jobStatus := func(jobID int64) string {
		t.Helper()
		var s string
		if err := st.Pool().QueryRow(ctx, `SELECT status FROM script_job_devices WHERE job_id=$1 AND device_id=$2`, jobID, d.ID).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	lib := &store.LibScript{Name: "Hostname", Shell: "powershell", Body: "hostname", Timeout: 60}
	if err := st.SaveLibScript(ctx, lib); err != nil {
		t.Fatal(err)
	}
	sched := &store.ScriptSchedule{ScriptID: lib.ID, Days: []int{1}, CreatedBy: "deleted-user", Target: store.ScriptTarget{Devices: []int64{d.ID}}}
	if err := st.AddSchedule(ctx, sched); err != nil {
		t.Fatal(err)
	}
	for _, scheduled := range []bool{false, true} {
		j := &store.ScriptJob{Name: "Hostname", Shell: "powershell", Body: "hostname", Timeout: 60, CreatedBy: "deleted-user", ExpiresAt: time.Now().Add(time.Hour)}
		if scheduled {
			j.ScheduleID = &sched.ID
		}
		if err := st.CreateJob(ctx, j, []int64{d.ID}); err != nil {
			t.Fatal(err)
		}
		runs, err := st.ClaimJobRuns(ctx, []int64{d.ID}, 1)
		if err != nil || len(runs) != 1 || (runs[0].ScheduleID != nil) != scheduled {
			t.Fatalf("claim job: %+v %v", runs, err)
		}
		srv.runJob(runs[0])
		want := "expired"
		if scheduled {
			want = "failed"
		}
		if got := jobStatus(j.ID); got != want {
			t.Fatalf("scheduled %v: run %s", scheduled, got)
		}
	}
}
