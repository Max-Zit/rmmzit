package web

import (
	"context"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/testdb"
)

// restartEnv is a server with a deadline-restart policy (1 day) and devices
// that are not connected.
type restartEnv struct {
	t   *testing.T
	ctx context.Context
	st  *store.Store
	srv *Server
	mu  sync.Mutex // background work of the server reads the clock
	now time.Time  // set with setNow
	pid int64
}

func (e *restartEnv) setNow(t time.Time) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = t
}

func (e *restartEnv) clock() time.Time {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.now
}

func newRestartEnv(t *testing.T) *restartEnv {
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	srv, err := New(ctx, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	e := &restartEnv{t: t, ctx: ctx, st: st, srv: srv, now: time.Date(2026, 12, 14, 10, 0, 0, 0, time.Local)} // a Monday
	srv.SetClock(e.clock)
	st.SetClock(e.clock)
	p := &store.Policy{Name: "Restarts", Settings: []byte(`{"updates":{"mode":"off","restart_mode":"deadline","deadline_days":1}}`), UpdatedBy: "admin"}
	if err := st.SavePolicy(ctx, p); err != nil {
		t.Fatal(err)
	}
	e.pid = p.ID
	return e
}

func (e *restartEnv) device(name string) *store.Device {
	c, _ := e.st.CreateCustomer(e.ctx, name+" Ltd", "")
	site, _ := e.st.CreateSite(e.ctx, c, "Main", "", "")
	tok, _ := e.st.CreateEnrollToken(e.ctx, site, "t", "admin", time.Hour, 1)
	d, err := e.st.EnrollDevice(e.ctx, tok, []byte(strings.Repeat(name[:1], 32)), name, "", "Windows", "0.25.0", "10.0.0.1")
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.Assign(e.ctx, "device", d.ID, e.pid, "admin"); err != nil {
		e.t.Fatal(err)
	}
	e.report(d, true)
	return d
}

// report stores a scan made now.
func (e *restartEnv) report(d *store.Device, reboot bool) {
	if _, err := e.st.SavePatchReport(e.ctx, d.ID, &proto.PatchReport{State: proto.PatchIdle, ScannedAt: e.now, RebootRequired: reboot}); err != nil {
		e.t.Fatal(err)
	}
}

// at sets the clock and runs the restart loop.
func (e *restartEnv) at(t time.Time) {
	e.setNow(t)
	e.srv.RunRestarts(e.ctx)
}

// restarts counts the forced restarts queued for d.
func (e *restartEnv) restarts(d *store.Device) int {
	var n int
	if err := e.st.Pool().QueryRow(e.ctx, `SELECT count(*) FROM device_tasks WHERE device_id=$1 AND kind='power'`, d.ID).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// ran marks the queued restarts of d as done and the device as booted at
// boot, with a scan a few minutes later that still asks for a restart.
func (e *restartEnv) ran(d *store.Device, boot time.Time) {
	if _, err := e.st.Pool().Exec(e.ctx, `UPDATE device_tasks SET status='done' WHERE device_id=$1 AND status='queued'`, d.ID); err != nil {
		e.t.Fatal(err)
	}
	if err := e.st.AgentHeartbeat(e.ctx, d.ID, proto.Heartbeat{BootTime: boot}); err != nil {
		e.t.Fatal(err)
	}
	e.setNow(boot.Add(5 * time.Minute))
	e.report(d, true)
}

func (e *restartEnv) stopAudits(d *store.Device) int {
	var n int
	if err := e.st.Pool().QueryRow(e.ctx, `SELECT count(*) FROM audit_log WHERE action='restart.request' AND target=$1 AND detail LIKE '%not restarted automatically again%'`,
		"device:"+strconv.FormatInt(d.ID, 10)).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func dec(d int, h, m int) time.Time { return time.Date(2026, 12, d, h, m, 0, 0, time.Local) }

// A device that is off at its deadline still gets the forced restart (the
// task waits until it comes on), no second one while that one waits, none
// again on the day it restarted, and at most two per request; then an audit
// entry and the Policy tab say it is left to people. A new request starts
// again.
func TestForcedRestartLimit(t *testing.T) {
	e := newRestartEnv(t)
	d := e.device("pc1")
	e.at(dec(14, 10, 0)) // request, deadline Tuesday 10:00
	reqs, _ := e.st.RestartRequests(e.ctx)
	if _, ok := reqs[d.ID]; !ok {
		t.Fatal("no restart request")
	}
	e.at(dec(15, 9, 59))
	if n := e.restarts(d); n != 0 {
		t.Fatalf("%d restarts before the deadline", n)
	}
	e.at(dec(15, 10, 0))
	e.at(dec(15, 10, 1))
	if n := e.restarts(d); n != 1 {
		t.Fatalf("offline at the deadline: %d restarts queued, want 1", n)
	}
	e.at(dec(16, 0, 5)) // the next day, the first one still waits for the device
	if n := e.restarts(d); n != 1 {
		t.Fatalf("a second restart while the first waits: %d", n)
	}
	e.ran(d, dec(16, 0, 20)) // the device came on and restarted; it still needs one
	e.at(dec(16, 1, 0))
	e.at(dec(16, 23, 59))
	if n := e.restarts(d); n != 1 {
		t.Fatalf("forced again on the day of the restart: %d", n)
	}
	e.at(dec(17, 0, 1))
	if n := e.restarts(d); n != 2 {
		t.Fatalf("second forced restart: %d", n)
	}
	e.ran(d, dec(17, 0, 15))
	e.at(dec(18, 0, 1))
	e.at(dec(19, 0, 1))
	if n := e.restarts(d); n != 2 {
		t.Fatalf("more than %d forced restarts: %d", maxForcedRestarts, n)
	}
	if n := e.stopAudits(d); n != 1 {
		t.Fatalf("%d audit entries for giving up", n)
	}
	reqs, _ = e.st.RestartRequests(e.ctx)
	if !e.srv.restartsGivenUp(e.ctx, reqs[d.ID]) {
		t.Fatal("the Policy tab does not show that the restarts were given up")
	}
	// Fixed by hand: the request goes; a new one is forced again.
	e.setNow(dec(19, 9, 0))
	e.report(d, false)
	e.at(dec(19, 9, 1))
	if reqs, _ := e.st.RestartRequests(e.ctx); len(reqs) != 0 {
		t.Fatal("the request stayed")
	}
	e.setNow(dec(19, 10, 0))
	e.report(d, true)
	e.at(dec(19, 10, 1)) // new request, deadline Sunday 10:01
	reqs, _ = e.st.RestartRequests(e.ctx)
	if e.srv.restartsGivenUp(e.ctx, reqs[d.ID]) {
		t.Fatal("a new request starts as given up")
	}
	e.at(dec(20, 10, 2))
	if n := e.restarts(d); n != 3 {
		t.Fatalf("new request: %d restarts, want 3", n)
	}
}

// The upgrade from 0.24, whose once key was the deadline: a device whose
// deadline is long over and was forced then is not restarted at once by
// the new day key; the next forced restart comes the next day, and it is
// the last one for that request.
func TestForcedRestartUpgrade(t *testing.T) {
	e := newRestartEnv(t)
	d := e.device("pc2")
	e.at(dec(14, 10, 0))
	reqs, _ := e.st.RestartRequests(e.ctx)
	req := reqs[d.ID]
	// 0.24 forced it at the deadline and marked the deadline.
	if _, err := e.st.MarkOnce(e.ctx, "restart:"+strconv.FormatInt(d.ID, 10), req.Deadline); err != nil {
		t.Fatal(err)
	}
	e.at(dec(18, 15, 0)) // the first round after the upgrade, in the afternoon
	e.at(dec(18, 23, 59))
	if n := e.restarts(d); n != 0 {
		t.Fatalf("restarted at once after the upgrade: %d", n)
	}
	e.at(dec(19, 0, 1))
	if n := e.restarts(d); n != 1 {
		t.Fatalf("the next day: %d restarts, want 1", n)
	}
	e.ran(d, dec(19, 0, 15))
	e.at(dec(20, 0, 1))
	e.at(dec(21, 0, 1))
	if n := e.restarts(d); n != 1 {
		t.Fatalf("the old forced restart was not counted: %d", n)
	}
	// A device whose request was not forced by 0.24 yet is forced as usual.
	d2 := e.device("qc3")
	e.at(dec(21, 10, 0))
	e.at(dec(22, 10, 0))
	e.at(dec(22, 10, 1))
	if n := e.restarts(d2); n != 1 {
		t.Fatalf("a request without an old mark: %d restarts", n)
	}
}
