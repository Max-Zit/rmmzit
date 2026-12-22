package web

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/testdb"
)

// Work queued by an API token does not run after the token was deleted;
// work of an existing or expired token, and without one, does.
func TestWorkOfDeletedToken(t *testing.T) {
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
	cust, _ := st.CreateCustomer(ctx, "Token Ltd", "")
	site, _ := st.CreateSite(ctx, cust, "Shop", "", "")
	etok, _ := st.CreateEnrollToken(ctx, site, "", "admin", time.Hour, 1)
	d, err := st.EnrollDevice(ctx, etok, make([]byte, 32), "pc", "", "Windows", "0.27.0", "192.168.1.50")
	if err != nil {
		t.Fatal(err)
	}
	var uid, live, expired, gone int64
	if err := st.Pool().QueryRow(ctx, `INSERT INTO users(username, password_hash, role, all_customers) VALUES('tina', 'x', 'technician', true) RETURNING id`).Scan(&uid); err != nil {
		t.Fatal(err)
	}
	mk := func(name string, end time.Duration, id *int64) {
		t.Helper()
		if err := st.Pool().QueryRow(ctx, `INSERT INTO api_tokens(user_id, name, role, token_hash, created_at, expires_at) VALUES($1, $2, 'technician', $3, now(), $4) RETURNING id`,
			uid, name, []byte(name), time.Now().Add(end)).Scan(id); err != nil {
			t.Fatal(err)
		}
	}
	mk("live", time.Hour, &live)
	mk("expired", -time.Hour, &expired)
	mk("gone", time.Hour, &gone)
	if _, err := st.Pool().Exec(ctx, `DELETE FROM api_tokens WHERE id=$1`, gone); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		id   *int64
		run  bool
	}{{"console", nil, true}, {"live", &live, true}, {"expired", &expired, true}, {"gone", &gone, false}} {
		c := context.WithValue(ctx, ctxAPITokenKey{}, (*store.APIToken)(nil))
		if tc.id != nil {
			c = context.WithValue(ctx, ctxAPITokenKey{}, &store.APIToken{ID: *tc.id})
		}
		q, err := srv.queueTask(c, d, `tina (API token "x")`, "release", "Release", nil, struct{}{})
		if err != nil {
			t.Fatal(err)
		}
		task, err := st.Task(ctx, q.ID)
		if err != nil || (task.TokenID == nil) != (tc.id == nil) || (tc.id != nil && *task.TokenID != *tc.id) {
			t.Fatalf("%s: token of the task %v, %v", tc.name, task, err)
		}
		_, err = srv.taskBody(ctx, task)
		if refused := err == errTokenGone; refused == tc.run {
			t.Fatalf("%s: task: %v", tc.name, err)
		}
		// A job: the claimed run carries the token, and a deleted one ends it.
		j := &store.ScriptJob{Name: tc.name, Shell: "powershell", Body: "hostname", Timeout: 60, CreatedBy: "tina", ExpiresAt: time.Now().Add(time.Hour), TokenID: tc.id}
		if err := st.CreateJob(ctx, j, []int64{d.ID}); err != nil {
			t.Fatal(err)
		}
		runs, err := st.ClaimJobRuns(ctx, []int64{d.ID}, 10)
		if err != nil || len(runs) != 1 || (runs[0].TokenID == nil) != (tc.id == nil) {
			t.Fatalf("%s: runs %+v %v", tc.name, runs, err)
		}
		srv.runJob(runs[0])
		var status string
		if err := st.Pool().QueryRow(ctx, `SELECT status FROM script_job_devices WHERE job_id=$1`, j.ID).Scan(&status); err != nil {
			t.Fatal(err)
		}
		if (status == "expired") == tc.run {
			t.Fatalf("%s: job run %s", tc.name, status)
		}
	}
}

func TestReservedUsername(t *testing.T) {
	for _, n := range []string{"system", "System", "SYSTEM"} {
		if store.ValidUsername(n) == nil {
			t.Fatalf("%q accepted", n)
		}
	}
	if err := store.ValidUsername("systems"); err != nil {
		t.Fatal(err)
	}
}
