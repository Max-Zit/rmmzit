package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// RunAsUserTokenValid (a waiting script as the user is checked again when
// it runs): only an existing, unexpired token with the option, of an
// enabled account that is at least a technician.
func TestRunAsUserTokenValid(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 21, 12, 0, 0, 0, time.UTC)
	s.SetClock(func() time.Time { return now })
	admin, _ := s.CreateUser(ctx, store.NewUser{Username: "boss", Password: "long enough password", Role: store.RoleAdmin})
	tech, _ := s.CreateUser(ctx, store.NewUser{Username: "tech", Password: "long enough password", Role: store.RoleTechnician})
	valid := func(id int64) bool {
		t.Helper()
		ok, err := s.RunAsUserTokenValid(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	_, opt, err := s.CreateAPITokenWith(ctx, tech, "opt", store.RoleTechnician, 30, store.APITokenOptions{RunAsUser: true})
	if err != nil {
		t.Fatal(err)
	}
	_, plain, _ := s.CreateAPIToken(ctx, tech, "plain", store.RoleTechnician, 30)
	_, short, _ := s.CreateAPITokenWith(ctx, admin, "short", store.RoleAdmin, 1, store.APITokenOptions{RunAsUser: true})
	if !valid(opt.ID) || !valid(short.ID) {
		t.Fatal("valid tokens refused")
	}
	if valid(plain.ID) || valid(999999) || valid(0) {
		t.Fatal("token without the option or a missing token accepted")
	}
	// Expired.
	now = now.Add(48 * time.Hour)
	if valid(short.ID) || !valid(opt.ID) {
		t.Fatal("expiry not checked")
	}
	// The account demoted to read-only, then disabled.
	if err := s.UpdateUser(ctx, tech.ID, "", store.RoleReadOnly, false, false, nil); err != nil {
		t.Fatal(err)
	}
	if valid(opt.ID) {
		t.Fatal("read-only account accepted")
	}
	if err := s.UpdateUser(ctx, tech.ID, "", store.RoleTechnician, false, true, nil); err != nil {
		t.Fatal(err)
	}
	if valid(opt.ID) {
		t.Fatal("disabled account accepted")
	}
	if err := s.UpdateUser(ctx, tech.ID, "", store.RoleTechnician, false, false, nil); err != nil {
		t.Fatal(err)
	}
	if !valid(opt.ID) {
		t.Fatal("re-enabled account refused")
	}
	// Deleted.
	if err := s.DeleteAPIToken(ctx, tech.ID, opt.ID); err != nil {
		t.Fatal(err)
	}
	if valid(opt.ID) {
		t.Fatal("deleted token accepted")
	}
}

// Script runs keep how they ran.
func TestScriptRunAs(t *testing.T) {
	s := open(t)
	ctx := context.Background()
	cid, _ := s.CreateCustomer(ctx, "C", "")
	site, _ := s.CreateSite(ctx, cid, "S", "", "")
	tok, _ := s.CreateEnrollToken(ctx, site, "t", "admin", time.Hour, 1)
	d, err := s.EnrollDevice(ctx, tok, make([]byte, 32), "pc", "", "Windows 11", "0.26.0", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	code := 0
	plain := &store.ScriptRun{DeviceID: d.ID, Username: "a", Shell: "cmd", Script: "x", StartedAt: time.Now(), ExitCode: &code}
	asUser := &store.ScriptRun{DeviceID: d.ID, Username: "a", Shell: "powershell", Script: "y", StartedAt: time.Now(), ExitCode: &code, RunAs: "user", RunAsAccount: `CORP\ana`}
	for _, r := range []*store.ScriptRun{plain, asUser} {
		if err := s.AddScriptRun(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	got, err := s.ScriptRunByID(ctx, asUser.ID)
	if err != nil || got.RunAs != "user" || got.RunAsAccount != `CORP\ana` {
		t.Fatalf("by id: %+v %v", got, err)
	}
	if got, _ := s.ScriptRun(ctx, d.ID, plain.ID); got.RunAs != "" || got.RunAsAccount != "" {
		t.Fatalf("plain: %+v", got)
	}
	list, _ := s.ScriptRuns(ctx, d.ID, nil, 10)
	if len(list) != 2 || list[0].RunAs != "user" || list[0].RunAsAccount != `CORP\ana` || list[1].RunAs != "" {
		t.Fatalf("list: %+v", list)
	}
}
