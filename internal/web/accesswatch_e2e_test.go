package web_test

import (
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// An open terminal or remote desktop keeps working only while its session
// and user may still use the device: a lower role, losing the customer,
// being disabled or signing out each end it.
func TestOpenSessionAccessCheck(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := t.Context()
	d := e.device(t, "pc-watch", "Microsoft Windows 11 Pro")
	tech := e.signedInFor(t, admin, "watchtech", d.CustomerID, "192.168.1.47")

	var u *store.User
	users, _ := e.st.Users(ctx)
	for _, x := range users {
		if x.Username == "watchtech" {
			u = x
		}
	}
	sessions, _ := e.st.UserSessions(ctx, u.ID)
	if len(sessions) == 0 {
		t.Fatal("no session")
	}
	hash := sessions[0].Hash
	check := func(needWrite bool) bool { return e.srv.AccessStillForTest(ctx, hash, d.ID, needWrite) }
	if !check(true) {
		t.Fatal("a valid technician session was refused")
	}

	// Lowered to read-only: a terminal ends, a view-only session may stay.
	_ = e.st.UpdateUser(ctx, u.ID, "", store.RoleReadOnly, false, false, []int64{d.CustomerID})
	if check(true) || !check(false) {
		t.Fatal("role drop not seen")
	}
	// Without the device's customer: ends.
	_ = e.st.UpdateUser(ctx, u.ID, "", store.RoleTechnician, false, false, nil)
	if check(false) {
		t.Fatal("lost customer not seen")
	}
	_ = e.st.UpdateUser(ctx, u.ID, "", store.RoleTechnician, false, false, []int64{d.CustomerID})
	if !check(true) {
		t.Fatal("restored user refused")
	}
	tech.post("/logout")
	if check(false) {
		t.Fatal("signed-out session kept the connection")
	}
	// Disabled: ends (a fresh session, so only the disabling counts).
	_, x, err := e.st.CreateSession(ctx, u.ID, store.StageFull, time.Hour, "192.168.1.47", "test")
	if err != nil {
		t.Fatal(err)
	}
	hash = x.Hash
	if !check(true) {
		t.Fatal("fresh session refused")
	}
	_ = e.st.UpdateUser(ctx, u.ID, "", store.RoleTechnician, false, true, []int64{d.CustomerID})
	if check(false) {
		t.Fatal("disabled user kept the connection")
	}
}
