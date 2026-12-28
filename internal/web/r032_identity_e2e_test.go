package web_test

import (
	"context"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// Two first administrators at the same moment: one of them.
func TestSetupOnce(t *testing.T) {
	e := newEnv(t)
	var wg sync.WaitGroup
	for i := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			e.client("192.168.1."+itoa(int64(20+i))).post("/setup", "token", e.setup, "username", "admin"+itoa(int64(i)), "password", "admin password 123", "password2", "admin password 123")
		}()
	}
	wg.Wait()
	if n, _ := e.st.UserCount(context.Background()); n != 1 {
		t.Fatalf("%d administrators", n)
	}
	// Also below the page: the store makes the first one only once.
	if _, err := e.st.CreateUser(context.Background(), store.NewUser{Username: "late", Password: "admin password 123", Role: store.RoleAdmin, First: true}); err != store.ErrNotFirst {
		t.Fatal(err)
	}
}

// An open browser alone makes no new way into the console.
func TestUserFormsAskAgain(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	admin.post("/users", "username", "tech", "password", "tech password 123", "role", "technician", "all_customers", "1")
	id := func(name string) string {
		var n int64
		_ = e.st.Pool().QueryRow(ctx, `SELECT id FROM users WHERE username=$1`, name).Scan(&n)
		return itoa(n)
	}
	tech := id("tech")
	if tech == "0" {
		t.Fatal("not created")
	}
	state := func() (s string) {
		_ = e.st.Pool().QueryRow(ctx, `SELECT count(*) || max(role) || max(password_hash) || bool_or(totp_enabled) || (SELECT count(*) FROM settings WHERE key IN ('sso','ldap')) FROM users WHERE username<>'admin'`).Scan(&s)
		return s
	}
	was := state()
	for _, wrong := range []string{"", "not the password"} {
		for _, f := range [][]string{
			{"/users", "username", "eve", "password", "eve password 1234", "role", "admin"},
			{"/users/" + tech, "role", "admin"},
			{"/users/" + tech + "/password", "password", "eve password 1234"},
			{"/users/" + tech + "/reset-2fa"},
			{"/settings/ldap", "url", "ldaps://dc.example.com", "default_role", "admin"},
			{"/settings/sso", "protocol", "", "default_role", "admin"},
		} {
			r := admin.post(f[0], append(f[1:], "confirm", wrong)...)
			if r.code == http.StatusSeeOther && strings.HasPrefix(r.loc, "/login") {
				t.Fatal("session ended")
			}
			if got := state(); got != was {
				t.Fatalf("%s changed something with %q", f[0], wrong)
			}
			e.srv.ClearGuardForTest()
		}
	}
	// Fewer rights need no answer.
	if r := admin.post("/users/"+tech, "role", "readonly", "confirm", ""); r.code != http.StatusSeeOther {
		t.Fatalf("fewer rights: %d", r.code)
	}
	if r := admin.post("/users/"+tech, "role", "admin"); r.code != http.StatusSeeOther {
		t.Fatalf("with the password: %d", r.code)
	}
	// One's own password only under My account.
	if r := admin.post("/users/"+id("admin")+"/password", "password", "eve password 1234"); r.code != http.StatusBadRequest {
		t.Fatalf("own password: %d", r.code)
	}
}

// A FullZit that is also the identity provider does not decide about its
// own requests.
func TestOwnFullZitDoesNotApprove(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	if err := e.st.SetSetting(ctx, "sso", map[string]any{"protocol": "oidc", "issuer": "https://fullzit.example.com"}); err != nil {
		t.Fatal(err)
	}
	u, err := e.st.UpsertDirectoryUser(ctx, store.DirectoryUser{Source: "sso", Username: "sso.admin", Role: store.RoleAdmin, AllCustomers: true})
	if err != nil {
		t.Fatal(err)
	}
	var adminID int64
	_ = e.st.Pool().QueryRow(ctx, `SELECT id FROM users WHERE username='admin'`).Scan(&adminID)
	conn, _, _, _, err := e.st.Connect(ctx, store.ConnectionGrant{Origin: "https://fullzit.example.com", Name: "FullZit", TokenName: "FullZit", Approver: adminID, Actions: true})
	if err != nil {
		t.Fatal(err)
	}
	d := e.device(t, "dc1", "Windows Server 2025")
	var task int64
	if err := e.st.Pool().QueryRow(ctx, `INSERT INTO device_tasks(device_id, kind, title, args, status, created_by, created_at, expires_at, token_id)
		VALUES($1,'power','Restart','{}','pending_approval','admin',$2,$3,(SELECT max(id) FROM api_tokens WHERE connection_id=$4)) RETURNING id`,
		d.ID, e.clock(), e.clock().Add(time.Hour), conn.ID).Scan(&task); err != nil {
		t.Fatal(err)
	}
	status := func() (s string) {
		_ = e.st.Pool().QueryRow(ctx, `SELECT status FROM device_tasks WHERE id=$1`, task).Scan(&s)
		return s
	}
	c := e.directoryClient(t, u, "192.168.1.30")
	if r := c.post("/approvals/"+itoa(task), "answer", "approve"); !strings.Contains(r.body, "through the FullZit") || status() != "pending_approval" {
		t.Fatalf("own request: %d %s", r.code, status())
	}
	if r := admin.post("/approvals/"+itoa(task), "answer", "approve", "confirm", "admin password 123"); strings.Contains(r.body, "through the FullZit") {
		t.Fatal("another administrator is refused")
	}
}
