package web_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/store"
)

// The directory refuses its service account: users do not get blocked for
// it and do not see the reason; administrators find it in the audit log.
func TestLDAPServiceAccountRefused(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	e.srv.SetLDAPDownForTest()
	if err := e.st.SetSetting(ctx, "ldap", map[string]any{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	c := e.client("10.8.0.7")
	for range 12 {
		r := c.post("/login", "username", "ana", "password", "her right password")
		if r.code != http.StatusServiceUnavailable || strings.Contains(r.body, "data 532") {
			t.Fatalf("%d %s", r.code, r.body)
		}
	}
	if r := c.post("/login", "username", "admin", "password", "admin password 123"); r.code != http.StatusSeeOther {
		t.Fatalf("a local administrator from the same address: %d", r.code)
	}
	es, _ := e.st.AuditEntries(ctx, store.AuditFilter{Query: "data 532", Limit: 5})
	if len(es) == 0 {
		t.Fatal("the reason is not in the audit log")
	}
}

// Many wrong passwords sent at once from one address: the limit holds.
func TestLoginBurst(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	const n = 30
	codes := make(chan int, n)
	for range n {
		go func() {
			codes <- e.client("10.9.0.9").post("/login", "username", "admin", "password", "wrong password 1").code
		}()
	}
	wrong := 0
	for range n {
		if <-codes == http.StatusUnauthorized {
			wrong++
		}
	}
	if wrong > 5+2 { // five attempts, and those checked together with the last one
		t.Fatalf("%d passwords were checked", wrong)
	}
}

// A technician who lost a customer no longer sees its devices in old jobs.
func TestJobHidesLostCustomer(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	c1, _ := e.st.CreateCustomer(ctx, "Kept Ltd", "")
	c2, _ := e.st.CreateCustomer(ctx, "Lost Ltd", "")
	d1, d2 := e.deviceIn(t, c1, "PC-KEPT"), e.deviceIn(t, c2, "PC-LOST")
	tc := e.signedInFor(t, admin, "tech", c1, "192.168.1.40")
	j := &store.ScriptJob{Name: "old job", Shell: "sh", Body: "true", Timeout: 60, CreatedBy: "tech", ExpiresAt: e.clock().Add(3600e9)}
	if err := e.st.CreateJob(ctx, j, []int64{d1.ID, d2.ID}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"", "?format=csv"} {
		if b := tc.get("/jobs/" + itoa(j.ID) + p).body; !strings.Contains(b, "PC-KEPT") || strings.Contains(b, "PC-LOST") {
			t.Errorf("job%s: %v %v", p, strings.Contains(b, "PC-KEPT"), strings.Contains(b, "PC-LOST"))
		}
		if b := admin.get("/jobs/" + itoa(j.ID) + p).body; !strings.Contains(b, "PC-LOST") {
			t.Errorf("the administrator misses a device")
		}
	}
}
