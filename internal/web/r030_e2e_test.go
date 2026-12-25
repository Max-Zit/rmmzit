package web_test

import (
	"net/http"
	"strings"
	"testing"
)

// The key shown while the second factor is set up belongs to that sign-in:
// somebody who saw one with a stolen password cannot use it for the
// owner's set-up later.
func TestEnrollKeyPerSignIn(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	const pw = "Technician pass 1!"
	admin.post("/users", "username", "tech", "display_name", "Tech", "password", pw, "role", "technician", "all_customers", "1")
	first, second := e.client("192.168.1.20"), e.client("192.168.1.21")
	key := func(c *client) string {
		t.Helper()
		m := secretRE.FindStringSubmatch(c.get("/login/enroll").body)
		if m == nil {
			t.Fatal("no key on the page")
		}
		return m[1]
	}
	for _, c := range []*client{first, second} {
		if r := c.post("/login", "username", "tech", "password", pw); !strings.HasPrefix(r.loc, "/login/enroll") {
			t.Fatalf("sign-in: %d %s", r.code, r.loc)
		}
	}
	a, b := key(first), key(second)
	if a == b {
		t.Fatal("two sign-ins show the same key")
	}
	if key(first) != a {
		t.Fatal("the key changes while it is set up")
	}
	if r := second.post("/login/enroll", "code", e.code(a)); r.code != http.StatusBadRequest {
		t.Fatalf("the key of the other sign-in works: %d", r.code)
	}
	if r := second.post("/login/enroll", "code", e.code(b)); r.code != http.StatusOK || !strings.Contains(r.body, `class="codes"`) {
		t.Fatalf("own key: %d", r.code)
	}
	// The other one is too late: the account has its factor.
	if r := first.post("/login/enroll", "code", e.code(a)); r.code == http.StatusOK {
		t.Fatalf("a second set-up went through: %d", r.code)
	}
}
