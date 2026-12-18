package web_test

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// The "known browser" cookie belongs to one account and ends when the
// password is changed or reset, the second factor is reset, the account is
// disabled or the user signs out everywhere (S4).
func TestKnownBrowserBoundToUser(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	tech, err := e.st.CreateUser(ctx, store.NewUser{Username: "tech", Password: "tech password 123", Role: store.RoleTechnician})
	if err != nil {
		t.Fatal(err)
	}
	techPw := "tech password 123"
	adminPw := "admin password 123"

	// throttle makes a username fail from many addresses (4 × 5 attempts).
	n := 0
	throttle := func(user string) {
		t.Helper()
		for range 20 {
			n++
			e.client(fmt.Sprintf("10.9.%d.%d", n/200, n%200+1)).post("/login", "username", user, "password", "wrong password!")
		}
	}
	// known: a browser with this cookie gets past the throttle of user.
	known := func(cookie, user, pw string) bool {
		t.Helper()
		throttle(user)
		p := e.client("192.168.1.99")
		p.cookies["rzknown"] = cookie
		r := p.post("/login", "username", user, "password", pw)
		switch r.code {
		case http.StatusSeeOther:
			return true
		case http.StatusTooManyRequests:
			return false
		}
		t.Fatalf("probe %s: %d %s", user, r.code, r.loc)
		return false
	}
	// signIn signs tech in from its own browser (the server itself, never
	// throttled) and returns its known-browser cookie.
	techSecret := ""
	signIn := func() string {
		t.Helper()
		e.advance(31 * time.Second)
		c := e.client("127.0.0.1")
		r := c.post("/login", "username", "tech", "password", techPw)
		if strings.HasPrefix(r.loc, "/login/enroll") {
			m := secretRE.FindStringSubmatch(c.get("/login/enroll").body)
			if m == nil {
				t.Fatal("no enrollment secret")
			}
			techSecret = m[1]
			r = c.post("/login/enroll", "code", e.code(techSecret))
		} else {
			r = c.post("/login/2fa", "code", e.code(techSecret))
		}
		if c.cookies["rzknown"] == "" {
			t.Fatalf("tech sign-in: %d %s", r.code, r.loc)
		}
		return c.cookies["rzknown"]
	}
	id := itoa(tech.ID)

	k := signIn()
	if !known(k, "tech", techPw) {
		t.Fatal("fresh cookie not known")
	}
	// Another user's cookie never counts.
	if known(admin.cookies["rzknown"], "tech", techPw) || known(k, "admin", adminPw) {
		t.Fatal("cookie of another user accepted")
	}

	// Password set by an administrator.
	techPw = "tech password 456"
	if r := admin.post("/users/"+id+"/password", "password", techPw); r.code != http.StatusSeeOther {
		t.Fatalf("password reset: %d", r.code)
	}
	if known(k, "tech", techPw) {
		t.Fatal("cookie still known after a password reset")
	}

	// Second factor reset.
	k = signIn()
	if !known(k, "tech", techPw) {
		t.Fatal("new cookie not known")
	}
	if r := admin.post("/users/" + id + "/reset-2fa"); r.code != http.StatusSeeOther {
		t.Fatalf("2FA reset: %d", r.code)
	}
	if known(k, "tech", techPw) {
		t.Fatal("cookie still known after a 2FA reset")
	}

	// Disabled (and enabled again).
	k = signIn()
	upd := func(disabled string) {
		t.Helper()
		if r := admin.post("/users/"+id, "display_name", "", "role", store.RoleTechnician, "all_customers", "1", "disabled", disabled); r.code != http.StatusSeeOther {
			t.Fatalf("update user: %d %s", r.code, r.body)
		}
	}
	upd("") // a save that does not disable keeps the cookie
	if !known(k, "tech", techPw) {
		t.Fatal("cookie lost by a save that did not disable")
	}
	upd("1")
	upd("")
	if known(k, "tech", techPw) {
		t.Fatal("cookie still known after the account was disabled")
	}

	// Own password change: other browsers end, this one stays known.
	e.advance(31 * time.Second)
	old := admin.cookies["rzknown"]
	if !known(old, "admin", adminPw) {
		t.Fatal("admin cookie not known")
	}
	if r := admin.post("/account/password", "current", adminPw, "password", "admin password 456", "password2", "admin password 456"); r.code != http.StatusSeeOther {
		t.Fatalf("own password: %d %s", r.code, r.body)
	}
	adminPw = "admin password 456"
	if known(old, "admin", adminPw) || !known(admin.cookies["rzknown"], "admin", adminPw) {
		t.Fatal("own password change: wrong known browsers")
	}

	// Sign out everywhere.
	old = admin.cookies["rzknown"]
	if r := admin.post("/account/sessions/signout"); r.code != http.StatusSeeOther {
		t.Fatalf("sign out everywhere: %d", r.code)
	}
	if known(old, "admin", adminPw) || !known(admin.cookies["rzknown"], "admin", adminPw) {
		t.Fatal("sign out everywhere: wrong known browsers")
	}
}
