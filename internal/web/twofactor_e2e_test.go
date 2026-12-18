package web_test

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// Two-factor sign-in as a setting (U2): required (default), not required
// from trusted networks (the real client address, also behind a trusted
// proxy), or off. Only administrators change it, confirmed with their own
// code (or password without one), and every change is audited.
func TestTwoFactorModes(t *testing.T) {
	e := newEnv(t)
	admin, sec := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	if _, err := e.st.CreateUser(ctx, store.NewUser{Username: "tech", Password: "tech password 123", Role: store.RoleTechnician}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.st.CreateUser(ctx, store.NewUser{Username: "admin2", Password: "admin2 password 123", Role: store.RoleAdmin}); err != nil {
		t.Fatal(err)
	}
	pw := map[string]string{"admin": "admin password 123", "tech": "tech password 123", "admin2": "admin2 password 123"}
	// login returns where a password sign-in from ip leads.
	login := func(user, ip string, hdr map[string]string) (string, *client) {
		t.Helper()
		c := e.client(ip)
		r := c.do(http.MethodPost, "/login", url.Values{"username": {user}, "password": {pw[user]}}, hdr)
		if r.code != http.StatusSeeOther {
			t.Fatalf("login %s from %s: %d %s", user, ip, r.code, r.body)
		}
		loc, _, _ := strings.Cut(r.loc, "?")
		return loc, c
	}
	expect := func(user, ip, want string) *client {
		t.Helper()
		loc, c := login(user, ip, nil)
		if loc != want {
			t.Fatalf("%s from %s: %s, want %s", user, ip, loc, want)
		}
		return c
	}
	set := func(c *client, mode, nets, confirm string) resp {
		t.Helper()
		e.advance(31 * time.Second)
		return c.post("/settings/security/2fa", "two_factor", mode, "two_factor_networks", nets, "confirm", confirm)
	}
	mode := func() string {
		t.Helper()
		var x struct {
			Mode string   `json:"two_factor"`
			Nets []string `json:"two_factor_networks"`
		}
		if err := e.st.GetSetting(ctx, "security", &x); err != nil {
			t.Fatal(err)
		}
		return x.Mode + " " + strings.Join(x.Nets, ",")
	}

	// Required (the default): the code is asked everywhere.
	expect("admin", "10.8.0.5", "/login/2fa")
	expect("tech", "10.8.0.6", "/login/enroll")
	if b := admin.get("/settings/security").body; !strings.Contains(b, `id="two-factor"`) || strings.Contains(b, "not required from trusted networks.") {
		t.Fatal("two-factor setting missing or banner shown while required")
	}

	// Validation: never "everything", at most 50 networks, real networks only.
	before := mode()
	for _, c := range []struct{ mode, nets, want string }{
		{"trusted", "0.0.0.0/0", "cannot be every address"},
		{"trusted", "10.8.0.0/24\n::/0", "cannot be every address"},
		{"trusted", "", "at least one trusted network"},
		{"trusted", "not-a-network", "is not an IP address"},
		{"sometimes", "", "Unknown two-factor"},
	} {
		if r := set(admin, c.mode, c.nets, e.code(sec)); r.code != http.StatusBadRequest || !strings.Contains(r.body, c.want) {
			t.Errorf("%s %q: %d, want %q", c.mode, c.nets, r.code, c.want)
		}
	}
	var many []string
	for i := range 51 {
		many = append(many, fmt.Sprintf("10.9.%d.0/24", i))
	}
	if r := set(admin, "trusted", strings.Join(many, "\n"), e.code(sec)); r.code != http.StatusBadRequest || !strings.Contains(r.body, "At most 50") {
		t.Errorf("51 networks: %d", r.code)
	}
	// Step-up: a wrong code (or the password instead of the code) changes nothing.
	if r := set(admin, "trusted", "10.8.0.0/24", "000000"); r.code != http.StatusBadRequest || !strings.Contains(r.body, "The code is wrong") {
		t.Fatalf("wrong code: %d", r.code)
	}
	if r := set(admin, "off", "", pw["admin"]); r.code != http.StatusBadRequest {
		t.Fatalf("password instead of the code: %d", r.code)
	}
	if mode() != before {
		t.Fatalf("setting changed by a refused request: %q", mode())
	}

	// Not required from trusted networks.
	if r := set(admin, "trusted", "10.8.0.0/24, 2001:db8::/48", e.code(sec)); r.code != http.StatusSeeOther {
		t.Fatalf("set trusted: %d %s", r.code, r.body)
	}
	if got := mode(); got != "trusted 10.8.0.0/24,2001:db8::/48" {
		t.Fatalf("stored: %q", got)
	}
	es, _ := e.st.AuditEntries(ctx, store.AuditFilter{Limit: 50})
	audited := false
	for _, x := range es {
		audited = audited || x.Action == "settings.2fa" && x.Username == "admin" &&
			strings.Contains(x.Detail, "required → trusted") && strings.Contains(x.Detail, "10.8.0.0/24")
	}
	if !audited {
		t.Fatal("the change is not in the audit log")
	}
	c := expect("admin", "10.8.0.5", "/")
	if r := c.get("/"); r.code != http.StatusOK || !strings.Contains(r.body, "not required from trusted networks.") {
		t.Fatalf("no banner for the administrator: %d", r.code)
	}
	expect("admin", "192.168.1.50", "/login/2fa")
	tech := expect("tech", "10.8.0.6", "/") // not sent to set up the app either
	if strings.Contains(tech.get("/").body, "not required from trusted networks.") {
		t.Fatal("banner shown to a technician")
	}
	expect("tech", "192.168.1.51", "/login/enroll")

	// Behind a trusted proxy the client address counts, not the proxy's;
	// a header from anyone else is not believed.
	if r := admin.post("/settings/network", "mgmt_listen", ":8443", "agent_listen", ":8444",
		"mgmt_allowed", "192.168.0.0/16\n10.0.0.0/8", "trusted_proxies", "10.0.0.5"); r.code != http.StatusSeeOther {
		t.Fatalf("save trusted proxy: %d %s", r.code, r.body)
	}
	for _, x := range []struct {
		ip, xff, want string
	}{
		{"10.0.0.5", "10.8.0.7", "/"},
		{"10.0.0.5", "192.168.1.70", "/login/2fa"},
		{"192.168.1.60", "10.8.0.7", "/login/2fa"},
	} {
		if loc, _ := login("admin", x.ip, map[string]string{"X-Forwarded-For": x.xff}); loc != x.want {
			t.Errorf("from %s for %s: %s, want %s", x.ip, x.xff, loc, x.want)
		}
	}

	// Only administrators change it.
	if r := set(tech, "off", "", pw["tech"]); r.code != http.StatusForbidden {
		t.Fatalf("technician changed the setting: %d", r.code)
	}

	// Off: the password alone, from everywhere, also with an authenticator.
	if r := set(admin, "off", "10.8.0.0/24", e.code(sec)); r.code != http.StatusSeeOther {
		t.Fatalf("set off: %d %s", r.code, r.body)
	}
	c = expect("admin", "192.168.1.52", "/")
	if !strings.Contains(c.get("/").body, "Two-factor sign-in is off") {
		t.Fatal("no banner while off")
	}
	tech = expect("tech", "192.168.1.53", "/")

	// The session settings form keeps the two-factor setting.
	if r := admin.post("/settings/security", "session_hours", "8", "idle_minutes", "30", "max_attempts", "5", "window_minutes", "15", "block_minutes", "30"); r.code != http.StatusSeeOther {
		t.Fatalf("save sessions: %d", r.code)
	}
	if !strings.HasPrefix(mode(), "off ") {
		t.Fatalf("session settings reset the two-factor setting: %q", mode())
	}

	// Step-up without a second factor: the password instead of the code.
	if r := tech.post("/account/tokens", "name", "none", "role", "readonly", "days", "30"); r.code != http.StatusBadRequest || tokenRE.MatchString(r.body) {
		t.Fatalf("token without the password: %d", r.code)
	}
	if r := tech.post("/account/tokens", "name", "wrong", "role", "readonly", "days", "30", "password", "wrong password!"); r.code != http.StatusBadRequest || tokenRE.MatchString(r.body) {
		t.Fatalf("token with a wrong password: %d", r.code)
	}
	if r := tech.post("/account/tokens", "name", "ok", "role", "readonly", "days", "30", "password", pw["tech"]); !tokenRE.MatchString(r.body) {
		t.Fatalf("token with the password refused: %d", r.code)
	}
	if b := tech.get("/account").body; strings.Contains(b, "/account/recovery") || !strings.Contains(b, `name="password"`) {
		t.Fatal("account page: recovery codes shown or password field missing without a second factor")
	}
	// An administrator without a second factor confirms with the password.
	a2 := expect("admin2", "192.168.1.54", "/")
	if r := set(a2, "required", "", "wrong password!"); r.code != http.StatusBadRequest {
		t.Fatalf("admin2 wrong password: %d", r.code)
	}
	if r := set(a2, "required", "", pw["admin2"]); r.code != http.StatusSeeOther {
		t.Fatalf("admin2 with the password: %d %s", r.code, r.body)
	}

	// Required again: as before.
	expect("admin", "10.8.0.5", "/login/2fa")
	expect("tech", "10.8.0.6", "/login/enroll")
	if strings.Contains(admin.get("/").body, "Two-factor sign-in is") {
		t.Fatal("banner still shown while required")
	}
}

// --dev-no-2fa that was ignored at the start is shown to administrators.
func TestDevNo2FAIgnoredNote(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	e.srv.DevNo2FAIgnored = true
	if b := admin.get("/").body; !strings.Contains(b, "--dev-no-2fa, which was ignored") {
		t.Fatal("no note about the ignored flag")
	}
	if loc, _, _ := strings.Cut(e.client("192.168.1.20").post("/login", "username", "admin", "password", "admin password 123").loc, "?"); loc != "/login/2fa" {
		t.Fatalf("ignored flag skipped the code: %s", loc)
	}
}
