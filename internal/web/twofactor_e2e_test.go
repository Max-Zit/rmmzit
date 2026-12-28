package web_test

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/web"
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
	// From elsewhere without a second factor: refused, not sent to set one
	// up (whoever has the password would register their own).
	if r := e.client("192.168.1.51").post("/login", "username", "tech", "password", pw["tech"]); r.code != http.StatusForbidden ||
		!strings.Contains(r.body, "Two-factor sign-in is not set up for this account.") {
		t.Fatalf("tech from outside without a second factor: %d %s", r.code, r.loc)
	}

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

// trustedMode switches to "not required from trusted networks" for nets.
func (e *env) trustedMode(t *testing.T, nets ...string) {
	t.Helper()
	x := web.DefaultSecurity
	x.TwoFactor, x.TwoFactorNets = "trusted", nets
	if err := e.st.SetSetting(context.Background(), "security", x); err != nil {
		t.Fatal(err)
	}
}

// Trusted mode (review finding 1): an account without a second factor is
// refused from outside the trusted networks (counted, audited, never sent
// to set one up) and sets it up itself under My account, with its password
// (local here, the directory for LDAP); then the code works from outside.
func TestTwoFactorTrustedNoFactorOutside(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	if _, err := e.st.CreateUser(ctx, store.NewUser{Username: "tech", Password: "tech password 123", Role: store.RoleTechnician}); err != nil {
		t.Fatal(err)
	}
	e.trustedMode(t, "10.8.0.0/24")

	// Refused from outside, as often as a wrong password: the address is blocked.
	for i := range 5 {
		r := e.client("192.168.1.51").post("/login", "username", "tech", "password", "tech password 123")
		if r.code != http.StatusForbidden || !strings.Contains(r.body, "set it up under My account") {
			t.Fatalf("attempt %d: %d %s", i, r.code, r.loc)
		}
	}
	if r := e.client("192.168.1.51").post("/login", "username", "tech", "password", "tech password 123"); r.code != http.StatusTooManyRequests {
		t.Fatalf("the refusals were not counted: %d", r.code)
	}
	if !e.audited(t, "login.failed") {
		t.Fatal("refusal not audited")
	}
	// A sign-in that was waiting for the setup before the mode changed
	// cannot finish it from outside either.
	tc := e.client("192.168.1.52")
	techU, err := e.st.UserByName(ctx, "tech")
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := e.st.CreateSession(ctx, techU.ID, store.StageMFA, store.MFATimeout, "192.168.1.52", "test")
	if err != nil {
		t.Fatal(err)
	}
	tc.cookies["czsession"] = tok
	if r := tc.get("/login/enroll"); r.code != http.StatusForbidden || secretRE.MatchString(r.body) {
		t.Fatalf("waiting setup from outside: %d", r.code)
	}

	// From a trusted network: signed in with the password; My account offers the setup.
	c := e.client("10.8.0.6")
	if r := c.post("/login", "username", "tech", "password", "tech password 123"); r.code != http.StatusSeeOther || r.loc != "/" {
		t.Fatalf("trusted sign-in: %d %s", r.code, r.loc)
	}
	if b := c.get("/account").body; !strings.Contains(b, `action="/account/2fa/start"`) {
		t.Fatal("no setup on the account page")
	}
	if r := c.post("/account/2fa/start"); r.code != http.StatusBadRequest || secretRE.MatchString(r.body) {
		t.Fatalf("setup without the password: %d", r.code)
	}
	if r := c.post("/account/2fa/start", "password", "wrong password!"); r.code != http.StatusBadRequest || secretRE.MatchString(r.body) {
		t.Fatalf("setup with a wrong password: %d", r.code)
	}
	r := c.post("/account/2fa/start", "password", "tech password 123")
	m := secretRE.FindStringSubmatch(r.body)
	if r.code != http.StatusOK || m == nil || !strings.Contains(r.body, `action="/account/2fa/confirm"`) {
		t.Fatalf("setup start: %d", r.code)
	}
	if !e.audited(t, "2fa.setup") {
		t.Fatal("setup start not audited")
	}
	// A wrong code does not show the key again.
	if r := c.post("/account/2fa/confirm", "code", "000000"); r.code != http.StatusBadRequest || secretRE.MatchString(r.body) || !strings.Contains(r.body, "The key is not shown again") {
		t.Fatalf("wrong code: %d", r.code)
	}
	m = secretRE.FindStringSubmatch(c.post("/account/2fa/start", "password", "tech password 123").body)
	if m == nil {
		t.Fatal("no key at the second start")
	}
	if r := c.post("/account/2fa/confirm", "code", e.code(m[1])); r.code != http.StatusOK || !strings.Contains(r.body, `class="codes"`) {
		t.Fatalf("confirm: %d %s", r.code, r.body)
	}
	if !e.audited(t, "2fa.enable") {
		t.Fatal("setup not audited")
	}
	if b := c.get("/account").body; strings.Contains(b, `action="/account/2fa/start"`) {
		t.Fatal("setup still offered with a second factor")
	}
	if r := c.post("/account/2fa/start", "password", "tech password 123"); secretRE.MatchString(r.body) {
		t.Fatal("a second setup replaced the authenticator")
	}
	// Now the code is asked from outside.
	if r := e.client("192.168.1.60").post("/login", "username", "tech", "password", "tech password 123"); r.code != http.StatusSeeOther || !strings.HasPrefix(r.loc, "/login/2fa") {
		t.Fatalf("from outside with a second factor: %d %s", r.code, r.loc)
	}

	// Required mode is unchanged: a new user still sets it up at the first sign-in.
	if _, err := e.st.CreateUser(ctx, store.NewUser{Username: "new", Password: "new password 1234", Role: store.RoleReadOnly}); err != nil {
		t.Fatal(err)
	}
	e.trustedMode(t) // no network at all is no valid setting: nobody gets in without a factor
	if r := e.client("192.168.1.61").post("/login", "username", "new", "password", "new password 1234"); r.code != http.StatusForbidden {
		t.Fatalf("trusted mode without a network, new user: %d %s", r.code, r.loc)
	}
	if err := e.st.SetSetting(ctx, "security", web.DefaultSecurity); err != nil {
		t.Fatal(err)
	}
	if r := e.client("192.168.1.61").post("/login", "username", "new", "password", "new password 1234"); r.code != http.StatusSeeOther || !strings.HasPrefix(r.loc, "/login/enroll") {
		t.Fatalf("required mode, new user: %d %s", r.code, r.loc)
	}
}

// A directory (LDAP) account sets up its second factor with its directory
// password; a single sign-on account is not offered the setup.
func TestTwoFactorSelfSetupDirectory(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	e.srv.SetLDAPForTest(func(u, p string) bool { return u == "ldap.tech" && p == "the AD password" })
	if err := e.st.SetSetting(ctx, "ldap", map[string]any{"enabled": true, "groups": map[string]any{"default_role": "technician", "all_by_default": true}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetSetting(ctx, "sso", map[string]any{"protocol": "oidc"}); err != nil {
		t.Fatal(err)
	}
	e.trustedMode(t, "10.8.0.0/24")
	c := e.client("10.8.0.7")
	if r := c.post("/login", "username", "ldap.tech", "password", "the AD password"); r.code != http.StatusSeeOther || r.loc != "/" {
		t.Fatalf("LDAP trusted sign-in: %d %s %s", r.code, r.loc, r.body)
	}
	if r := c.post("/account/2fa/start", "password", "wrong"); secretRE.MatchString(r.body) {
		t.Fatal("LDAP setup with a wrong directory password")
	}
	m := secretRE.FindStringSubmatch(c.post("/account/2fa/start", "password", "the AD password").body)
	if m == nil {
		t.Fatal("LDAP setup with the directory password refused")
	}
	if r := c.post("/account/2fa/confirm", "code", e.code(m[1])); !strings.Contains(r.body, `class="codes"`) {
		t.Fatalf("LDAP confirm: %d", r.code)
	}

	ssoU, err := e.st.UpsertDirectoryUser(ctx, store.DirectoryUser{Source: "sso", Username: "sso.tech", Role: store.RoleTechnician, AllCustomers: true})
	if err != nil {
		t.Fatal(err)
	}
	sso := e.directoryClient(t, ssoU, "10.8.0.8")
	if strings.Contains(sso.get("/account").body, `action="/account/2fa/start"`) {
		t.Fatal("setup offered to a single sign-on account")
	}
	if r := sso.post("/account/2fa/start", "password", "anything"); secretRE.MatchString(r.body) {
		t.Fatal("single sign-on account started a setup")
	}
}

// Confirming with the own factor without RMMZit's second factor (review
// finding 2): an LDAP administrator types the directory password, which
// is checked in the directory; a single sign-on administrator is not
// asked for a password and confirms with a sign-in of the last 15 minutes.
func TestStepUpDirectoryWithoutFactor(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	e.srv.SetLDAPForTest(func(u, p string) bool { return u == "ldap.admin" && p == "the AD password" })
	if err := e.st.SetSetting(ctx, "ldap", map[string]any{"enabled": true, "groups": map[string]any{"default_role": "admin"}}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetSetting(ctx, "sso", map[string]any{"protocol": "oidc"}); err != nil {
		t.Fatal(err)
	}
	ldapU, err := e.st.UpsertDirectoryUser(ctx, store.DirectoryUser{Source: "ldap", Username: "ldap.admin", Role: store.RoleAdmin, AllCustomers: true})
	if err != nil {
		t.Fatal(err)
	}
	ssoU, err := e.st.UpsertDirectoryUser(ctx, store.DirectoryUser{Source: "sso", Username: "sso.admin", Role: store.RoleAdmin, AllCustomers: true})
	if err != nil {
		t.Fatal(err)
	}
	mode := func() string {
		var x struct {
			Mode string `json:"two_factor"`
		}
		_ = e.st.GetSetting(ctx, "security", &x)
		return x.Mode
	}
	set := func(c *client, m, confirm string) resp {
		return c.post("/settings/security/2fa", "two_factor", m, "two_factor_networks", "", "confirm", confirm)
	}

	// LDAP: the form asks for the password; any other text is refused.
	ldap := e.directoryClient(t, ldapU, "192.168.1.32")
	if b := ldap.get("/settings/security").body; !strings.Contains(b, `type="password" name="confirm"`) {
		t.Fatal("no password field for an LDAP administrator")
	}
	for _, wrong := range []string{"", "anything", "123456"} {
		if r := set(ldap, "off", wrong); r.code != http.StatusBadRequest || mode() == "off" {
			t.Fatalf("LDAP with %q: %d %q", wrong, r.code, mode())
		}
	}
	if r := set(ldap, "off", "the AD password"); r.code != http.StatusSeeOther || mode() != "off" {
		t.Fatalf("LDAP with the directory password: %d %s", r.code, r.body)
	}
	// The other confirmations (here a backup passphrase) too.
	if r := ldap.post("/settings/backup", "hour", "3", "keep", "7", "passphrase", "a long passphrase 1", "passphrase2", "a long passphrase 1", "confirm", "anything"); !strings.Contains(r.loc+ldap.get(r.loc).body, "The password or code is wrong") {
		t.Fatalf("backup passphrase with a wrong LDAP password: %d %s", r.code, r.loc)
	}

	// Single sign-on: nothing to type, a note instead; within 15 minutes of
	// the sign-in it works, later it asks for a new sign-in.
	sso := e.directoryClient(t, ssoU, "192.168.1.31")
	b := sso.get("/settings/security").body
	if strings.Contains(b, `name="confirm"`) || !strings.Contains(b, "Confirmed by your recent sign-in") {
		t.Fatal("single sign-on: password asked or note missing")
	}
	if r := set(sso, "required", ""); r.code != http.StatusSeeOther || mode() != "required" {
		t.Fatalf("fresh single sign-on: %d %s", r.code, r.body)
	}
	e.advance(16 * time.Minute)
	sso.get("/account") // keep the session active
	if r := set(sso, "off", "whatever"); r.code != http.StatusBadRequest || !strings.Contains(r.body, "sign in again") || mode() != "required" {
		t.Fatalf("old single sign-on: %d %q", r.code, mode())
	}
}

// Trusted networks and proxies (review finding 3): a request from a
// trusted proxy that names no client is not from a trusted network, and
// trusted networks with the server itself or a trusted proxy in them are
// refused.
func TestTwoFactorTrustedProxyNoClient(t *testing.T) {
	e := newEnv(t)
	admin, sec := e.setupAdmin("192.168.1.10")
	if r := admin.post("/settings/network", "mgmt_listen", ":8443", "agent_listen", ":8444",
		"mgmt_allowed", "192.168.0.0/16\n10.0.0.0/8", "trusted_proxies", "10.0.0.5"); r.code != http.StatusSeeOther {
		t.Fatalf("save trusted proxy: %d %s", r.code, r.body)
	}
	for _, nets := range []string{"127.0.0.1", "10.8.0.0/24\n::1", "127.0.0.0/16", "::/1", "10.0.0.0/24", "10.0.0.5"} {
		e.advance(31 * time.Second)
		r := admin.post("/settings/security/2fa", "two_factor", "trusted", "two_factor_networks", nets, "confirm", e.code(sec))
		if r.code != http.StatusBadRequest || !strings.Contains(r.body, "cannot be a trusted network") {
			t.Errorf("%q: %d", nets, r.code)
		}
	}
	e.advance(31 * time.Second)
	if r := admin.post("/settings/security/2fa", "two_factor", "trusted", "two_factor_networks", "10.8.0.0/24\n10.1.0.0/16", "confirm", e.code(sec)); r.code != http.StatusSeeOther {
		t.Fatalf("valid networks refused: %d %s", r.code, r.body)
	}

	// Saved before this check (or the proxy added later): the proxy is in a
	// trusted network, but without a client address it does not count.
	e.trustedMode(t, "10.0.0.0/8")
	for _, x := range []struct{ ip, xff, want string }{
		{"10.0.0.5", "", "/login/2fa"},
		{"10.0.0.5", "10.8.0.7", "/"},
		{"10.0.0.5", "192.168.1.70", "/login/2fa"},
		{"10.1.2.3", "", "/"},
	} {
		var hdr map[string]string
		if x.xff != "" {
			hdr = map[string]string{"X-Forwarded-For": x.xff}
		}
		r := e.client(x.ip).do(http.MethodPost, "/login", url.Values{"username": {"admin"}, "password": {"admin password 123"}}, hdr)
		if loc, _, _ := strings.Cut(r.loc, "?"); loc != x.want {
			t.Errorf("from %s for %q: %d %s, want %s", x.ip, x.xff, r.code, loc, x.want)
		}
	}
}

// Session settings and the two-factor mode saved at the same time (review
// finding 4): neither undoes the other.
func TestSecuritySettingsConcurrentSaves(t *testing.T) {
	e := newEnv(t)
	admin, sec := e.setupAdmin("192.168.1.10")
	e.advance(31 * time.Second)
	code := e.code(sec)
	// Each request gets its own browser with the admin's cookies (the
	// cookie map is not safe for parallel use).
	browser := func() *client {
		c := e.client(admin.ip)
		for k, v := range admin.cookies {
			c.cookies[k] = v
		}
		return c
	}
	var wg sync.WaitGroup
	codes := make(chan int, 11)
	for i := range 10 {
		c := browser()
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes <- c.post("/settings/security", "session_hours", strconv.Itoa(1+i), "idle_minutes", "30", "max_attempts", "5", "window_minutes", "15", "block_minutes", "30").code
		}()
	}
	c := browser()
	wg.Add(1)
	go func() {
		defer wg.Done()
		codes <- c.post("/settings/security/2fa", "two_factor", "off", "two_factor_networks", "", "confirm", code).code
	}()
	wg.Wait()
	close(codes)
	for n := range codes {
		if n != http.StatusSeeOther {
			t.Fatalf("a save failed: %d", n)
		}
	}
	var x web.SecuritySettings
	if err := e.st.GetSetting(context.Background(), "security", &x); err != nil {
		t.Fatal(err)
	}
	if x.TwoFactor != "off" || x.SessionHours < 1 || x.SessionHours > 10 {
		t.Fatalf("a save was undone: %+v", x)
	}
}
