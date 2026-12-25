package web_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/store"
)

// Step-up checks in a signed-in session (R1-2): wrong codes count like
// failed sign-ins, the fifth one in a session ends it, and a blocked
// address cannot try at all.
func TestStepUpLimit(t *testing.T) {
	e := newEnv(t)
	// Loopback is never blocked: what ends the session here is the count
	// of the session itself.
	admin, sec := e.setupAdmin("127.0.0.1")
	wrong := "000000"
	if e.code(sec) == wrong {
		wrong = "111111"
	}
	for i := 1; i <= 5; i++ {
		r := admin.post("/account/tokens", "name", "guess", "role", "readonly", "days", "1", "code", wrong)
		if tokenRE.MatchString(r.body) {
			t.Fatal("a token was made with a wrong code")
		}
		if i < 5 && (r.code != http.StatusBadRequest || !strings.Contains(r.body, "The code is wrong")) {
			t.Fatalf("wrong code %d: %d", i, r.code)
		}
		if i == 5 && (r.code != http.StatusSeeOther || r.loc != "/login") {
			t.Fatalf("fifth wrong code: %d %s", r.code, r.loc)
		}
	}
	if r := admin.get("/account"); r.code != http.StatusSeeOther || !strings.HasPrefix(r.loc, "/login") {
		t.Fatalf("the session survived five wrong codes: %d %s", r.code, r.loc)
	}
	if !e.audited(t, "session.end") {
		t.Fatal("the ended session is not in the audit log")
	}

	// A second session from an address that gets blocked.
	c := e.client("192.168.1.20")
	c.post("/login", "username", "admin", "password", "admin password 123")
	e.advance(30 * time.Second)
	if r := c.post("/login/2fa", "code", e.code(sec)); r.code != http.StatusSeeOther {
		t.Fatalf("sign-in: %d", r.code)
	}
	other := e.client("192.168.1.20")
	for range 5 {
		other.post("/login", "username", "nobody", "password", "wrong password!")
	}
	r := e.newToken(c, sec, "name", "blocked", "role", "readonly", "days", "1")
	if tokenRE.MatchString(r.body) || !strings.Contains(r.body, "Too many failed attempts") {
		t.Fatalf("a blocked address used the step-up: %d", r.code)
	}
	// The refusal is not counted against the session.
	if r := c.get("/account"); r.code != http.StatusOK {
		t.Fatalf("the session ended on a blocked address: %d", r.code)
	}
	e.st.Unblock(context.Background(), "192.168.1.20")
	if r := e.newToken(c, sec, "name", "unblocked", "role", "readonly", "days", "1"); !tokenRE.MatchString(r.body) {
		t.Fatalf("the right code after the block was lifted: %d", r.code)
	}
}

// directoryClient signs a directory account in (a full session, as after
// its directory sign-in) from ip.
func (e *env) directoryClient(t *testing.T, u *store.User, ip string) *client {
	t.Helper()
	tok, _, err := e.st.CreateSession(context.Background(), u.ID, store.StageFull, 8*time.Hour, ip, "test")
	if err != nil {
		t.Fatal(err)
	}
	c := e.client(ip)
	c.cookies["czsession"] = tok
	return c
}

// Directory accounts (R1-3, R1-6): an API token needs a recent sign-in;
// a BitLocker key is shown after a code (LDAP, with RMMZit's second factor)
// or a recent sign-in (single sign-on without one), and their missing
// password is never counted as a failed sign-in; with their sign-in
// switched off, sessions and tokens stop working.
func TestStepUpDirectoryAccounts(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	if err := e.st.SetSetting(ctx, "sso", map[string]any{"protocol": "oidc"}); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetSetting(ctx, "ldap", map[string]any{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	ssoU, err := e.st.UpsertDirectoryUser(ctx, store.DirectoryUser{Source: "sso", Username: "sso.admin", Role: store.RoleAdmin, AllCustomers: true})
	if err != nil {
		t.Fatal(err)
	}
	ldapU, err := e.st.UpsertDirectoryUser(ctx, store.DirectoryUser{Source: "ldap", Username: "ldap.admin", Role: store.RoleAdmin, AllCustomers: true})
	if err != nil {
		t.Fatal(err)
	}
	ldapSec := auth.NewTOTPSecret()
	if err := e.st.SetPendingTOTP(ctx, ldapU.ID, ldapSec); err != nil {
		t.Fatal(err)
	}
	if err := e.st.EnableTOTP(ctx, ldapU.ID, 1, []string{}); err != nil {
		t.Fatal(err)
	}
	d := e.device(t, "bl-host", "Windows 11")
	const key = "123456-123456-123456-123456-123456-123456-123456-123456"
	if _, _, err := e.st.SaveRecoveryKey(ctx, d.ID, "{P1}", "C:", e.st.SealSecret("bitlocker", key), func(string) bool { return false }); err != nil {
		t.Fatal(err)
	}
	reveal := "/devices/" + itoa(d.ID) + "/bitlocker/reveal"
	shown := func(c *client, answer string) bool {
		r := c.post(reveal, "protector", "{P1}", "password", answer)
		return strings.Contains(r.body, key)
	}
	blocked := func(ip string) bool {
		bs, _ := e.st.Blocks(ctx)
		for _, b := range bs {
			if b.IP == ip {
				return true
			}
		}
		return false
	}

	// Single sign-on without a second factor here: a fresh sign-in.
	sso := e.directoryClient(t, ssoU, "192.168.1.31")
	if r := sso.get("/devices/" + itoa(d.ID) + "/bitlocker"); strings.Contains(r.body, `name="password"`) {
		t.Fatal("an account without a password or code is asked for one")
	}
	if !shown(sso, "") {
		t.Fatal("a fresh single sign-on session could not show the key")
	}
	if tok := tokenRE.FindString(sso.post("/account/tokens", "name", "sso", "role", "readonly", "days", "1").body); tok == "" {
		t.Fatal("a fresh single sign-on session could not make a token")
	}
	// A directory account's token ends within 90 days (X-3).
	for _, days := range []string{"0", "365"} {
		if tokenRE.MatchString(sso.post("/account/tokens", "name", "long", "role", "readonly", "days", days).body) {
			t.Fatalf("a single sign-on account got a token for %s days", days)
		}
	}
	e.advance(16 * time.Minute)
	admin.get("/account") // keep it active too
	sso.get("/account")   // keep the session active
	for range 6 {
		if shown(sso, "") {
			t.Fatal("an old single sign-on session showed the key")
		}
	}
	if !strings.Contains(sso.get("/devices/"+itoa(d.ID)+"/bitlocker").body, "sign in again") {
		t.Fatal("no hint to sign in again")
	}
	if r := sso.post("/account/tokens", "name", "late", "role", "readonly", "days", "1"); tokenRE.MatchString(r.body) || !strings.Contains(r.body, "sign in again") {
		t.Fatalf("an old single sign-on session made a token: %d", r.code)
	}
	if blocked("192.168.1.31") {
		t.Fatal("an account without a password was blocked for trying")
	}

	// LDAP with RMMZit's own code: the code, not a password.
	ldap := e.directoryClient(t, ldapU, "192.168.1.32")
	if !strings.Contains(ldap.get("/devices/"+itoa(d.ID)+"/bitlocker").body, `autocomplete="one-time-code"`) {
		t.Fatal("a directory account is not asked for a code")
	}
	e.advance(30 * time.Second)
	if !shown(ldap, e.code(ldapSec)) {
		t.Fatal("the code of an LDAP account did not show the key")
	}
	e.advance(30 * time.Second)
	if shown(ldap, "the AD password") {
		t.Fatal("a password showed the key of an LDAP account")
	}
	// A token needs a recent sign-in even with the right code.
	e.advance(16 * time.Minute)
	admin.get("/account")
	ldap.get("/account")
	if r := e.newToken(ldap, ldapSec, "name", "ldap", "role", "readonly", "days", "1"); tokenRE.MatchString(r.body) {
		t.Fatal("an old LDAP session made a token")
	}
	ldap2 := e.directoryClient(t, ldapU, "192.168.1.32")
	tok := tokenRE.FindString(e.newToken(ldap2, ldapSec, "name", "ldap", "role", "readonly", "days", "1").body)
	if tok == "" {
		t.Fatal("a fresh LDAP session with the code could not make a token")
	}
	works := func(tok string) bool {
		code, _ := apiCall(e, tok, http.MethodGet, "/api/v1/devices", "")
		return code == http.StatusOK
	}
	if !works(tok) {
		t.Fatal("the LDAP token does not work")
	}

	// A directory account cannot switch its own sign-in off.
	if r := ldap2.post("/settings/ldap"); !strings.Contains(ldap2.get(r.loc).body, "would sign you out") {
		t.Fatal("an LDAP administrator switched LDAP off")
	}
	// LDAP switched off: the session and the token stop; on again, the
	// token works again.
	if err := e.st.SetSetting(ctx, "ldap", map[string]any{"enabled": false}); err != nil {
		t.Fatal(err)
	}
	if r := ldap2.get("/account"); r.code != http.StatusSeeOther {
		t.Fatalf("an LDAP session works with LDAP off: %d", r.code)
	}
	if works(tok) {
		t.Fatal("an LDAP token works with LDAP off")
	}
	if r := admin.get("/account"); r.code != http.StatusOK {
		t.Fatalf("a local account was signed out: %d", r.code)
	}
	if err := e.st.SetSetting(ctx, "ldap", map[string]any{"enabled": true}); err != nil {
		t.Fatal(err)
	}
	if !works(tok) {
		t.Fatal("the LDAP token does not work after LDAP is on again")
	}
	// Single sign-on switched off ends its sessions.
	sso2 := e.directoryClient(t, ssoU, "192.168.1.31")
	if err := e.st.SetSetting(ctx, "sso", map[string]any{"protocol": ""}); err != nil {
		t.Fatal(err)
	}
	if r := sso2.get("/account"); r.code != http.StatusSeeOther {
		t.Fatalf("a single sign-on session works with single sign-on off: %d", r.code)
	}
}
