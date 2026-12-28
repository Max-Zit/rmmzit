package web

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// The person at the identity provider, not the user name, decides which
// account a single sign-on opens.
func TestSSOPerson(t *testing.T) {
	e := newRestartEnv(t)
	c := SSOSettings{Protocol: "oidc", Groups: GroupMapping{AdminGroup: "admins", TechnicianGroup: "techs", AllByDefault: true}}
	in := func(who ssoPerson, name string, groups ...string) (int, string) {
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, "https://rmm.test/login/sso/callback", nil)
		e.srv.ssoSignIn(w, r, c, who, name, "", "", groups, "/")
		return w.Code, w.Body.String()
	}
	ana, eve := ssoPerson{issuer: "https://idp rmm", subject: "1"}, ssoPerson{issuer: "https://idp rmm", subject: "2"}
	// An account from before the binding belongs to whoever has the name now.
	if _, err := e.st.UpsertDirectoryUser(e.ctx, store.DirectoryUser{Source: "sso", Username: "ana", Role: store.RoleAdmin, AllCustomers: true}); err != nil {
		t.Fatal(err)
	}
	if code, b := in(ana, "ana", "admins"); code != http.StatusOK {
		t.Fatalf("bound: %d %s", code, b)
	}
	// Somebody else took the name.
	if code, b := in(eve, "Ana", "techs"); code != http.StatusUnauthorized || !strings.Contains(b, "belongs to another person") {
		t.Fatalf("another person: %d %s", code, b)
	}
	// The same when the provider sends nothing lasting.
	if code, _ := in(ssoPerson{issuer: ana.issuer}, "ana", "techs"); code != http.StatusUnauthorized {
		t.Fatalf("no person: %d", code)
	}
	u, err := e.st.UserByID(e.ctx, e.userID("ana"))
	if err != nil || u.Role != store.RoleAdmin {
		t.Fatal(u, err)
	}
	// Another person without a group does not close the account either.
	in(eve, "ana")
	if u, _ = e.st.UserByID(e.ctx, u.ID); u.RefusedAt != nil {
		t.Fatal("closed by somebody else")
	}
	// The person keeps the account under a new name.
	if code, _ := in(ana, "ana.new", "admins"); code != http.StatusOK || e.userID("ana.new") != 0 {
		t.Fatalf("renamed: %d", code)
	}
	// Another role ends the sessions from before.
	_, x, err := e.st.CreateSession(e.ctx, u.ID, store.StageFull, time.Hour, "192.0.2.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	in(ana, "ana", "techs")
	if _, err := e.st.SessionByHash(e.ctx, x.Hash); !errors.Is(err, store.ErrNotFound) {
		t.Fatal("a session outlived the change of the role", err)
	}
	// Another provider has names of its own.
	if code, _ := in(ssoPerson{issuer: "https://other rmm", subject: "9"}, "ana", "techs"); code != http.StatusOK {
		t.Fatalf("new provider: %d", code)
	}
	// Released, the next one with the name gets it.
	if err := e.st.ForgetSSOSubject(e.ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	if code, _ := in(ssoPerson{issuer: "https://other rmm", subject: "10"}, "ana", "techs"); code != http.StatusOK {
		t.Fatalf("released: %d", code)
	}
}

func (e *restartEnv) userID(name string) (id int64) {
	_ = e.st.Pool().QueryRow(e.ctx, `SELECT id FROM users WHERE username=$1`, name).Scan(&id)
	return id
}

// Removed from every group: sessions end and API tokens stop until the
// directory allows a sign-in again.
func TestDirectoryRefusal(t *testing.T) {
	e := newRestartEnv(t)
	c := SSOSettings{Protocol: "oidc", Groups: GroupMapping{TechnicianGroup: "techs", AllByDefault: true}}
	if err := e.st.SetSetting(e.ctx, settingSSO, c); err != nil {
		t.Fatal(err)
	}
	in := func(groups ...string) int {
		w := httptest.NewRecorder()
		e.srv.ssoSignIn(w, httptest.NewRequest(http.MethodGet, "https://rmm.test/", nil), c, ssoPerson{issuer: "i", subject: "1"}, "ana", "", "", groups, "/")
		return w.Code
	}
	if in("techs") != http.StatusOK {
		t.Fatal("sign-in")
	}
	u, err := e.st.UserByID(e.ctx, e.userID("ana"))
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := e.st.CreateAPIToken(e.ctx, u, "t", store.RoleTechnician, 30)
	if err != nil {
		t.Fatal(err)
	}
	api := func() int {
		r := httptest.NewRequest(http.MethodGet, "https://rmm.test/api/v1/devices", nil)
		r.RemoteAddr = "192.168.1.9:5000"
		r.Header.Set("Authorization", "Bearer "+secret)
		w := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if api() != http.StatusOK {
		t.Fatal("token", api())
	}
	// A failed database is no refusal.
	e.srv.refusedByDirectory(e.ctx, context.DeadlineExceeded, store.DirectoryUser{Source: "sso", Username: "ana", Issuer: "i", Subject: "1"})
	if api() != http.StatusOK {
		t.Fatal("closed by an error")
	}
	if in("others") != http.StatusUnauthorized || api() == http.StatusOK {
		t.Fatal("the token still works")
	}
	if l, _ := e.st.UserSessions(e.ctx, u.ID); len(l) != 0 {
		t.Fatal("sessions stay")
	}
	if in("techs") != http.StatusOK || api() != http.StatusOK {
		t.Fatal("not open again")
	}
}

// A sign-in or a change that began before a reset leaves nothing behind.
func TestSignInDuringReset(t *testing.T) {
	e := newRestartEnv(t)
	u, err := e.st.CreateUser(e.ctx, store.NewUser{Username: "ana", Password: "Long enough 123!", Role: store.RoleAdmin})
	if err != nil {
		t.Fatal(err)
	}
	checked, err := e.st.CheckPassword(e.ctx, "ana", "Long enough 123!")
	if err != nil {
		t.Fatal(err)
	}
	_, x, err := e.st.CreateSession(e.ctx, u.ID, store.StageFull, time.Hour, "192.0.2.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetPassword(e.ctx, u.ID, "Another one 123!", true, ""); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.st.CreateSessionFor(e.ctx, checked, store.StageMFA, time.Hour, "192.0.2.1", "test"); !errors.Is(err, store.ErrSessionEnded) {
		t.Fatal("first step:", err)
	}
	if _, err := e.st.PromoteSession(e.ctx, &store.Session{UserID: u.ID, Epoch: checked.Epoch}, time.Hour); !errors.Is(err, store.ErrSessionEnded) {
		t.Fatal("password only:", err)
	}
	if err := e.st.SetPassword(e.ctx, u.ID, "The old owner 1!", false, x.Hash); !errors.Is(err, store.ErrSessionEnded) {
		t.Fatal("own change:", err)
	}
	if _, err := e.st.CheckPassword(e.ctx, "ana", "Another one 123!"); err != nil {
		t.Fatal("the administrator's password was replaced:", err)
	}
	if _, _, err := e.st.CreateAPITokenWith(e.ctx, u, "t", store.RoleAdmin, 1, store.APITokenOptions{Session: x.Hash}); !errors.Is(err, store.ErrSessionEnded) {
		t.Fatal("token:", err)
	}
}

// Forms before the sign-in: small and of the usual kind.
func TestSignInBody(t *testing.T) {
	e := newRestartEnv(t)
	h := e.srv.Handler()
	post := func(path, ct, body string) int {
		r := httptest.NewRequest(http.MethodPost, "https://rmm.test"+path, strings.NewReader(body))
		r.RemoteAddr = "192.168.1.9:5000"
		r.Header.Set("Content-Type", ct)
		r.Header.Set("Origin", "https://rmm.test")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Code
	}
	const form = "application/x-www-form-urlencoded"
	big := url.Values{"username": {strings.Repeat("a", 100<<10)}}.Encode()
	for _, p := range []string{"/setup", "/login", "/login/2fa"} {
		if c := post(p, form, big); c != http.StatusRequestEntityTooLarge {
			t.Errorf("%s: a large form: %d", p, c)
		}
		if c := post(p, "multipart/form-data; boundary=x", "--x--\r\n"); c != http.StatusUnsupportedMediaType {
			t.Errorf("%s: multipart: %d", p, c)
		}
	}
	if c := post("/login/sso/saml", form, big); c == http.StatusRequestEntityTooLarge {
		t.Error("a SAML answer of 100 KB is refused")
	}
	if err := e.st.Audit(e.ctx, big, big, big, big, ""); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.st.Pool().QueryRow(e.ctx, `SELECT max(length(username)+length(ip)+length(action)+length(target)) FROM audit_log`).Scan(&n); err != nil || n > 2000 {
		t.Fatal(n, err)
	}
	if n, err := e.st.VerifyAudit(e.ctx); err != nil {
		t.Fatal(n, err)
	}
}

// Settings that cannot be read do not open the set-up of a second factor.
func TestFactorOutsideUnreadable(t *testing.T) {
	e := newRestartEnv(t)
	r := httptest.NewRequest(http.MethodPost, "https://rmm.test/login", nil)
	u := &store.User{Source: "local"}
	if e.srv.noFactorOutside(r, u) {
		t.Fatal("refused with the usual settings")
	}
	ctx, cancel := context.WithCancel(r.Context())
	cancel()
	if !e.srv.noFactorOutside(r.WithContext(ctx), u) {
		t.Fatal("allowed without the settings")
	}
}

// Released to the next person: nothing of the one before works any more.
func TestReleaseEndsAccess(t *testing.T) {
	e := newRestartEnv(t)
	u, err := e.st.UpsertDirectoryUser(e.ctx, store.DirectoryUser{Source: "sso", Username: "ana", Role: store.RoleAdmin, AllCustomers: true, Issuer: "i", Subject: "1"})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.st.CreateAPIToken(e.ctx, u, "t", store.RoleAdmin, 30); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.st.CreateSession(e.ctx, u.ID, store.StageFull, time.Hour, "192.0.2.1", "test"); err != nil {
		t.Fatal(err)
	}
	if err := e.st.ForgetSSOSubject(e.ctx, u.ID); err != nil {
		t.Fatal(err)
	}
	toks, _ := e.st.APITokens(e.ctx, u.ID)
	ses, _ := e.st.UserSessions(e.ctx, u.ID)
	if len(toks)+len(ses) != 0 {
		t.Fatalf("%d tokens, %d sessions stay", len(toks), len(ses))
	}
}

// Groups that could not be read are no reason to close an account.
func TestUnsureGroupsCloseNothing(t *testing.T) {
	e := newRestartEnv(t)
	if err := e.st.SetSetting(e.ctx, settingLDAP, LDAPSettings{Enabled: true, Groups: GroupMapping{TechnicianGroup: "techs", AllByDefault: true}}); err != nil {
		t.Fatal(err)
	}
	a := &ldapAccount{Username: "ana", Groups: []string{"techs"}}
	e.srv.ldapAuth = func(LDAPSettings, string, string, string) (*ldapAccount, error) { return a, nil }
	u, _, err := e.srv.ldapSignIn(e.ctx, "ana", "x")
	if err != nil {
		t.Fatal(err)
	}
	refused := func() bool {
		x, err := e.st.UserByID(e.ctx, u.ID)
		if err != nil {
			t.Fatal(err)
		}
		return x.RefusedAt != nil
	}
	a.Groups, a.GroupsUnsure = nil, true
	if _, _, err := e.srv.ldapSignIn(e.ctx, "ana", "x"); err == nil || refused() {
		t.Fatal("a failed search:", err, refused())
	}
	a.GroupsUnsure = false
	if _, _, err := e.srv.ldapSignIn(e.ctx, "ana", "x"); err == nil || !refused() {
		t.Fatal("in no group:", err, refused())
	}
	for _, c := range []map[string]any{{"_claim_names": map[string]any{"groups": "src1"}}, {"hasgroups": "true"}} {
		if !groupsCut(c) {
			t.Error("not seen as cut:", c)
		}
	}
	if groupsCut(map[string]any{"sub": "1"}) {
		t.Error("no groups at all is not cut")
	}
}
