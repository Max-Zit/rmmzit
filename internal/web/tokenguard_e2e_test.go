package web_test

import (
	"net/http"
	"strings"
	"testing"
)

// API tokens: creating one needs a fresh code from the authenticator app;
// an administrator sees and revokes another user's tokens; setting a new
// password for the user or resetting their two-factor sign-in ends their
// tokens, while the user's own password change keeps them.
func TestAPITokenGuard(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")

	// A technician with their own authenticator secret.
	admin.post("/users", "username", "tokentech", "password", "tokentech password 1", "role", "technician", "all_customers", "1")
	tech := e.client("192.168.1.45")
	tech.post("/login", "username", "tokentech", "password", "tokentech password 1")
	sec := secretRE.FindStringSubmatch(tech.get("/login/enroll").body)[1]
	tech.post("/login/enroll", "code", e.code(sec))
	tech.post("/account/password", "current", "tokentech password 1", "password", "tokentech password 22", "password2", "tokentech password 22")
	techID := strings.TrimPrefix(func() string {
		for _, l := range strings.Split(admin.get("/users").body, "\n") {
			if i := strings.Index(l, `href="/users/`); i >= 0 && strings.Contains(l, "tokentech") {
				return l[i+len(`href="`) : i+len(`href="`)+strings.Index(l[i+len(`href="`):], `"`)]
			}
		}
		return ""
	}(), "/users/")
	if techID == "" {
		t.Fatal("technician not in the user list")
	}

	if r := tech.post("/account/tokens", "name", "no code", "role", "readonly", "days", "30"); r.code != http.StatusBadRequest || tokenRE.MatchString(r.body) {
		t.Fatalf("token made without a code: %d", r.code)
	}
	newTok := func(name string) string {
		t.Helper()
		tok := tokenRE.FindString(e.newToken(tech, sec, "name", name, "role", "readonly", "days", "30").body)
		if tok == "" {
			t.Fatal("token with a code was refused")
		}
		return tok
	}
	works := func(tok string) bool {
		code, _ := apiCall(e, tok, http.MethodGet, "/api/v1/devices", "")
		return code == http.StatusOK
	}

	// The administrator sees it on the user's page and revokes it.
	tok := newTok("ci")
	if b := admin.get("/users/" + techID).body; !strings.Contains(b, "<b>ci</b>") {
		t.Fatal("administrator does not see the user's token")
	}
	ids := regexpTokenIDs(admin.get("/users/" + techID).body)
	if len(ids) != 1 {
		t.Fatalf("token rows: %v", ids)
	}
	if r := tech.post("/users/" + techID + "/tokens/" + ids[0] + "/delete"); r.code != http.StatusForbidden {
		t.Fatalf("technician used the administrator's revoke: %d", r.code)
	}
	admin.post("/users/" + techID + "/tokens/" + ids[0] + "/delete")
	if works(tok) {
		t.Fatal("revoked token still works")
	}
	if !e.audited(t, "token.revoke") {
		t.Fatal("revoke not audited")
	}

	// Own password change: tokens stay.
	tok = newTok("own")
	tech.post("/account/password", "current", "tokentech password 22", "password", "tokentech password 333", "password2", "tokentech password 333")
	if !works(tok) {
		t.Fatal("own password change ended the token")
	}
	// New password set by an administrator: tokens end.
	admin.post("/users/"+techID+"/password", "password", "tokentech password 4444", "password2", "tokentech password 4444")
	if works(tok) {
		t.Fatal("token survived a password reset by the administrator")
	}
	// Two-factor reset ends tokens too.
	tech2 := e.client("192.168.1.46")
	tech2.post("/login", "username", "tokentech", "password", "tokentech password 4444")
	e.now = e.now.Add(30e9)
	tech2.post("/login/2fa", "code", e.code(sec))
	tech2.post("/account/password", "current", "tokentech password 4444", "password", "tokentech password 55555", "password2", "tokentech password 55555")
	tok = newTokFor(t, e, tech2, sec)
	admin.post("/users/" + techID + "/reset-2fa")
	if works(tok) {
		t.Fatal("token survived a two-factor reset")
	}
}

func newTokFor(t *testing.T, e *env, c *client, sec string) string {
	t.Helper()
	tok := tokenRE.FindString(e.newToken(c, sec, "name", "after", "role", "readonly", "days", "30").body)
	if tok == "" {
		t.Fatal("token with a code was refused")
	}
	return tok
}

// regexpTokenIDs returns the token ids of the revoke forms on a user page.
func regexpTokenIDs(body string) []string {
	var ids []string
	for _, part := range strings.Split(body, "/tokens/")[1:] {
		if i := strings.Index(part, "/delete"); i > 0 {
			ids = append(ids, part[:i])
		}
	}
	return ids
}
