package web

import "testing"

// An OIDC user name taken from the email claim needs an address the
// provider did not call unverified (R1-7); tokens without the claim
// (Microsoft Entra ID) still sign in.
func TestOIDCEmailUserName(t *testing.T) {
	keys := []string{"preferred_username", "preferred_username", "upn", "email"}
	for _, c := range []struct {
		claims map[string]any
		refuse bool
	}{
		{map[string]any{"email": "a@example.com", "email_verified": false}, true},
		{map[string]any{"email": "a@example.com", "email_verified": "false"}, true},
		{map[string]any{"email": "a@example.com", "email_verified": true}, false},
		{map[string]any{"email": "a@example.com", "email_verified": "true"}, false},
		{map[string]any{"email": "a@example.com"}, false},
		{map[string]any{"preferred_username": "a", "email": "a@example.com", "email_verified": false}, false}, // the name is not the email
		{map[string]any{"preferred_username": "", "email": "a@example.com", "email_verified": false}, true},
	} {
		got := firstClaim(c.claims, keys...) == "email" && emailUnverified(c.claims)
		if got != c.refuse {
			t.Errorf("%v: refused %v, want %v", c.claims, got, c.refuse)
		}
	}
	// A user name claim set to email in the settings is checked too.
	m := map[string]any{"email": "a@example.com", "preferred_username": "a", "email_verified": false}
	if firstClaim(m, "email", "preferred_username", "upn", "email") != "email" || !emailUnverified(m) {
		t.Error("email as the configured user name claim was not checked")
	}
}
