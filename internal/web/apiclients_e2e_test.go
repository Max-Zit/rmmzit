package web_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/web"
)

// apiFrom calls the API from ip with token and extra headers.
func apiFrom(e *env, ip, token, path string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, "http://cz.test"+path, nil)
	req.RemoteAddr = ip + ":5000"
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, req)
	return w
}

// Trusted API clients (Z5, FullZit C6): a wrong, expired or revoked API
// token from a listed address answers 401 with a reason and does not count
// toward the address block, only toward a small rate limit of its own.
// Everybody else, and console sign-ins from the listed address, count as
// always. Only administrators change the list, with step-up, audited.
func TestTrustedAPIClients(t *testing.T) {
	e := newEnv(t)
	admin, sec := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	stored := func() []string {
		t.Helper()
		var x struct {
			List []string `json:"trusted_api_clients"`
		}
		if err := e.st.GetSetting(ctx, "security", &x); err != nil && err != store.ErrNotFound {
			t.Fatal(err)
		}
		return x.List
	}
	set := func(c *client, list, confirm string) resp {
		t.Helper()
		e.advance(31 * time.Second)
		return c.post("/settings/security/api-clients", "trusted_api_clients", list, "confirm", confirm)
	}
	blocked := func(ip string) bool {
		t.Helper()
		until, err := e.st.BlockedUntil(ctx, ip)
		return err == nil && !until.IsZero()
	}

	// Only administrators.
	if _, err := e.st.CreateUser(ctx, store.NewUser{Username: "tech", Password: "tech password 123", Role: store.RoleTechnician}); err != nil {
		t.Fatal(err)
	}
	e.trustedMode(t, "192.168.5.0/24")
	tech := e.client("192.168.5.5")
	if r := tech.post("/login", "username", "tech", "password", "tech password 123"); r.code != http.StatusSeeOther || r.loc != "/" {
		t.Fatalf("tech login: %d %s", r.code, r.loc)
	}
	if r := set(tech, "10.0.0.7", "tech password 123"); r.code != http.StatusForbidden {
		t.Fatalf("technician changed the list: %d", r.code)
	}
	if err := e.st.SetSetting(ctx, "security", struct{}{}); err != nil { // back to the defaults
		t.Fatal(err)
	}

	// The form is there, empty.
	if b := admin.get("/settings/security").body; !strings.Contains(b, `id="api-clients"`) || !strings.Contains(b, `name="trusted_api_clients"`) {
		t.Fatal("trusted API clients form missing")
	}

	// A trusted proxy cannot be listed.
	if r := admin.post("/settings/network", "mgmt_listen", ":8443", "agent_listen", ":8444",
		"mgmt_allowed", "192.168.0.0/16\n10.0.0.0/8\n2001:db8::/32", "trusted_proxies", "10.0.0.5"); r.code != http.StatusSeeOther {
		t.Fatalf("save trusted proxy: %d %s", r.code, r.body)
	}

	// Validation.
	var many []string
	for i := range 21 {
		many = append(many, fmt.Sprintf("10.1.0.%d", i+1))
	}
	for _, c := range []struct{ list, want string }{
		{"10.0.0.0/24", "is a network"},
		{"2001:db8::/64", "is a network"},
		{"127.0.0.1", "is the server itself"},
		{"::1", "is the server itself"},
		{"0.0.0.0", "is the server itself"},
		{"10.0.0.5", "is the trusted proxy"},
		{"not-an-address", "is not an IP address"},
		{strings.Join(many, "\n"), "At most 20"},
	} {
		if r := set(admin, c.list, e.code(sec)); r.code != http.StatusBadRequest || !strings.Contains(r.body, c.want) {
			t.Errorf("%q: %d, want %q", c.list, r.code, c.want)
		}
	}
	// Step-up: a wrong code changes nothing; the entered text stays in the form.
	if r := set(admin, "10.0.0.7", "000000"); r.code != http.StatusBadRequest || !strings.Contains(r.body, "The code is wrong") || !strings.Contains(r.body, ">10.0.0.7</textarea>") {
		t.Fatalf("wrong code: %d", r.code)
	}
	if l := stored(); len(l) != 0 {
		t.Fatalf("list changed by refused requests: %v", l)
	}

	// Saved, normalized, audited old → new.
	if r := set(admin, "10.0.0.7/32\n2001:db8::7, 10.0.0.7", e.code(sec)); r.code != http.StatusSeeOther {
		t.Fatalf("save: %d %s", r.code, r.body)
	}
	if l := strings.Join(stored(), ","); l != "10.0.0.7,2001:db8::7" {
		t.Fatalf("stored: %q", l)
	}
	es, _ := e.st.AuditEntries(ctx, store.AuditFilter{Limit: 20})
	audited := false
	for _, x := range es {
		audited = audited || x.Action == "settings.apiclients" && x.Username == "admin" && x.Detail == "trusted API clients (none) → 10.0.0.7, 2001:db8::7"
	}
	if !audited {
		t.Fatal("the change is not in the audit log")
	}
	// The session settings form keeps the list.
	if r := admin.post("/settings/security", "session_hours", "8", "idle_minutes", "30", "max_attempts", "5", "window_minutes", "15", "block_minutes", "30"); r.code != http.StatusSeeOther {
		t.Fatalf("save sessions: %d", r.code)
	}
	if len(stored()) != 2 {
		t.Fatalf("session settings dropped the list: %v", stored())
	}

	tok := storeToken(t, e, "admin", "FullZit", "readonly")

	// Wrong tokens from a listed address: 401 with the reason, never a
	// block; after 30 a minute 429 with Retry-After.
	for i := range 30 {
		w := apiFrom(e, "10.0.0.7", "czt_wrong", "/api/v1/devices")
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
			t.Fatalf("wrong token %d from the trusted client: %d %q", i, w.Code, w.Header().Get("WWW-Authenticate"))
		}
	}
	w := apiFrom(e, "10.0.0.7", "czt_wrong", "/api/v1/devices")
	if w.Code != http.StatusTooManyRequests || w.Header().Get("Retry-After") != "60" {
		t.Fatalf("31st wrong token: %d Retry-After %q", w.Code, w.Header().Get("Retry-After"))
	}
	if blocked("10.0.0.7") {
		t.Fatal("the trusted client was blocked")
	}
	// A valid token still works meanwhile, and console sign-in is open.
	if w := apiFrom(e, "10.0.0.7", tok, "/api/v1/devices"); w.Code != http.StatusOK {
		t.Fatalf("valid token from the trusted client: %d %s", w.Code, w.Body.String())
	}
	if r := e.client("10.0.0.7").post("/login", "username", "admin", "password", "admin password 123"); r.code != http.StatusSeeOther {
		t.Fatalf("console sign-in from the trusted client: %d", r.code)
	}
	// The valid token reset nothing: still limited.
	if w := apiFrom(e, "10.0.0.7", "czt_wrong", "/api/v1/devices"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("limit reset by a valid token: %d", w.Code)
	}
	e.advance(61 * time.Second)
	if w := apiFrom(e, "10.0.0.7", "czt_wrong", "/api/v1/devices"); w.Code != http.StatusUnauthorized {
		t.Fatalf("after a minute: %d", w.Code)
	}
	// The anonymous zit/info call is unchanged; with a wrong token it is
	// guarded like every call.
	if w := apiFrom(e, "10.0.0.7", "", "/api/v1/zit/info"); w.Code != http.StatusOK {
		t.Fatalf("anonymous zit/info: %d", w.Code)
	}
	if w := apiFrom(e, "10.0.0.7", "czt_wrong", "/api/v1/zit/info"); w.Code != http.StatusUnauthorized || !strings.Contains(w.Header().Get("WWW-Authenticate"), "invalid_token") {
		t.Fatalf("zit/info with a wrong token: %d", w.Code)
	}

	// Behind the trusted proxy the client address counts.
	for range 10 {
		w := apiFrom(e, "10.0.0.5", "czt_wrong", "/api/v1/devices", "X-Forwarded-For", "2001:db8::7")
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") == "" {
			t.Fatalf("trusted client through the proxy: %d", w.Code)
		}
	}
	if blocked("2001:db8::/64") || blocked("10.0.0.5") {
		t.Fatal("trusted client through the proxy was blocked")
	}

	// Any other address counts and is blocked as before (the default 5).
	for range 5 {
		w := apiFrom(e, "10.0.0.8", "czt_wrong", "/api/v1/devices")
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "" {
			t.Fatalf("other address: %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
		}
	}
	if w := apiFrom(e, "10.0.0.8", tok, "/api/v1/devices"); w.Code != http.StatusTooManyRequests || !blocked("10.0.0.8") {
		t.Fatalf("other address not blocked: %d", w.Code)
	}

	// Revoked: same as a wrong one.
	u, _ := e.st.UserByName(ctx, "admin")
	short, _, err := e.st.CreateAPIToken(ctx, u, "short", "readonly", 1)
	if err != nil {
		t.Fatal(err)
	}
	revoked, rt, _ := e.st.CreateAPIToken(ctx, u, "revoked", "readonly", 30)
	if err := e.st.DeleteAPIToken(ctx, u.ID, rt.ID); err != nil {
		t.Fatal(err)
	}
	if w := apiFrom(e, "10.0.0.7", revoked, "/api/v1/devices"); w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != `Bearer error="invalid_token"` {
		t.Fatalf("revoked token: %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}

	// Console sign-in failures from the listed address still count.
	for range 5 {
		e.client("10.0.0.7").post("/login", "username", "admin", "password", "wrong password!")
	}
	if !blocked("10.0.0.7") {
		t.Fatal("failed console sign-ins from the trusted client were not counted")
	}
	// The block applies to its API calls too (no other privilege).
	if w := apiFrom(e, "10.0.0.7", tok, "/api/v1/devices"); w.Code != http.StatusTooManyRequests {
		t.Fatalf("blocked trusted client called the API: %d", w.Code)
	}
	if _, err := e.st.Unblock(ctx, "10.0.0.7"); err != nil {
		t.Fatal(err)
	}

	// Expired: its own reason.
	e.advance(25 * time.Hour)
	if w := apiFrom(e, "10.0.0.7", short, "/api/v1/devices"); w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != `Bearer error="expired_token"` {
		t.Fatalf("expired token: %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}

	// A listed address that later becomes a trusted proxy is no longer
	// trusted for calls that name no client.
	if err := e.st.SetSetting(ctx, "security", map[string]any{"session_hours": 8, "idle_minutes": 30, "max_attempts": 5, "window_minutes": 15, "block_minutes": 30,
		"trusted_api_clients": []string{"10.0.0.5"}}); err != nil {
		t.Fatal(err)
	}
	if w := apiFrom(e, "10.0.0.5", "czt_wrong", "/api/v1/devices"); w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("trusted proxy without a client treated as trusted client: %d %q", w.Code, w.Header().Get("WWW-Authenticate"))
	}
}

// A token the database cannot check answers 503 and does not count toward
// the address block, from a trusted API client or anybody else.
func TestAPITokenDatabaseError(t *testing.T) {
	e := newEnv(t)
	admin, sec := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	r := e.newToken(admin, sec, "name", "tool", "role", "readonly", "days", "30")
	tok := tokenRE.FindString(r.body)
	if tok == "" {
		t.Fatalf("token: %d", r.code)
	}
	x := web.DefaultSecurity
	x.TrustedAPIClients = []string{"10.0.0.7"}
	if err := e.st.SetSetting(ctx, "security", x); err != nil {
		t.Fatal(err)
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := e.st.Pool().Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`ALTER TABLE api_tokens RENAME TO x_api_tokens`)
	for i := range 25 {
		for _, ip := range []string{"192.168.1.20", "10.0.0.7"} {
			w := apiFrom(e, ip, tok, "/api/v1/me")
			if w.Code != http.StatusServiceUnavailable || !strings.Contains(w.Body.String(), "the server cannot check the token right now") {
				t.Fatalf("call %d from %s with the database failing: %d %s", i, ip, w.Code, w.Body.String())
			}
		}
	}
	exec(`ALTER TABLE x_api_tokens RENAME TO api_tokens`)
	for _, ip := range []string{"192.168.1.20", "10.0.0.7"} {
		if w := apiFrom(e, ip, tok, "/api/v1/me"); w.Code != http.StatusOK {
			t.Fatalf("valid token from %s after the database is back: %d %s", ip, w.Code, w.Body.String())
		}
	}
}
