package web

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// Checks that no test noticed when they were switched off (mutation test
// of 2026-12-25).

func TestVulnCursorRefusesNonsense(t *testing.T) {
	good := vulnCursor(store.VulnCursor{Changed: time.Unix(1, 0), DeviceID: 3, VulnID: "CVE-1", Product: "x"})
	if c, ok := parseVulnCursor(good); !ok || c.DeviceID != 3 || c.VulnID != "CVE-1" {
		t.Fatal("a cursor of our own is refused")
	}
	for _, j := range []string{`{"t":"2026-01-01T00:00:00Z","d":0,"v":"a"}`, `{"t":"2026-01-01T00:00:00Z","d":-1,"v":"a"}`, `{"t":"2026-01-01T00:00:00Z","d":1,"v":"a\u0000"}`, `{"t":"x","d":1}`, `[]`, `x`} {
		if _, ok := parseVulnCursor(base64.RawURLEncoding.EncodeToString([]byte(j))); ok {
			t.Errorf("%s is taken", j)
		}
	}
}

// An address blocked for wrong tokens gets no answer to a right one either.
func TestAPIBlockedAddress(t *testing.T) {
	e := newRestartEnv(t)
	u, err := e.st.CreateUser(e.ctx, store.NewUser{Username: "ana", Password: "Long enough 123!", Role: store.RoleAdmin, AllCustomers: true})
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := e.st.CreateAPIToken(e.ctx, u, "x", store.RoleReadOnly, 1)
	if err != nil {
		t.Fatal(err)
	}
	call := func(tok string) int {
		r := httptest.NewRequest(http.MethodGet, "http://rmm.test/api/v1/me", nil)
		r.RemoteAddr = "10.4.0.9:5000"
		r.Header.Set("Authorization", "Bearer "+tok)
		w := httptest.NewRecorder()
		e.srv.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if c := call(tok); c != http.StatusOK {
		t.Fatal(c)
	}
	for range 100 {
		if call("czt_wrong") == http.StatusTooManyRequests {
			break
		}
	}
	if c := call(tok); c != http.StatusTooManyRequests {
		t.Fatalf("a blocked address: %d", c)
	}
}

func TestUserThrottleExceptions(t *testing.T) {
	e := newRestartEnv(t)
	g := e.srv.guard
	cfg := g.settings(e.ctx)
	for i := range 4 * cfg.MaxAttempts {
		g.fail(e.ctx, "10.5."+strconv.Itoa(i/200)+"."+strconv.Itoa(i%200), "ana", "password")
	}
	if !g.userThrottled("10.9.9.9", "Ana", false) {
		t.Fatal("not throttled at all")
	}
	if g.userThrottled("10.9.9.9", "ana", true) || g.userThrottled("127.0.0.1", "ana", false) || g.userThrottled("10.9.9.9", "", false) || g.userThrottled("10.9.9.9", "bob", false) {
		t.Fatal("a known browser, the server itself or somebody else is throttled")
	}
}

// A policy of another customer does not exist for a technician, and a
// read-only user sees no editor, not even an empty one.
func TestPolicyPagesOfOthers(t *testing.T) {
	e := newRestartEnv(t)
	a, b := e.device("a"), e.device("b")
	p := &store.Policy{Name: "Secret of B", Settings: []byte(`{}`), UpdatedBy: "x", CustomerID: &b.CustomerID}
	if err := e.st.SavePolicy(e.ctx, p); err != nil {
		t.Fatal(err)
	}
	open := func(role, pid string) int {
		r := httptest.NewRequest(http.MethodGet, "http://rmm.test/policies/x", nil)
		if pid != "" {
			r.SetPathValue("pid", pid)
		}
		r = r.WithContext(context.WithValue(r.Context(), ctxUser, &store.User{ID: 9, Username: "u", Role: role, CustomerIDs: []int64{a.CustomerID}}))
		w := httptest.NewRecorder()
		e.srv.handlePolicy(w, r)
		return w.Code
	}
	id := strconv.FormatInt(p.ID, 10)
	if c := open(store.RoleTechnician, id); c != http.StatusNotFound {
		t.Errorf("the policy of another customer: %d", c)
	}
	if c := open(store.RoleTechnician, ""); c != http.StatusOK {
		t.Errorf("a new policy for a technician: %d", c)
	}
	for _, x := range []string{"", id} {
		if c := open(store.RoleReadOnly, x); c != http.StatusForbidden {
			t.Errorf("read-only, policy %q: %d", x, c)
		}
	}
}

// What was asked within a day is not asked again; what cannot be read is.
func TestOSVCache(t *testing.T) {
	e := newRestartEnv(t)
	asked := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		asked++
		_, _ = w.Write([]byte(`{"results":[{"vulns":[{"id":"NEW"}]}]}`))
	}))
	defer srv.Close()
	e.srv.OSVURL = srv.URL
	q := osvQuery{"Debian:12", "bash", "1"}
	look := func() string {
		t.Helper()
		out, err := e.srv.osvLookup(e.ctx, []osvQuery{q})
		if err != nil || len(out[q]) != 1 {
			t.Fatal(out, err)
		}
		return out[q][0]
	}
	if err := e.st.SaveVulnSource(e.ctx, osvKey(q), []string{"CACHED"}); err != nil {
		t.Fatal(err)
	}
	if v := look(); v != "CACHED" || asked != 0 {
		t.Fatal(v, asked)
	}
	e.setNow(e.now.Add(vulnCacheFresh + time.Minute))
	if v := look(); v != "NEW" || asked != 1 {
		t.Fatal("old entry:", v, asked)
	}
	if _, err := e.st.Pool().Exec(e.ctx, `ALTER TABLE vuln_sources RENAME TO x_sources`); err != nil {
		t.Fatal(err)
	}
	if out, _ := e.srv.osvLookup(e.ctx, []osvQuery{q}); asked != 2 || len(out[q]) != 1 || out[q][0] != "NEW" {
		t.Fatal("an unreadable cache counts as an answer:", out, asked)
	}
}
