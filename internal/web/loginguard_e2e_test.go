package web_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"
)

// Failed enrollments on the agent port block that address for the agent
// port only, never for the console (many clients often share one address).
// IPv6 counts per /64. Expired blocks and stale counters go away.
func TestLoginGuardScopes(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()

	for range 5 {
		e.srv.EnrollFailForTest(ctx, "192.168.1.50")
	}
	if !e.srv.EnrollBlockedForTest(ctx, "192.168.1.50") {
		t.Fatal("failed enrollments did not block the agent port")
	}
	c := e.client("192.168.1.50")
	if r := c.post("/login", "username", "admin", "password", "admin password 123"); r.code != http.StatusSeeOther {
		t.Fatalf("failed enrollments blocked the console sign-in: %d", r.code)
	}
	r := admin.get("/settings/security")
	if !strings.Contains(r.body, "<code>192.168.1.50</code> <span class=\"badge\">agent port</span>") {
		t.Fatalf("agent-port block not shown: %s", r.body)
	}
	if r := admin.post("/settings/security/unblock", "ip", "agent:192.168.1.50"); r.code != http.StatusSeeOther {
		t.Fatalf("unblock agent port: %d %s", r.code, r.body)
	}
	if e.srv.EnrollBlockedForTest(ctx, "192.168.1.50") {
		t.Fatal("agent-port block not lifted")
	}

	// IPv6: another address of the same /64 is blocked too; lifting by any
	// address of it works.
	v6 := e.client("[fd00:1:2::10]")
	for range 5 {
		v6.post("/login", "username", "admin", "password", "wrong password!")
	}
	if r := e.client("[fd00:1:2::99]").post("/login", "username", "admin", "password", "admin password 123"); r.code != http.StatusTooManyRequests {
		t.Fatalf("the rest of the /64 was not blocked: %d", r.code)
	}
	if r := e.client("[fd00:1:3::1]").post("/login", "username", "admin", "password", "admin password 123"); r.code != http.StatusSeeOther {
		t.Fatalf("another /64 was blocked: %d", r.code)
	}
	if n, err := e.st.Unblock(ctx, "fd00:1:2::77"); err != nil || n != 1 {
		t.Fatalf("unblock by an address of the /64: %d %v", n, err)
	}

	// Expired blocks are purged a day after they end.
	for range 5 {
		e.client("192.168.1.51").post("/login", "username", "admin", "password", "wrong password!")
	}
	e.advance(26 * time.Hour)
	if err := e.st.PurgeBlocks(ctx); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM login_blocks`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("expired blocks left: %d %v", n, err)
	}

	// Counters of one-shot addresses and made-up usernames are swept.
	for i := range 50 {
		e.client("192.168.3."+itoa(int64(i+1))).post("/login", "username", "guess"+itoa(int64(i)), "password", "wrong password!")
	}
	e.advance(2 * time.Hour)
	e.client("192.168.3.200").post("/login", "username", "x", "password", "wrong password!")
	if ips, users := e.srv.GuardSizeForTest(); ips > 2 || users > 2 {
		t.Fatalf("stale counters kept: %d addresses, %d usernames", ips, users)
	}
}

// A guesser spread over many addresses throttles a username, but not for
// a browser that signed in as that user before, not for the server
// itself, and an administrator can lift it.
func TestUsernameThrottle(t *testing.T) {
	e := newEnv(t)
	admin, sec := e.setupAdmin("192.168.1.10")
	// The admin signs in once from a second browser: it becomes known.
	known := e.client("192.168.1.20")
	known.post("/login", "username", "admin", "password", "admin password 123")
	if r := known.post("/login/2fa", "code", e.code(sec)); r.code != http.StatusSeeOther {
		t.Fatalf("2fa: %d", r.code)
	}
	if _, ok := known.cookies["rzknown"]; !ok {
		t.Fatalf("no known-browser cookie: %v", known.cookies)
	}
	known.post("/logout")

	for i := range 20 {
		e.client("192.168.2."+itoa(int64(i+1))).post("/login", "username", "admin", "password", "wrong password!")
	}
	stranger := e.client("192.168.1.30")
	if r := stranger.post("/login", "username", "admin", "password", "admin password 123"); r.code != http.StatusTooManyRequests {
		t.Fatalf("username not throttled: %d", r.code)
	}
	if r := known.post("/login", "username", "admin", "password", "admin password 123"); r.code != http.StatusSeeOther || !strings.HasPrefix(r.loc, "/login/2fa") {
		t.Fatalf("known browser throttled: %d %s", r.code, r.loc)
	}
	if r := e.client("127.0.0.1").post("/login", "username", "admin", "password", "admin password 123"); r.code != http.StatusSeeOther {
		t.Fatalf("server itself throttled: %d", r.code)
	}
	// A forged cookie does not help.
	forged := e.client("192.168.1.31")
	forged.cookies["rzknown"] = strings.Repeat("A", 22)
	if r := forged.post("/login", "username", "admin", "password", "admin password 123"); r.code != http.StatusTooManyRequests {
		t.Fatalf("forged known-browser cookie accepted: %d", r.code)
	}
	r := admin.get("/settings/security")
	if !strings.Contains(r.body, "<code>admin</code>") {
		t.Fatal("throttled username not listed")
	}
	if r := admin.post("/settings/security/unthrottle", "username", "admin"); r.code != http.StatusSeeOther {
		t.Fatalf("lift throttle: %d", r.code)
	}
	if r := stranger.post("/login", "username", "admin", "password", "admin password 123"); r.code != http.StatusSeeOther {
		t.Fatalf("throttle not lifted: %d", r.code)
	}
}
