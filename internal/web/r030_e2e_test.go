package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// The key shown while the second factor is set up belongs to that sign-in:
// somebody who saw one with a stolen password cannot use it for the
// owner's set-up later.
func TestEnrollKeyPerSignIn(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	const pw = "Technician pass 1!"
	admin.post("/users", "username", "tech", "display_name", "Tech", "password", pw, "role", "technician", "all_customers", "1")
	first, second := e.client("192.168.1.20"), e.client("192.168.1.21")
	key := func(c *client) string {
		t.Helper()
		m := secretRE.FindStringSubmatch(c.get("/login/enroll").body)
		if m == nil {
			t.Fatal("no key on the page")
		}
		return m[1]
	}
	for _, c := range []*client{first, second} {
		if r := c.post("/login", "username", "tech", "password", pw); !strings.HasPrefix(r.loc, "/login/enroll") {
			t.Fatalf("sign-in: %d %s", r.code, r.loc)
		}
	}
	a, b := key(first), key(second)
	if a == b {
		t.Fatal("two sign-ins show the same key")
	}
	if key(first) != a {
		t.Fatal("the key changes while it is set up")
	}
	if r := second.post("/login/enroll", "code", e.code(a)); r.code != http.StatusBadRequest {
		t.Fatalf("the key of the other sign-in works: %d", r.code)
	}
	if r := second.post("/login/enroll", "code", e.code(b)); r.code != http.StatusOK || !strings.Contains(r.body, `class="codes"`) {
		t.Fatalf("own key: %d", r.code)
	}
	// The other one is too late: the account has its factor.
	if r := first.post("/login/enroll", "code", e.code(a)); r.code == http.StatusOK {
		t.Fatalf("a second set-up went through: %d", r.code)
	}
}

// API tokens tied to addresses, made by hand and of a FullZit connection.
func TestTokenAddresses(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, sec := e.setupAdmin("192.168.1.10")
	tokenRE := regexp.MustCompile(`id="new-token">([^<]+)<`)
	make := func(addrs string) string {
		t.Helper()
		r := e.newToken(admin, sec, "name", "tool", "role", "readonly", "days", "30", "addresses", addrs)
		m := tokenRE.FindStringSubmatch(r.body)
		if m == nil {
			t.Fatalf("%q: %d", addrs, r.code)
		}
		return m[1]
	}
	call := func(tok, ip string) int { return e.raw("GET", "/api/v1/me", ip, tok, "", nil).Code }
	free, tied := make(""), make("10.1.0.5, 10.2.0.0/24\nfd00:1::/64")
	for ip, want := range map[string]int{"10.1.0.5": 200, "10.2.0.77": 200, "fd00:1::9": 200, "10.1.0.6": 403, "10.3.0.1": 403, "fd00:2::9": 403} {
		if c := call(tied, ip); c != want {
			t.Errorf("from %s: %d, want %d", ip, c, want)
		}
		if c := call(free, ip); c != 200 {
			t.Errorf("token without a limit from %s: %d", ip, c)
		}
	}
	if !e.audited(t, "token.refused") {
		t.Error("the use from another address is not in the audit log")
	}
	n := func() (n int) {
		_ = e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='token.refused'`).Scan(&n)
		return n
	}
	if c := n(); c != 1 {
		t.Errorf("%d entries within an hour", c)
	}
	for range 4 { // an hour, with the session kept in use
		e.advance(15 * time.Minute)
		admin.get("/account")
	}
	if call(tied, "10.3.0.1"); n() != 2 {
		t.Errorf("%d entries after an hour", n())
	}
	for _, bad := range []string{"0.0.0.0/0", "::/0", "not an address", "10.0.0.0/99"} {
		if r := e.newToken(admin, sec, "name", "bad", "role", "readonly", "days", "30", "addresses", bad); r.code != http.StatusBadRequest {
			t.Errorf("%q: %d", bad, r.code)
		}
	}
	if b := admin.get("/account").body; !strings.Contains(b, "10.2.0.0/24") {
		t.Error("the limit is not shown")
	}

	// A connection: changed by an administrator with the password, kept by a
	// renewal from there, replaced by one from elsewhere.
	grant := func() string {
		t.Helper()
		e.advance(31 * time.Second)
		_, q := e.allow(t, admin, fzQuery(), "answer", "allow", "address", "fz.example.com", "confirm", e.code(sec))
		if q.Get("code") == "" {
			t.Fatal("not allowed")
		}
		return q.Get("code")
	}
	if n, _, _ := e.exchange("10.9.8.7", grant(), fzVerifier, fzCallback); n != 200 {
		t.Fatal(n)
	}
	addr := func() string { l, _ := e.st.Connections(ctx); return l[0].Address }
	l, _ := e.st.Connections(ctx)
	set := "/settings/connections/" + itoa(l[0].ID) + "/address"
	if admin.post(set, "addresses", "10.9.0.0/16", "password", "wrong"); addr() != "10.9.8.7" {
		t.Fatal("changed without the password:", addr())
	}
	if admin.post(set, "addresses", "10.9.0.0/16", "password", "admin password 123"); addr() != "10.9.0.0/16" {
		t.Fatal("not changed:", addr())
	}
	n2, tok, _ := e.exchange("10.9.8.8", grant(), fzVerifier, fzCallback)
	if n2 != 200 || addr() != "10.9.0.0/16" || call(tok.Read, "10.9.1.1") != 200 || call(tok.Read, "10.8.1.1") != 403 {
		t.Fatal("renewal from a listed address:", n2, addr())
	}
	if n, _, _ := e.exchange("172.16.0.9", grant(), fzVerifier, fzCallback); n != 200 || addr() != "172.16.0.9" {
		t.Fatal("renewal from elsewhere:", n, addr())
	}
}

// The live values of a device, and task results only for those who may
// start such tasks.
func TestLiveSecurityAndTaskData(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, sec := e.setupAdmin("192.168.1.10")
	d := e.device(t, "PC-1", "Microsoft Windows 11 Pro")
	tok := func(role string) string {
		r := e.newToken(admin, sec, "name", role, "role", role, "days", "30")
		return regexp.MustCompile(`id="new-token">([^<]+)<`).FindStringSubmatch(r.body)[1]
	}
	read, tech := tok("readonly"), tok("technician")
	get := func(tok, path string) string { return e.raw("GET", path, "10.0.0.9", tok, "", nil).Body.String() }
	dev := "/api/v1/devices/" + itoa(d.ID)
	if b := get(read, dev); strings.Contains(b, `"security"`) {
		t.Fatal("a check that was never made:", b)
	}
	if err := e.st.SaveMetrics(ctx, d.ID, &proto.Metrics{Security: &proto.SecurityState{DefenderPresent: true, DefenderRealTime: false, PendingReboot: true, CheckedAt: e.clock()}}); err != nil {
		t.Fatal(err)
	}
	if b := strings.Join(strings.Fields(get(read, dev)), ""); !strings.Contains(b, `"defender_rt":false`) || !strings.Contains(b, `"pending_reboot":true`) || !strings.Contains(b, `"checked_at"`) {
		t.Fatal(b)
	}
	x := &store.DeviceTask{DeviceID: d.ID, Kind: "ad.user.unlock", Title: "x", CreatedBy: "admin", ExpiresAt: e.clock().Add(time.Hour)}
	if err := e.st.AddTask(ctx, x); err != nil {
		t.Fatal(err)
	}
	if err := e.st.SetTaskData(ctx, x.ID, map[string]string{"account": "jane.doe"}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"/api/v1/tasks/" + itoa(x.ID), dev + "/tasks"} {
		if b := get(read, p); strings.Contains(b, "jane.doe") || !strings.Contains(b, "ad.user.unlock") {
			t.Errorf("read-only %s: %s", p, b)
		}
		if b := get(tech, p); !strings.Contains(b, "jane.doe") {
			t.Errorf("technician %s: %s", p, b)
		}
	}
}

// A FullZit that is the single sign-on never confirms its own first
// connection, also with a second factor; its own name shows only when known.
func TestConnectOwnSSOWithFactor(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	if err := e.st.SetSetting(ctx, "sso", map[string]any{"protocol": "oidc", "issuer": "https://fz.example.com"}); err != nil {
		t.Fatal(err)
	}
	u, err := e.st.UpsertDirectoryUser(ctx, store.DirectoryUser{Source: "sso", Username: "sso.admin", Role: store.RoleAdmin, AllCustomers: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.EnableNewTOTP(ctx, u.ID, auth.NewTOTPSecret(), 1, []string{}); err != nil {
		t.Fatal(err)
	}
	b := e.directoryClient(t, u, "192.168.1.21").get(fzQuery("name", "Trusted Company")).body
	if !strings.Contains(b, "Sign in with a local administrator account") || strings.Contains(b, `value="allow"`) || strings.Contains(b, "Trusted Company") {
		t.Fatal(b)
	}
}

// syncLog is a log that can be read while it is written.
type syncLog struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) has(s string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return strings.Contains(l.b.String(), s)
}

// The agent of a locked device is not even asked to remove itself.
func TestRemoveLockedDeviceAsksNobody(t *testing.T) {
	log := &syncLog{}
	agentLog = log
	defer func() { agentLog = io.Discard }()
	e := newEnv(t)
	e.useRealClock()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	e.srv.CommandKey = key
	d, stop := startAgent(t, e)
	defer stop()
	admin, _ := e.setupAdmin("192.168.1.10")
	lock := func(on string) {
		if _, err := e.st.Pool().Exec(t.Context(), `UPDATE devices SET locked_at=`+on+`, locked_by='admin'`); err != nil {
			t.Fatal(err)
		}
	}
	lock("now()")
	admin.post("/devices/" + itoa(d.ID) + "/delete")
	if _, err := e.st.Device(t.Context(), d.ID); err != nil || log.has(proto.KindAgentRemove) {
		t.Fatal("asked, or removed:", err)
	}
	lock("NULL")
	admin.post("/devices/" + itoa(d.ID) + "/delete")
	if _, err := e.st.Device(t.Context(), d.ID); err == nil || !log.has(proto.KindAgentRemove) {
		t.Fatal("without the lock: not asked, or still there")
	}
}

// Removing a device keeps its BitLocker recovery keys, for administrators.
func TestKeysOutliveTheDevice(t *testing.T) {
	e := newEnv(t)
	ctx := t.Context()
	admin, _ := e.setupAdmin("192.168.1.10")
	const key, pw = "123456-654321-111111-222222-333333-444444-555555-666666", "admin password 123"
	add := func(host string) *store.Device {
		t.Helper()
		d := e.device(t, host, "Windows 11")
		if _, _, err := e.st.SaveRecoveryKey(ctx, d.ID, "{P-"+host+"}", "C:", e.st.SealSecret("bitlocker", key), func(string) bool { return false }); err != nil {
			t.Fatal(err)
		}
		return d
	}
	one, two, three := add("PC-ONE"), add("PC-TWO"), add("PC-THREE")
	_, b, _ := strings.Cut(admin.get("/devices/"+itoa(one.ID)).body, "<h2>Remove device</h2>")
	if strings.Count(b, "Its BitLocker recovery keys (1) are kept") != 2 {
		t.Fatal("the page and the question do not name the keys")
	}
	tech := e.signedInFor(t, admin, "tina", one.CustomerID, "192.168.1.20")
	tech.post("/devices/" + itoa(one.ID) + "/delete")
	if _, err := e.st.Device(ctx, one.ID); err == nil {
		t.Fatal("not removed")
	}
	admin.post("/devices/bulk", "do", "delete", "ids", itoa(two.ID))
	// A locked device stays, and leaves nothing behind.
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET locked_at=now(), locked_by='x' WHERE id=$1`, three.ID); err != nil {
		t.Fatal(err)
	}
	admin.post("/devices/" + itoa(three.ID) + "/delete")
	list, err := e.st.RemovedKeys(ctx, "", 10)
	if err != nil || len(list) != 2 || list[1].Hostname != "PC-ONE" || list[1].RemovedBy != "tina" || list[1].ProtectorID != "{P-PC-ONE}" {
		t.Fatalf("%+v %v", list, err)
	}
	const page = "/settings/removed-keys"
	if r := tech.get(page); r.code != http.StatusForbidden {
		t.Fatalf("a technician: %d", r.code)
	}
	if b := admin.get(page + "?q=pc-one").body; !strings.Contains(b, "PC-ONE") || strings.Contains(b, "PC-TWO") || strings.Contains(b, key) {
		t.Fatal("the list")
	}
	at := page + "/" + itoa(list[1].ID)
	if r := tech.post(at, "action", "reveal", "password", pw); r.code != http.StatusForbidden || strings.Contains(r.body, key) {
		t.Fatalf("shown to a technician: %d", r.code)
	}
	if r := admin.post(at, "action", "reveal", "password", "wrong"); strings.Contains(r.body, key) {
		t.Fatal("shown without the password")
	}
	if r := admin.post(at, "action", "reveal", "password", pw); !strings.Contains(r.body, key) {
		t.Fatalf("not shown: %d %s", r.code, r.loc)
	}
	admin.post(at, "action", "delete", "password", "wrong")
	if l, _ := e.st.RemovedKeys(ctx, "", 10); len(l) != 2 {
		t.Fatal("deleted without the password")
	}
	admin.post(at, "action", "delete", "password", pw)
	if l, _ := e.st.RemovedKeys(ctx, "", 10); len(l) != 1 || l[0].Hostname != "PC-TWO" {
		t.Fatalf("%+v", l)
	}
}
