package web

import (
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

func TestShowControls(t *testing.T) {
	for in, want := range map[string]string{
		"plain text\r\n\tšđč 日本": "plain text\n\tšđč 日本",
		"a\u202Eb":               "a⟨U+202E⟩b",
		"a\u200Bb\u2066c":        "a⟨U+200B⟩b⟨U+2066⟩c",
		"x\ry\x00z\x1b[2J":       "x⟨U+000D⟩y⟨U+0000⟩z⟨U+001B⟩[2J",
		"a\u00A0b\u2028c":        "a⟨U+00A0⟩b⟨U+2028⟩c",
	} {
		if got := showControls(in); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
	yes := true
	d := &store.Device{Hostname: "Reception", RealHostname: "DC1", DomainController: &yes}
	if got := approvalDevice(d); got != "Reception (computer name DC1), a domain controller" {
		t.Error(got)
	}
	if got := approvalDevice(&store.Device{Hostname: "PC1", RealHostname: "PC1"}); got != "PC1" {
		t.Error(got)
	}
}

func TestPolicyNameOfWork(t *testing.T) {
	for by, want := range map[string]string{"policy Default": "Default", `policy (API token "x")`: "", "policy": "", "ana": "", "policy (old)": "(old)"} {
		if n, ok := policyName(by); n != want || ok != (want != "") {
			t.Errorf("%q: %q, %v", by, n, ok)
		}
	}
}

// "policy" cannot be taken by a new account; one that has it still signs in.
func TestPolicyUsername(t *testing.T) {
	e := newRestartEnv(t)
	if _, err := e.st.CreateUser(e.ctx, store.NewUser{Username: "Policy", Password: "Long enough 123!", Role: store.RoleAdmin}); err == nil {
		t.Fatal("created")
	}
	dir := store.DirectoryUser{Source: "sso", Username: "policy", Role: store.RoleTechnician, AllCustomers: true}
	if _, err := e.st.UpsertDirectoryUser(e.ctx, dir); err == nil {
		t.Fatal("created by a directory")
	}
	if _, err := e.st.Pool().Exec(e.ctx, `INSERT INTO users(username, display_name, email, password_hash, role, source) VALUES('policy','','','','readonly','sso')`); err != nil {
		t.Fatal(err)
	}
	if u, err := e.st.UpsertDirectoryUser(e.ctx, dir); err != nil || u.Role != store.RoleTechnician {
		t.Fatal(u, err)
	}
	if err := e.st.SetSetting(e.ctx, settingSSO, SSOSettings{Protocol: "oidc"}); err != nil { // its sign-in method is on
		t.Fatal(err)
	}
	// Its API work follows the account, not a policy.
	d := e.device("q")
	if ok, err := e.srv.creatorMayRun(e.ctx, `policy (API token "x")`, d); err != nil || !ok {
		t.Fatal(ok, err)
	}
	if _, err := e.st.Pool().Exec(e.ctx, `UPDATE users SET disabled=true WHERE username='policy'`); err != nil {
		t.Fatal(err)
	}
	if ok, err := e.srv.creatorMayRun(e.ctx, `policy (API token "x")`, d); err != nil || ok {
		t.Fatal("work of a disabled account runs", err)
	}
}

// A device that reports another key for a known protector loses nothing.
func TestRecoveryKeyKept(t *testing.T) {
	e := newRestartEnv(t)
	d := e.device("k")
	save := func(protector, key string) (bool, bool, error) {
		return e.st.SaveRecoveryKey(e.ctx, d.ID, protector, "C:", key, func(old string) bool { return old == key })
	}
	if a, r, err := save("{P}", "one"); err != nil || !a || r {
		t.Fatal(a, r, err)
	}
	if a, r, err := save("{P}", "one"); err != nil || a || r {
		t.Fatal("the same key", a, r, err)
	}
	if a, r, err := save("{P}", "two"); err != nil || !a || !r {
		t.Fatal("another key", a, r, err)
	}
	keys, err := e.st.RecoveryKeys(e.ctx, d.ID)
	if err != nil || len(keys) != 2 || keys[0].Sealed != "two" || keys[0].ReplacedAt != nil || keys[1].Sealed != "one" || keys[1].ReplacedAt == nil {
		t.Fatalf("%+v %v", keys, err)
	}
	if k, err := e.st.RecoveryKey(e.ctx, d.ID, "{P}"); err != nil || k.Sealed != "two" {
		t.Fatal(k, err)
	}
	other := e.device("o")
	if _, err := e.st.RecoveryKeyByID(e.ctx, other.ID, keys[1].ID); err == nil {
		t.Fatal("a key of another device")
	}
	for i := len(keys); i < store.MaxRecoveryKeys; i++ {
		if _, _, err := save("{Q}", strings.Repeat("x", i)); err != nil {
			t.Fatal(i, err)
		}
	}
	if _, _, err := save("{Q}", "one more"); err == nil {
		t.Fatal("no limit")
	}
	if k, _ := e.st.RecoveryKeyByID(e.ctx, d.ID, keys[1].ID); k == nil || k.Sealed != "one" {
		t.Fatal("the first key is gone")
	}
}

// An agent whose first answer was lost asks again and gets its device.
func TestEnrollAgain(t *testing.T) {
	e := newRestartEnv(t)
	c, _ := e.st.CreateCustomer(e.ctx, "Ltd", "")
	site, _ := e.st.CreateSite(e.ctx, c, "Main", "", "")
	token := func(uses int) string {
		tok, err := e.st.CreateEnrollToken(e.ctx, site, "t", "admin", time.Hour, uses)
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	enroll := func(tok, key string) (*store.Device, error) {
		return e.st.EnrollDevice(e.ctx, tok, []byte(strings.Repeat(key, 32)), "pc", "", "Windows", "0.30.0", "10.0.0.1")
	}
	once, other := token(1), token(5)
	a, err := enroll(once, "a")
	if err != nil {
		t.Fatal(err)
	}
	if b, err := enroll(once, "a"); err != nil || b.ID != a.ID {
		t.Fatal("again:", b, err)
	}
	if _, err := enroll(once, "b"); err == nil {
		t.Fatal("a used-up code let another agent in")
	}
	if _, err := enroll(other, "a"); err == nil {
		t.Fatal("an enrolled key was taken with another code")
	}
	e.setNow(e.now.Add(2 * time.Hour))
	if _, err := enroll(once, "a"); err == nil {
		t.Fatal("an expired code still answers")
	}
}

// Allowed connections that were not exchanged yet end with the account.
func TestDropConnects(t *testing.T) {
	e := newRestartEnv(t)
	mk := func(code string, user int64) [32]byte {
		k := sha256.Sum256([]byte(code))
		if e.srv.connects.codes == nil {
			e.srv.connects.codes = map[[32]byte]*connectCode{}
		}
		e.srv.connects.codes[k] = &connectCode{grant: store.ConnectionGrant{Approver: user}, until: e.now.Add(time.Minute)}
		return k
	}
	a, b := mk("a", 1), mk("b", 2)
	e.srv.dropConnects(1)
	if e.srv.connects.codes[a] != nil || e.srv.connects.codes[b] == nil {
		t.Fatal("wrong codes dropped")
	}
}

func TestPatchTag(t *testing.T) {
	task := &store.DeviceTask{ID: 7}
	if g := patchTag(&store.Device{AgentVersion: "0.29.1"}, task); g != "" {
		t.Fatal(g)
	}
	a, b := patchTag(&store.Device{AgentVersion: proto.PatchTagVersion}, task), patchTag(&store.Device{AgentVersion: "dev"}, task)
	if !strings.HasPrefix(a, "task-7-") || a == b || len(a) > 100 {
		t.Fatal(a, b)
	}
}

func TestDBFailed(t *testing.T) {
	e := newRestartEnv(t)
	r := httptest.NewRequest(http.MethodGet, "https://rmm.test/", nil)
	for err, want := range map[error]bool{nil: false, store.ErrNotFound: false, http.ErrAbortHandler: true} {
		w := httptest.NewRecorder()
		if got := e.srv.dbFailed(w, r, err); got != want || want && w.Code != http.StatusInternalServerError {
			t.Errorf("%v: %v, %d", err, got, w.Code)
		}
	}
	// A broken table is an error, not "no such target".
	if _, err := e.st.Pool().Exec(e.ctx, `ALTER TABLE sites RENAME TO x_sites`); err != nil {
		t.Fatal(err)
	}
	u := &store.User{Role: store.RoleAdmin, AllCustomers: true}
	if _, err := e.srv.targetSite(e.ctx, u, "1"); err == nil {
		t.Error("targetSite")
	}
	if _, err := e.srv.mayAssign(e.ctx, u, &store.Policy{}, "site", 1); err == nil {
		t.Error("mayAssign")
	}
}
