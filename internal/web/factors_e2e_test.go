package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

const adminPW = "admin password 123"

// recovery codes as the page after the set-up shows them
var recoveryRE = regexp.MustCompile(`<li><code>([A-Z2-7]{4}-[A-Z2-7]{4})</code></li>`)

// passwordOK signs in up to the second factor.
func (e *env) passwordOK(ip, user, pw string) *client {
	e.t.Helper()
	c := e.client(ip)
	if r := c.post("/login", "username", user, "password", pw); !strings.HasPrefix(r.loc, "/login/2fa") {
		e.t.Fatalf("password: %d %s", r.code, r.loc)
	}
	return c
}

// addApp adds an authenticator app with a proof and returns its secret.
func (e *env) addApp(c *client, name, code string) string {
	e.t.Helper()
	r := c.post("/account/2fa/add", "kind", "app", "password", adminPW, "code", code)
	m := secretRE.FindStringSubmatch(r.body)
	if r.code != http.StatusOK || m == nil {
		e.t.Fatalf("add an app: %d %s %s", r.code, r.loc, r.body)
	}
	if r := c.post("/account/2fa/confirm", "code", e.code(m[1]), "name", name); r.code != http.StatusSeeOther || r.loc != "/account#two-factor" {
		e.t.Fatalf("confirm the app: %d %s %s", r.code, r.loc, r.body)
	}
	return m[1]
}

func (e *env) factors(user string) (store.TwoFactor, []store.SecurityKey, int64) {
	e.t.Helper()
	ctx := context.Background()
	u, err := e.st.UserByName(ctx, user)
	if err != nil {
		e.t.Fatal(err)
	}
	tf, err := e.st.GetTwoFactor(ctx, u.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	keys, err := e.st.SecurityKeys(ctx, u.ID)
	if err != nil {
		e.t.Fatal(err)
	}
	return tf, keys, u.ID
}

func TestSeveralAuthenticators(t *testing.T) {
	e := newEnv(t)
	c, first := e.setupAdmin("192.168.1.10")
	step := func() { e.advance(31 * time.Second) }

	// Neither an open session, nor the password alone, nor a code alone.
	for _, kv := range [][]string{{}, {"password", adminPW}, {"code", e.code(first)}, {"password", "wrong password 12", "code", e.code(first)}} {
		if r := c.post("/account/2fa/add", append([]string{"kind", "app"}, kv...)...); secretRE.MatchString(r.body) {
			t.Fatalf("the key of a new app shown for %v", kv)
		}
		e.srv.ClearGuardForTest()
	}
	step()
	second := e.addApp(c, "work <phone>", e.code(first))
	if second == first {
		t.Fatal("the new app has the old key")
	}
	acc := c.get("/account").body
	if !strings.Contains(acc, "work &lt;phone&gt;") || strings.Contains(acc, second) || !e.audited(t, "2fa.app.add") {
		t.Fatal("the new app is not listed, its key is shown or the audit entry is missing")
	}

	// Each app signs in, each code once, and one app does not use up the
	// time step of the other.
	step()
	a, b := e.passwordOK("192.168.1.21", "admin", adminPW), e.passwordOK("192.168.1.22", "admin", adminPW)
	if r := a.post("/login/2fa", "code", e.code(first)); r.loc != "/" {
		t.Fatalf("first app: %d %s", r.code, r.body)
	}
	if r := b.post("/login/2fa", "code", e.code(second)); r.loc != "/" {
		t.Fatalf("second app: %d %s", r.code, r.body)
	}
	d := e.passwordOK("192.168.1.23", "admin", adminPW)
	if r := d.post("/login/2fa", "code", e.code(second)); r.code != http.StatusUnauthorized || !strings.Contains(r.body, "used already") {
		t.Fatalf("a code used twice: %d %s", r.code, r.body)
	}

	// Rename, also with characters that hide.
	tf, _, uid := e.factors("admin")
	if len(tf.Apps) != 2 {
		t.Fatalf("%d apps", len(tf.Apps))
	}
	c.post("/account/2fa/rename", "kind", "app", "id", itoa(tf.Apps[0].ID), "name", " old\u202e phone ")
	if tf, _, _ = e.factors("admin"); tf.Apps[0].Name != "old phone" {
		t.Fatalf("name %q", tf.Apps[0].Name)
	}

	// Remove the lost phone: only with password and a factor.
	step()
	rm := func(kv ...string) resp {
		return c.post("/account/2fa/remove", append([]string{"kind", "app", "id", itoa(tf.Apps[0].ID)}, kv...)...)
	}
	for _, kv := range [][]string{{}, {"password", adminPW}, {"code", e.code(second)}} {
		rm(kv...)
		e.srv.ClearGuardForTest()
	}
	if tf, _, _ := e.factors("admin"); len(tf.Apps) != 2 {
		t.Fatal("an app was removed without proof")
	}
	step()
	if r := rm("password", adminPW, "code", e.code(second)); r.loc != "/account#two-factor" {
		t.Fatalf("remove: %d %s", r.code, r.body)
	}
	step()
	d = e.passwordOK("192.168.1.24", "admin", adminPW)
	if r := d.post("/login/2fa", "code", e.code(first)); r.code != http.StatusUnauthorized {
		t.Fatal("a removed app still signs in")
	}
	e.srv.ClearGuardForTest()
	// The last one stays, also when asked directly.
	tf, _, _ = e.factors("admin")
	if r := c.post("/account/2fa/remove", "kind", "app", "id", itoa(tf.Apps[0].ID), "password", adminPW, "code", e.code(second)); r.loc != "/account" {
		t.Fatalf("removing the last app: %d %s", r.code, r.loc)
	}
	x, _ := e.st.UserSessions(context.Background(), uid)
	if err := e.st.RemoveAuthenticator(context.Background(), uid, x[0].Hash, tf.Apps[0].ID); err != store.ErrLastAuthenticator {
		t.Fatalf("the store removed the last app: %v", err)
	}
	if tf, _, _ := e.factors("admin"); len(tf.Apps) != 1 {
		t.Fatal("the last app is gone")
	}

	// At most five.
	for i := range store.MaxAuthenticators - 1 {
		step()
		e.addApp(c, fmt.Sprint("app ", i), e.code(second))
	}
	step()
	if r := c.post("/account/2fa/add", "kind", "app", "password", adminPW, "code", e.code(second)); r.loc != "/account" {
		t.Fatalf("a sixth app: %d", r.code)
	}
	if strings.Contains(c.get("/account").body, "kind=app\">") {
		t.Error("the button for a sixth app is shown")
	}

	// An administrator's reset removes everything.
	if err := e.st.ResetTwoFactor(context.Background(), uid); err != nil {
		t.Fatal(err)
	}
	if tf, keys, _ := e.factors("admin"); tf.Enabled || len(tf.Apps)+len(keys)+len(tf.Codes) != 0 {
		t.Fatalf("left after the reset: %+v %v", tf, keys)
	}
}

// A recovery code proves a change too, once, and only with the right
// password is it used up.
func TestFactorWithRecoveryCode(t *testing.T) {
	e := newEnv(t)
	c := e.client("192.168.1.10")
	c.post("/setup", "token", e.setup, "username", "admin", "password", adminPW, "password2", adminPW)
	sec := secretRE.FindStringSubmatch(c.get("/login/enroll").body)[1]
	// (a wrong clock during the set-up is not an attack)
	for range 12 {
		c.post("/login/enroll", "code", "000000")
	}
	codes := recoveryRE.FindAllStringSubmatch(c.post("/login/enroll", "code", e.code(sec), "name", "first").body, -1)
	if len(codes) != 10 {
		t.Fatalf("%d recovery codes", len(codes))
	}
	code := codes[0][1]
	if r := c.post("/account/2fa/add", "kind", "app", "password", "wrong password 12", "code", code); secretRE.MatchString(r.body) {
		t.Fatal("wrong password accepted")
	}
	if tf, _, _ := e.factors("admin"); len(tf.Codes) != 10 || tf.Apps[0].Name != "first" {
		t.Fatalf("%d codes left, app %q", len(tf.Codes), tf.Apps[0].Name)
	}
	e.addApp(c, "", code)
	if r := c.post("/account/2fa/add", "kind", "app", "password", adminPW, "code", code); secretRE.MatchString(r.body) {
		t.Fatal("recovery code used twice")
	}
	// The key of an app being added is shown once only, and is given up after
	// a few wrong codes.
	r := c.post("/account/2fa/add", "kind", "app", "password", adminPW, "code", codes[1][1])
	pending := secretRE.FindStringSubmatch(r.body)[1]
	for i := range 10 {
		r = c.post("/account/2fa/confirm", "code", "000000")
		if strings.Contains(r.body, pending) {
			t.Fatal("the key was shown again")
		}
		if r.code != http.StatusBadRequest {
			t.Fatalf("wrong code %d: %d", i, r.code)
		}
	}
	if r := c.post("/account/2fa/confirm", "code", e.code(pending)); r.loc != "/account" {
		t.Fatalf("confirmed after 10 wrong codes: %d %s", r.code, r.loc)
	}
	// Not after ten minutes, and not from another session.
	r = c.post("/account/2fa/add", "kind", "app", "password", adminPW, "code", codes[2][1])
	pending = secretRE.FindStringSubmatch(r.body)[1]
	o := e.passwordOK("192.168.1.11", "admin", adminPW)
	o.post("/login/2fa", "code", codes[3][1])
	if r := o.post("/account/2fa/confirm", "code", e.code(pending)); r.loc != "/account" {
		t.Fatalf("another session confirmed the app: %d %s", r.code, r.loc)
	}
	e.advance(11 * time.Minute)
	if r := c.post("/account/2fa/confirm", "code", e.code(pending)); r.loc != "/account" {
		t.Fatalf("confirmed after 11 minutes: %d %s", r.code, r.loc)
	}
	if tf, _, _ := e.factors("admin"); len(tf.Apps) != 2 {
		t.Fatalf("%d apps", len(tf.Apps))
	}
}

// at asks from another address of the console.
func (c *client) at(host, path string, kv ...string) resp {
	f := map[string][]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		f[kv[i]] = append(f[kv[i]], kv[i+1])
	}
	return c.do(http.MethodPost, path, f, map[string]string{"Host": host, "Origin": "http://" + host})
}

var createRE = regexp.MustCompile(`data-key-create="([^"]*)"`)

type keyOpts struct {
	Challenge string `json:"challenge"`
	RPID      string `json:"rp_id"`
	Keys      []struct {
		ID string `json:"id"`
	} `json:"keys"`
}

// newKeyPage proves who the user is and returns the options for a new key.
func (e *env) newKeyPage(c *client, code string) keyOpts {
	e.t.Helper()
	r := c.post("/account/2fa/add", "kind", "key", "password", adminPW, "code", code)
	m := createRE.FindStringSubmatch(r.body)
	if m == nil {
		e.t.Fatalf("no options for a key: %d %s", r.code, r.body)
	}
	var o keyOpts
	if err := json.Unmarshal([]byte(html.UnescapeString(m[1])), &o); err != nil {
		e.t.Fatal(err)
	}
	return o
}

func offer(t *testing.T, c *client, path string) keyOpts {
	t.Helper()
	r := c.post(path)
	var o keyOpts
	if r.code != http.StatusOK || json.Unmarshal([]byte(r.body), &o) != nil {
		t.Fatalf("%s: %d %s", path, r.code, r.body)
	}
	return o
}

func TestSecurityKeys(t *testing.T) {
	const rp, origin = "cz.test", "http://cz.test"
	e := newEnv(t)
	c, sec := e.setupAdmin("192.168.1.10")
	step := func() { e.advance(31 * time.Second) }
	k := newSoftKey(t)

	if r := c.post("/account/2fa/add", "kind", "key", "password", adminPW); createRE.MatchString(r.body) {
		t.Fatal("a key may be added with the password alone")
	}
	if r := c.post("/account/2fa/key", "key", k.register(rp, origin, "AAAA")); r.loc != "/account" {
		t.Fatalf("a key without a challenge: %d %s", r.code, r.loc)
	}
	o := e.newKeyPage(c, e.code(sec))
	if o.RPID != rp {
		t.Fatalf("made for %q", o.RPID)
	}
	if r := c.post("/account/2fa/key", "name", "blue", "key", k.register(rp, origin, o.Challenge)); r.loc != "/account#two-factor" {
		t.Fatalf("register: %d %s", r.code, r.loc)
	}
	if !e.audited(t, "2fa.key.add") || !strings.Contains(c.get("/account").body, "works at cz.test") {
		t.Fatal("the key is not listed or audited")
	}
	// A challenge registers once, and a key once.
	other := newSoftKey(t)
	c.post("/account/2fa/key", "key", other.register(rp, origin, o.Challenge))
	step()
	o = e.newKeyPage(c, e.code(sec))
	if len(o.Keys) != 1 {
		t.Fatal("the known key is not named to the browser")
	}
	c.post("/account/2fa/key", "key", k.register(rp, origin, o.Challenge))
	// Nor for another site or address.
	step()
	o = e.newKeyPage(c, e.code(sec))
	c.post("/account/2fa/key", "key", other.register("evil.test", "http://evil.test", o.Challenge))
	if _, keys, _ := e.factors("admin"); len(keys) != 1 {
		t.Fatalf("%d keys", len(keys))
	}

	// Sign in with it.
	l := e.passwordOK("192.168.1.20", "admin", adminPW)
	if !strings.Contains(l.get("/login/2fa").body, `data-key-ask="/login/2fa/key"`) {
		t.Fatal("the sign-in does not offer the key")
	}
	o = offer(t, l, "/login/2fa/key")
	answer := k.sign(rp, origin, o.Challenge)
	if r := l.post("/login/2fa", "key", answer, "next", "/customers"); r.loc != "/customers" {
		t.Fatalf("sign-in with the key: %d %s", r.code, r.body)
	}
	// The same answer again, a challenge of another purpose or of another
	// session, a key nobody registered, a copied key with an old counter.
	bad := func(what string, f func(c *client) string) {
		t.Helper()
		x := e.passwordOK("192.168.1.30", "admin", adminPW)
		if r := x.post("/login/2fa", "key", f(x)); r.code != http.StatusUnauthorized {
			t.Errorf("%s: %d %s", what, r.code, r.loc)
		}
		e.srv.ClearGuardForTest()
	}
	bad("answer used again", func(c *client) string { offer(t, c, "/login/2fa/key"); return answer })
	bad("no challenge", func(*client) string { return k.sign(rp, origin, "") })
	bad("not JSON", func(*client) string { return "{" })
	bad("challenge of another session", func(c *client) string {
		return k.sign(rp, origin, offer(t, e.passwordOK("192.168.1.31", "admin", adminPW), "/login/2fa/key").Challenge)
	})
	bad("challenge for a confirmation", func(x *client) string {
		return k.sign(rp, origin, offer(t, c, "/account/2fa/key/offer").Challenge)
	})
	bad("unknown key", func(c *client) string { return other.sign(rp, origin, offer(t, c, "/login/2fa/key").Challenge) })
	bad("other origin", func(c *client) string {
		return k.sign(rp, "http://evil.test", offer(t, c, "/login/2fa/key").Challenge)
	})
	bad("counter went back", func(c *client) string {
		k.count = 0
		defer func() { k.count = 100 }()
		return k.sign(rp, origin, offer(t, c, "/login/2fa/key").Challenge)
	})
	// Not before the password.
	if r := e.client("192.168.1.40").post("/login/2fa/key"); r.code != http.StatusUnauthorized {
		t.Errorf("a challenge without the password: %d", r.code)
	}

	// The key proves a change, with the password.
	tf, keys, uid := e.factors("admin")
	o = offer(t, c, "/account/2fa/key/offer")
	if r := c.post("/account/2fa/add", "kind", "app", "password", "wrong password 12", "key", k.sign(rp, origin, o.Challenge)); secretRE.MatchString(r.body) {
		t.Fatal("wrong password accepted with the key")
	}
	o = offer(t, c, "/account/2fa/key/offer")
	if r := c.post("/account/2fa/add", "kind", "app", "password", adminPW, "key", k.sign(rp, origin, o.Challenge)); !secretRE.MatchString(r.body) {
		t.Fatalf("the key does not confirm: %d %s", r.code, r.body)
	}

	// Another user can neither see, rename nor remove it.
	c.post("/users", "username", "eve", "password", "eve password 1234", "role", "admin")
	ev := e.client("192.168.1.50")
	ev.post("/login", "username", "eve", "password", "eve password 1234")
	es := secretRE.FindStringSubmatch(ev.get("/login/enroll").body)[1]
	ev.post("/login/enroll", "code", e.code(es))
	ev.post("/account/password", "current", "eve password 1234", "password", "eve password 12345", "password2", "eve password 12345")
	step()
	for kind, id := range map[string]int64{"key": keys[0].ID, "app": tf.Apps[0].ID} {
		ev.post("/account/2fa/rename", "kind", kind, "id", itoa(id), "name", "mine")
		ev.post("/account/2fa/remove", "kind", kind, "id", itoa(id), "password", "eve password 12345", "code", e.code(es))
		step()
	}
	if tf2, keys2, _ := e.factors("admin"); len(keys2) != 1 || keys2[0].Name != "blue" || len(tf2.Apps) != len(tf.Apps) || tf2.Apps[0].Name == "mine" {
		t.Fatal("another user changed the factors")
	}
	// A key of one user does not open the account of another.
	ek := e.client("192.168.1.51")
	ek.post("/login", "username", "eve", "password", "eve password 12345")
	if r := ek.post("/login/2fa/key"); r.code != http.StatusNotFound {
		t.Errorf("a key offered to a user without one: %d", r.code)
	}

	// Removing.
	step()
	if r := c.post("/account/2fa/remove", "kind", "key", "id", itoa(keys[0].ID), "password", adminPW, "code", e.code(sec)); r.loc != "/account#two-factor" {
		t.Fatalf("remove: %d %s", r.code, r.body)
	}
	if _, keys, _ := e.factors("admin"); len(keys) != 0 {
		t.Fatal("the key is still there")
	}
	// A session that ended meanwhile adds nothing.
	if err := e.st.AddSecurityKey(context.Background(), uid, "gone", store.SecurityKey{CredID: "x", PublicKey: []byte{1}, RPID: rp}); err != store.ErrSessionEnded {
		t.Fatalf("a key added by an ended session: %v", err)
	}
}

// Many guesses at once get no further than the limits, and enough wrong
// codes close the codes for browsers that never signed in.
func TestCodeGuessLimits(t *testing.T) {
	e := newEnv(t)
	c, sec := e.setupAdmin("192.168.1.10")
	var wg sync.WaitGroup
	right := e.code(sec)
	var clients []*client
	for i := range 60 {
		clients = append(clients, e.passwordOK(fmt.Sprintf("10.1.%d.7", i), "admin", adminPW))
	}
	for i, x := range clients {
		wg.Add(1)
		go func() {
			defer wg.Done()
			code := fmt.Sprintf("%06d", 100000+i)
			if code != right {
				x.post("/login/2fa", "code", code)
			}
		}()
	}
	wg.Wait()
	if n := e.srv.WrongCodesForTest("admin"); n > 20 {
		t.Fatalf("%d codes compared at once, the limit for a user is 20", n)
	}
	if !e.audited(t, "2fa.wrong") {
		t.Fatal("the wrong codes are not in the audit log")
	}
	// Spread over the day, they close the codes.
	for i := 0; e.srv.WrongCodesForTest("admin") < 50; i++ {
		if i > 100 {
			t.Fatal("wrong codes are not counted")
		}
		e.srv.ClearUserThrottleForTest("admin")
		e.passwordOK(fmt.Sprintf("10.2.%d.7", i), "admin", adminPW).post("/login/2fa", "code", "123456")
	}
	e.srv.ClearUserThrottleForTest("admin")
	e.advance(31 * time.Second)
	x := e.passwordOK("10.3.0.7", "admin", adminPW)
	if r := x.post("/login/2fa", "code", e.code(sec)); r.code != http.StatusUnauthorized || !strings.Contains(r.body, "Too many wrong codes") {
		t.Fatalf("codes still open: %d %s", r.code, r.loc)
	}
	// The owner's browser is known and still gets in; an administrator sees
	// and lifts it.
	c.post("/logout")
	c.post("/login", "username", "admin", "password", adminPW)
	if r := c.post("/login/2fa", "code", e.code(sec)); r.loc != "/" {
		t.Fatalf("the owner is locked out: %d %s", r.code, r.body)
	}
	if !strings.Contains(c.get("/settings/security").body, `value="admin"`) {
		t.Error("Settings does not show the closed codes")
	}
	c.post("/settings/security/unthrottle", "username", "admin")
	e.advance(31 * time.Second)
	if r := x.post("/login/2fa", "code", e.code(sec)); r.loc != "/" {
		t.Fatalf("still closed after an administrator lifted it: %d %s", r.code, r.body)
	}
}

// Wrong confirmations end the session, also for the requests that waited
// for their turn meanwhile.
func TestStepUpQueueAfterSessionEnd(t *testing.T) {
	e := newEnv(t)
	c, _ := e.setupAdmin("127.0.0.1") // (the server itself is never blocked)
	var wg sync.WaitGroup
	for i := range 40 {
		x := &client{e: e, ip: c.ip, cookies: map[string]string{}}
		for k, v := range c.cookies {
			x.cookies[k] = v
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			x.post("/account/recovery", "code", fmt.Sprintf("%06d", 200000+i))
		}()
	}
	wg.Wait()
	if n := e.srv.WrongCodesForTest("admin"); n != 5 {
		t.Fatalf("%d codes of one session compared, want 5", n)
	}
}
