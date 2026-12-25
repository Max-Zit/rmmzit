package web_test

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

const (
	fzOrigin   = "https://fz.example.com"
	fzCallback = fzOrigin + "/connect/callback"
	fzVerifier = "verifier-verifier-verifier-verifier-verifier-1"
	fzState    = "state-state-state-state-state-state-1234"
)

func fzChallenge(v string) string {
	s := sha256.Sum256([]byte(v))
	return base64.RawURLEncoding.EncodeToString(s[:])
}

func fzQuery(kv ...string) string {
	q := url.Values{"client": {"fullzit"}, "v": {"1"}, "name": {"Main <b>FullZit</b>"}, "redirect_uri": {fzCallback}, "state": {fzState},
		"code_challenge": {fzChallenge(fzVerifier)}, "access": {"read_act"}, "b": {"1"}}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] == "-" {
			q.Del(kv[i])
		} else {
			q.Set(kv[i], kv[i+1])
		}
	}
	return "/connect?" + q.Encode()
}

// raw sends a request to the console and returns the whole answer.
func (e *env) raw(method, path, ip, token, body string, cookies map[string]string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "http://cz.test"+path, strings.NewReader(body))
	r.RemoteAddr = ip + ":50000"
	if strings.Contains(ip, ":") {
		r.RemoteAddr = "[" + ip + "]:50000"
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range cookies {
		r.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, r)
	return w
}

var formKey = regexp.MustCompile(`name="form" value="([^"]+)"`)

type fzTokens struct {
	Product  string    `json:"product"`
	Instance string    `json:"instance_id"`
	Read     string    `json:"read_token"`
	Action   string    `json:"action_token"`
	Expires  time.Time `json:"expires_at"`
}

// allow opens the page and answers it; it returns where the browser goes.
func (e *env) allow(t *testing.T, c *client, query string, kv ...string) (resp, url.Values) {
	t.Helper()
	p := c.get(query)
	m := formKey.FindStringSubmatch(p.body)
	if p.code != http.StatusOK || m == nil {
		t.Fatalf("page: %d", p.code)
	}
	r := c.post("/connect", append([]string{"form", m[1]}, kv...)...)
	u, _ := url.Parse(r.loc)
	return r, u.Query()
}

func (e *env) exchange(ip, code, verifier, redirect string) (int, fzTokens, string) {
	b, _ := json.Marshal(map[string]string{"code": code, "code_verifier": verifier, "redirect_uri": redirect})
	w := e.raw("POST", "/api/v1/connect/token", ip, "", string(b), nil)
	var x fzTokens
	_ = json.Unmarshal(w.Body.Bytes(), &x)
	return w.Code, x, w.Body.String()
}

func TestConnectRequestChecks(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	for name, q := range map[string]string{
		"client":            fzQuery("client", "other"),
		"version":           fzQuery("v", "2"),
		"short state":       fzQuery("state", "abc"),
		"state characters":  fzQuery("state", strings.Repeat("a", 40)+"%"),
		"challenge":         fzQuery("code_challenge", "abc"),
		"access":            fzQuery("access", "admin"),
		"http":              fzQuery("redirect_uri", "http://fz.example.com/connect/callback"),
		"other path":        fzQuery("redirect_uri", fzOrigin+"/evil"),
		"user info":         fzQuery("redirect_uri", "https://fz.example.com@evil.example/connect/callback"),
		"query":             fzQuery("redirect_uri", fzCallback+"?x=/connect/callback"),
		"fragment":          fzQuery("redirect_uri", "https://evil.example/#/connect/callback"),
		"path in host":      fzQuery("redirect_uri", "https://evil.example/x/connect/callback"),
		"upper case":        fzQuery("redirect_uri", "https://FZ.example.com/connect/callback"),
		"default port":      fzQuery("redirect_uri", "https://fz.example.com:443/connect/callback"),
		"CSP injection":     fzQuery("redirect_uri", "https://fz.example.com;script-src */connect/callback"),
		"backslash":         fzQuery("redirect_uri", `https://evil.example\@fz.example.com/connect/callback`),
		"unknown parameter": fzQuery() + "&extra=1",
		"twice":             fzQuery() + "&client=fullzit",
	} {
		w := e.raw("GET", q, "192.168.1.10", "", "", admin.cookies)
		if w.Code != http.StatusBadRequest || w.Header().Get("Location") != "" {
			t.Errorf("%s: %d %q", name, w.Code, w.Header().Get("Location"))
		}
	}
	for _, ok := range []string{"https://10.0.0.5:8443", "https://[2001:db8::5]:9443", "https://fullzit", "https://xn--bcher-kva.example"} {
		if w := e.raw("GET", fzQuery("redirect_uri", ok+"/connect/callback"), "192.168.1.10", "", "", admin.cookies); w.Code != http.StatusOK || !strings.Contains(w.Header().Get("Content-Security-Policy"), "form-action 'self' "+ok+";") {
			t.Errorf("%s: %d", ok, w.Code)
		}
	}
}

func TestConnectPage(t *testing.T) {
	e := newEnv(t)
	// Not signed in: the first request only opens itself again (the cookie
	// is SameSite=Strict), then comes the sign-in.
	admin, sec := e.setupAdmin("192.168.1.10")
	w := e.raw("GET", fzQuery("b", "-"), "192.168.1.10", "", "", nil, "Sec-Fetch-Site", "cross-site")
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `http-equiv="refresh"`) || strings.Contains(w.Body.String(), "<b>FullZit") {
		t.Fatalf("bounce: %d %s", w.Code, w.Body)
	}
	if w := e.raw("GET", fzQuery(), "192.168.1.10", "", "", nil, "Sec-Fetch-Site", "same-origin"); w.Code != http.StatusSeeOther || !strings.HasPrefix(w.Header().Get("Location"), "/login?next=%2Fconnect%3F") {
		t.Fatalf("sign-in: %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := e.raw("GET", fzQuery(), "192.168.1.10", "", "", nil, "Sec-Fetch-Site", "cross-site"); !strings.Contains(w.Body.String(), `http-equiv="refresh"`) {
		t.Fatal("back from an identity provider: must open itself again")
	}
	tech := e.signedIn(t, admin, "tina", "technician", "192.168.1.11")
	if r := tech.get(fzQuery()); r.code != http.StatusForbidden {
		t.Fatalf("technician: %d", r.code)
	}
	w = e.raw("GET", fzQuery(), "192.168.1.10", "", "", admin.cookies)
	b := w.Body.String()
	if w.Code != http.StatusOK || strings.Contains(b, "It calls itself") || strings.Contains(b, "FullZit&lt;/b&gt;") {
		t.Fatal("the name of an unknown FullZit must not be shown")
	}
	if strings.Contains(b, "fz.example.com") {
		t.Fatal("an unknown address must not be shown as something to approve")
	}
	if csp := w.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' "+fzOrigin+";") || !strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("CSP %s", csp)
	}

	// The address must be typed, and right.
	if r, _ := e.allow(t, admin, fzQuery(), "answer", "allow", "address", "fz.example.org", "confirm", e.code(sec)); r.code != http.StatusBadRequest || r.loc != "" {
		t.Fatalf("wrong address: %d %s", r.code, r.loc)
	}
	if r, _ := e.allow(t, admin, fzQuery(), "answer", "allow", "confirm", e.code(sec)); r.code != http.StatusBadRequest {
		t.Fatalf("no address: %d", r.code)
	}
	if r, _ := e.allow(t, admin, fzQuery(), "answer", "allow", "address", "fz.example.com", "confirm", "000000"); r.code != http.StatusBadRequest {
		t.Fatalf("wrong code: %d", r.code)
	}
	// Cancel leads back only to an address the administrator named.
	if r, _ := e.allow(t, admin, fzQuery(), "answer", "cancel"); r.loc != "/settings/connections" {
		t.Fatalf("cancel, unknown address: %s", r.loc)
	}
	if r, q := e.allow(t, admin, fzQuery(), "answer", "cancel", "address", "HTTPS://FZ.example.com/"); !strings.HasPrefix(r.loc, fzCallback+"?") || q.Get("error") != "access_denied" || q.Get("state") != fzState {
		t.Fatalf("cancel: %s", r.loc)
	}
	// A form of another session, or used twice, does nothing.
	p := admin.get(fzQuery())
	key := formKey.FindStringSubmatch(p.body)[1]
	other := e.signedIn(t, admin, "otto", "admin", "192.168.1.12")
	if r := other.post("/connect", "form", key, "answer", "cancel", "address", "fz.example.com"); r.code != http.StatusBadRequest {
		t.Fatalf("form of another session: %d", r.code)
	}
	if list, _ := e.st.Connections(context.Background()); len(list) != 0 {
		t.Fatal("nothing may exist before an exchange")
	}
}

func TestConnectExchange(t *testing.T) {
	e := newEnv(t)
	admin, sec := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	const fz = "10.9.8.7"
	// Each code of the app works once: the clock moves on.
	grant := func(kv ...string) string {
		t.Helper()
		e.advance(31 * time.Second)
		r, q := e.allow(t, admin, fzQuery(), append([]string{"answer", "allow", "address", "fz.example.com", "confirm", e.code(sec)}, kv...)...)
		if r.code != http.StatusSeeOther || q.Get("code") == "" || q.Get("state") != fzState {
			t.Fatalf("allow: %d %s", r.code, r.loc)
		}
		return q.Get("code")
	}
	if w := e.raw("GET", "/api/v1/connect", fz, "", "", nil); w.Code != 200 || strings.Join(strings.Fields(w.Body.String()), "") != `{"version":1}` {
		t.Fatalf("offer: %d %s", w.Code, w.Body)
	}

	// Another verifier, another callback, too late: the same 400.
	c1 := grant()
	if n, _, b := e.exchange(fz, c1, strings.Repeat("x", 50), fzCallback); n != 400 || !strings.Contains(b, "the code is not valid") {
		t.Fatalf("other verifier: %d %s", n, b)
	}
	if n, _, _ := e.exchange(fz, c1, fzVerifier, fzCallback); n != 400 {
		t.Fatal("a code has one try")
	}
	if n, _, _ := e.exchange(fz, grant(), fzVerifier, "https://evil.example/connect/callback"); n != 400 {
		t.Fatal("other callback")
	}
	late := grant()
	e.advance(2*time.Minute + time.Second)
	if n, _, _ := e.exchange(fz, late, fzVerifier, fzCallback); n != 400 {
		t.Fatal("late")
	}
	if list, _ := e.st.Connections(ctx); len(list) != 0 {
		t.Fatal("a refused exchange made something")
	}

	n, a, body := e.exchange(fz, grant("actions", "1"), fzVerifier, fzCallback)
	if n != 200 || a.Product != "rmmzit" || a.Instance == "" || a.Read == "" || a.Action == "" || !strings.Contains(strings.Join(strings.Fields(body), ""), `"service":null`) {
		t.Fatalf("exchange: %d", n)
	}
	if d := a.Expires.Sub(e.clock()).Hours() / 24; d < 364 || d > 366 {
		t.Fatalf("valid for %.0f days", d)
	}
	list, _ := e.st.Connections(ctx)
	if len(list) != 1 || list[0].Origin != fzOrigin || !list[0].Actions || list[0].RunAsUser || list[0].ManageAD || list[0].Address != fz || list[0].Approver != "admin" {
		t.Fatalf("%+v", list)
	}
	if b := admin.get("/settings/connections").body; !strings.Contains(b, fzOrigin) || strings.Contains(b, a.Read) {
		t.Fatal("settings page")
	}
	if b := admin.get(fzQuery()).body; !strings.Contains(b, "fz.example.com") || strings.Contains(b, `name="address"`) ||
		strings.Contains(b, "<b>FullZit</b>") || !strings.Contains(b, "&lt;b&gt;FullZit&lt;/b&gt;") {
		t.Fatal("a known address is shown and not typed again, its name escaped")
	}

	// The tokens work only from FullZit's address, and wrong use there never
	// blocks it.
	if w := e.raw("GET", "/api/v1/devices", fz, a.Read, "", nil); w.Code != 200 {
		t.Fatalf("read: %d", w.Code)
	}
	if w := e.raw("GET", "/api/v1/devices", "10.9.8.8", a.Read, "", nil); w.Code != 403 {
		t.Fatalf("from elsewhere: %d", w.Code)
	}
	// The action token: only the listed calls and kinds.
	d := e.device(t, "PC-1", "Microsoft Windows 11 Pro")
	id := itoa(d.ID)
	for _, c := range [][3]string{{"GET", "/api/v1/me", ""}, {"GET", "/api/v1/customers", ""}, {"GET", "/api/v1/devices", ""}, {"GET", "/api/v1/devices/" + id, ""}, {"GET", "/api/v1/devices/" + id + "/tasks", ""},
		{"PUT", "/api/v1/devices/" + id + "/name", `{"name":"x"}`}, {"PUT", "/api/v1/devices/" + id + "/fields", `{}`}, {"GET", "/api/v1/alerts", ""}, {"GET", "/api/v1/vulnerabilities", ""},
		{"GET", "/api/v1/policies", ""}, {"POST", "/api/v1/policies/unassign", `{}`}, {"DELETE", "/api/v1/connect", ""},
		{"POST", "/api/v1/devices/" + id + "/tasks", `{"kind":"agent.update"}`}, {"POST", "/api/v1/devices/" + id + "/tasks", `{"kind":"bitlocker.keys"}`}} {
		if w := e.raw(c[0], c[1], fz, a.Action, c[2], nil); w.Code != 403 {
			t.Errorf("%s %s %s: %d", c[0], c[1], c[2], w.Code)
		}
	}
	w := e.raw("POST", "/api/v1/devices/"+id+"/tasks", fz, a.Action, `{"kind":"patch.scan"}`, nil)
	var task struct {
		ID int64 `json:"id"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &task)
	if w.Code != 202 {
		t.Fatalf("task: %d %s", w.Code, w.Body)
	}
	if w := e.raw("POST", "/api/v1/tasks/"+itoa(task.ID)+"/cancel", fz, a.Action, "", nil); w.Code != 403 {
		t.Errorf("cancel: %d", w.Code)
	}
	if w := e.raw("GET", "/api/v1/tasks/"+itoa(task.ID), fz, a.Action, "", nil); w.Code != 200 {
		t.Errorf("own task: %d", w.Code)
	}
	foreign := &store.DeviceTask{DeviceID: d.ID, Kind: "patch.scan", Title: "x", CreatedBy: "admin", ExpiresAt: e.clock().Add(time.Hour)}
	if err := e.st.AddTask(ctx, foreign); err != nil {
		t.Fatal(err)
	}
	if w := e.raw("GET", "/api/v1/tasks/"+itoa(foreign.ID), fz, a.Action, "", nil); w.Code != 404 {
		t.Errorf("somebody else's task: %d", w.Code)
	}

	// Again: the token records stay, the old secrets end; an extra right is
	// not inherited.
	old, _ := e.st.APITokens(ctx, list[0].UserID)
	n, b, _ := e.exchange(fz, grant("actions", "1", "manage_ad", "1", "run_as_user", "1"), fzVerifier, fzCallback)
	now, _ := e.st.APITokens(ctx, list[0].UserID)
	if n != 200 || len(old) != 2 || len(now) != 2 || old[0].ID != now[0].ID || old[1].ID != now[1].ID {
		t.Fatalf("renewal: %d %d %d", n, len(old), len(now))
	}
	if w := e.raw("GET", "/api/v1/devices", fz, a.Read, "", nil); w.Code != 401 {
		t.Fatalf("old secret: %d", w.Code)
	}
	if l, _ := e.st.Connections(ctx); !l[0].ManageAD || !l[0].RunAsUser {
		t.Fatal("extra rights")
	}
	if n, b, _ = e.exchange(fz, grant("actions", "1"), fzVerifier, fzCallback); n != 200 {
		t.Fatal(n)
	}
	if l, _ := e.st.Connections(ctx); l[0].ManageAD || l[0].RunAsUser {
		t.Fatal("extra rights must be ticked every time")
	}

	// A code used twice ends what it made.
	cc := grant("actions", "1")
	if n, b, _ = e.exchange(fz, cc, fzVerifier, fzCallback); n != 200 {
		t.Fatal(n)
	}
	if n, _, _ := e.exchange("10.1.1.1", cc, fzVerifier, fzCallback); n != 400 {
		t.Fatal(n)
	}
	if w := e.raw("GET", "/api/v1/devices", fz, b.Read, "", nil); w.Code != 401 {
		t.Fatalf("a code used twice must end the connection: %d", w.Code)
	}

	// The end by FullZit.
	if n, b, _ = e.exchange(fz, grant("actions", "1"), fzVerifier, fzCallback); n != 200 {
		t.Fatal(n)
	}
	if w := e.raw("DELETE", "/api/v1/connect", fz, b.Read, "", nil); w.Code != 200 {
		t.Fatalf("end: %d", w.Code)
	}
	if w := e.raw("POST", "/api/v1/devices/"+id+"/tasks", fz, b.Action, `{"kind":"patch.scan"}`, nil); w.Code != 401 {
		t.Fatalf("after the end: %d", w.Code)
	}

	// No secret in the audit log.
	entries := admin.get("/audit").body
	for _, s := range []string{b.Read, b.Action, cc, fzVerifier} {
		if strings.Contains(entries, s) {
			t.Fatal("a secret is in the audit log")
		}
	}
	if !strings.Contains(entries, "connect.exchange") {
		t.Fatal("not audited")
	}
}

// Wrong codes: a limit of their own, never the sign-in block. An approver
// who is no administrator any more ends everything.
func TestConnectLimitsAndApprover(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	otto := e.signedIn(t, admin, "otto", "admin", "192.168.1.12")
	const ip = "192.168.1.12"
	for i := range 12 {
		n, _, _ := e.exchange(ip, "wrong", fzVerifier, fzCallback)
		if want := 400; i < 10 && n != want || i >= 10 && n != 429 {
			t.Fatalf("try %d: %d", i, n)
		}
	}
	if r := otto.get("/"); r.code != 200 {
		t.Fatal(r.code)
	}
	if r := e.client(ip).post("/login", "username", "otto", "password", "wrong"); r.code == http.StatusTooManyRequests {
		t.Fatal("wrong codes blocked the sign-in")
	}
	ctx := context.Background()
	u, err := e.st.UserByName(ctx, "otto")
	if err != nil {
		t.Fatal(err)
	}
	_, read, action, _, err := e.st.Connect(ctx, store.ConnectionGrant{Origin: fzOrigin, TokenName: "FullZit fz", Approver: u.ID, Actions: true})
	if err != nil || read == "" || action == "" {
		t.Fatal(err)
	}
	if w := e.raw("GET", "/api/v1/devices", ip, read, "", nil); w.Code != 200 {
		t.Fatal(w.Code)
	}
	if err := e.st.UpdateUser(ctx, u.ID, "", store.RoleTechnician, true, false, nil); err != nil {
		t.Fatal(err)
	}
	if w := e.raw("GET", "/api/v1/devices", ip, read, "", nil); w.Code != 401 {
		t.Fatalf("approver demoted: %d", w.Code)
	}
	if _, _, _, _, err := e.st.Connect(ctx, store.ConnectionGrant{Origin: fzOrigin, Approver: u.ID}); err != store.ErrNotAllowed {
		t.Fatalf("exchange for a demoted approver: %v", err)
	}
	if err := e.st.SetPassword(ctx, u.ID, "Another-Long-Passw0rd!", true, ""); err != nil {
		t.Fatal(err)
	}
	if l, _ := e.st.Connections(ctx); len(l) != 0 {
		t.Fatal("a password reset must end the connection like the tokens")
	}
}
