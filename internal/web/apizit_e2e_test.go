package web_test

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// apiCallH is apiCall with extra request headers; it returns the response.
func apiCallH(e *env, token, method, path, body string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, "http://cz.test"+path, strings.NewReader(body))
	req.RemoteAddr = "192.168.1.20:5000"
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

// storeToken makes an API token of a user straight in the store.
func storeToken(t *testing.T, e *env, username, name, role string) string {
	t.Helper()
	u, err := e.st.UserByName(context.Background(), username)
	if err != nil {
		t.Fatal(err)
	}
	secret, _, err := e.st.CreateAPIToken(context.Background(), u, name, role, 30)
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

func jsonKeys(t *testing.T, body string) []string {
	t.Helper()
	var m map[string]json.RawMessage
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatalf("%v: %s", err, body)
	}
	var keys []string
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// GET /api/v1/zit/info: without a token only what the product is; with a
// token also the instance ID (stable) and the token; a wrong token is 401.
func TestAPIZitInfo(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	tok := storeToken(t, e, "admin", "FullZit", "readonly")

	w := apiCallH(e, "", "GET", "/api/v1/zit/info", "")
	var anon struct {
		Product    string   `json:"product"`
		APIVersion int      `json:"api_version"`
		Features   []string `json:"features"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &anon)
	if w.Code != http.StatusOK || anon.Product != "rmmzit" || anon.APIVersion != 1 || strings.Join(jsonKeys(t, w.Body.String()), ",") != "api_version,features,product,version" {
		t.Fatalf("anonymous: %d %s", w.Code, w.Body.String())
	}
	for _, f := range []string{"devices.isolate", "scripts.output", "tasks.idempotency"} {
		if !strings.Contains(strings.Join(anon.Features, ","), f) {
			t.Fatalf("feature %s missing: %v", f, anon.Features)
		}
	}
	if w.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("no Cache-Control")
	}
	if w := apiCallH(e, "czt_wrong", "GET", "/api/v1/zit/info", ""); w.Code != http.StatusUnauthorized {
		t.Fatalf("bad token: %d", w.Code)
	}
	if w := apiCallH(e, "", "GET", "/api/v1/zit/info", "", "Authorization", "Basic eDp5"); w.Code != http.StatusUnauthorized {
		t.Fatalf("other credentials: %d", w.Code)
	}

	type info struct {
		InstanceID string `json:"instance_id"`
		Token      struct {
			Name      string     `json:"name"`
			Role      string     `json:"role"`
			ExpiresAt *time.Time `json:"expires_at"`
		} `json:"token"`
	}
	var a, b info
	w = apiCallH(e, tok, "GET", "/api/v1/zit/info", "")
	_ = json.Unmarshal(w.Body.Bytes(), &a)
	if w.Code != http.StatusOK || len(a.InstanceID) != 36 || a.Token.Name != "FullZit" || a.Token.Role != "readonly" || a.Token.ExpiresAt == nil {
		t.Fatalf("with token: %d %s", w.Code, w.Body.String())
	}
	w = apiCallH(e, tok, "GET", "/api/v1/zit/info", "")
	_ = json.Unmarshal(w.Body.Bytes(), &b)
	if b.InstanceID != a.InstanceID {
		t.Fatalf("instance id changed: %s → %s", a.InstanceID, b.InstanceID)
	}
	var stored string
	if err := e.st.GetSetting(context.Background(), "instance_id", &stored); err != nil || stored != a.InstanceID {
		t.Fatalf("instance id not in the settings: %q %v", stored, err)
	}
}

// GET /api/v1/script-runs/{id}: technician tokens of the device's customer
// only (others 404, read-only 403), output capped, every read audited.
func TestAPIScriptRuns(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	d := e.device(t, "run-host", "Microsoft Windows 11 Pro")
	other, _ := e.st.CreateCustomer(ctx, "Other Ltd", "")
	admin.post("/users", "username", "techb", "password", "techb password 1", "role", "technician", "customers", itoa(other))
	rw := storeToken(t, e, "admin", "FullZit", "technician")
	ro := storeToken(t, e, "admin", "reader", "readonly")
	techB := storeToken(t, e, "techb", "other tool", "technician")

	code := 3
	run := &store.ScriptRun{DeviceID: d.ID, Username: "admin", Shell: "powershell", Script: "Get-Secret -Name x", StartedAt: e.clock(),
		Duration: 1500 * time.Millisecond, ExitCode: &code, Output: "hello output"}
	if err := e.st.AddScriptRun(ctx, run); err != nil {
		t.Fatal(err)
	}
	path := "/api/v1/script-runs/" + itoa(run.ID)

	w := apiCallH(e, rw, "GET", path, "")
	var got struct {
		ID         int64  `json:"id"`
		DeviceID   int64  `json:"device_id"`
		Shell      string `json:"shell"`
		DurationMS int64  `json:"duration_ms"`
		ExitCode   *int   `json:"exit_code"`
		Truncated  bool   `json:"truncated"`
		Output     string `json:"output"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != http.StatusOK || got.ID != run.ID || got.DeviceID != d.ID || got.Shell != "powershell" || got.DurationMS != 1500 ||
		got.ExitCode == nil || *got.ExitCode != 3 || got.Truncated || got.Output != "hello output" {
		t.Fatalf("run: %d %s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "Get-Secret") || strings.Join(jsonKeys(t, w.Body.String()), ",") !=
		"device_id,duration_ms,error,exit_code,id,output,run_as,shell,started_at,timed_out,truncated" || !strings.Contains(w.Body.String(), `"run_as": "system"`) {
		t.Fatalf("answer fields: %s", w.Body.String())
	}
	es, _ := e.st.AuditEntries(ctx, store.AuditFilter{Limit: 50})
	n := 0
	for _, x := range es {
		if x.Action == "script.output" {
			n++
			if !strings.Contains(x.Username, `API token "FullZit"`) || !strings.Contains(x.Detail, "script output read via API") || x.Target != "device:"+itoa(d.ID) {
				t.Fatalf("audit entry: %+v", x)
			}
		}
	}
	if n != 1 {
		t.Fatalf("%d audit entries", n)
	}

	if w := apiCallH(e, ro, "GET", path, ""); w.Code != http.StatusForbidden {
		t.Fatalf("read-only token: %d", w.Code)
	}
	if w := apiCallH(e, techB, "GET", path, ""); w.Code != http.StatusNotFound {
		t.Fatalf("other customer's technician: %d", w.Code)
	}
	if w := apiCallH(e, rw, "GET", "/api/v1/script-runs/999999", ""); w.Code != http.StatusNotFound {
		t.Fatalf("missing run: %d", w.Code)
	}
	if w := apiCallH(e, rw, "GET", "/api/v1/script-runs/x", ""); w.Code != http.StatusBadRequest {
		t.Fatalf("bad id: %d", w.Code)
	}

	// A huge output is cut to 1 MiB and marked.
	big := &store.ScriptRun{DeviceID: d.ID, Username: "admin", Shell: "cmd", Script: "x", StartedAt: e.clock(), ExitCode: &code,
		Output: strings.Repeat("y", 1<<20+500)}
	if err := e.st.AddScriptRun(ctx, big); err != nil {
		t.Fatal(err)
	}
	w = apiCallH(e, rw, "GET", "/api/v1/script-runs/"+itoa(big.ID), "")
	got.Output, got.Truncated = "", false
	_ = json.Unmarshal(w.Body.Bytes(), &got)
	if w.Code != http.StatusOK || len(got.Output) != 1<<20 || !got.Truncated {
		t.Fatalf("cap: %d, %d bytes, truncated %v", w.Code, len(got.Output), got.Truncated)
	}
}

// Idempotency-Key on POST /devices/{id}/tasks: a repeat gets the first
// answer and makes no second task; another body 422; a running first call
// 409; answers are kept 24 hours.
func TestAPIIdempotency(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	d := e.device(t, "idem-host", "Microsoft Windows 11 Pro")
	rw := storeToken(t, e, "admin", "FullZit", "technician")
	rw2 := storeToken(t, e, "admin", "second", "technician")
	path := "/api/v1/devices/" + itoa(d.ID) + "/tasks"
	body := `{"kind":"patch.scan"}`
	count := func() int {
		list, err := e.st.DeviceTasks(ctx, d.ID, 100)
		if err != nil {
			t.Fatal(err)
		}
		return len(list)
	}

	first := apiCallH(e, rw, "POST", path, body, "Idempotency-Key", "k-1")
	if first.Code != http.StatusAccepted || count() != 1 {
		t.Fatalf("first: %d %s", first.Code, first.Body.String())
	}
	// The task JSON keeps its shape (run_id only for script runs).
	if strings.Join(jsonKeys(t, first.Body.String()), ",") != "created_at,created_by,device_id,id,kind,status,title" {
		t.Fatalf("task JSON: %s", first.Body.String())
	}
	again := apiCallH(e, rw, "POST", path, body, "Idempotency-Key", "k-1")
	if again.Code != first.Code || again.Body.String() != first.Body.String() || again.Header().Get("Idempotent-Replayed") != "true" || count() != 1 {
		t.Fatalf("repeat: %d %s (tasks %d)", again.Code, again.Body.String(), count())
	}
	if w := apiCallH(e, rw, "POST", path, `{"kind":"bitlocker.keys"}`, "Idempotency-Key", "k-1"); w.Code != http.StatusUnprocessableEntity || count() != 1 {
		t.Fatalf("other body: %d", w.Code)
	}
	if w := apiCallH(e, rw, "POST", "/api/v1/devices/"+itoa(d.ID+1000)+"/tasks", body, "Idempotency-Key", "k-1"); w.Code != http.StatusUnprocessableEntity {
		t.Fatalf("other path: %d", w.Code)
	}
	// Keys belong to a token: another token's same key is a new call.
	if w := apiCallH(e, rw2, "POST", path, body, "Idempotency-Key", "k-1"); w.Code != http.StatusAccepted || count() != 2 {
		t.Fatalf("other token: %d (tasks %d)", w.Code, count())
	}
	// Without the header nothing changes: every call is a new task.
	apiCallH(e, rw, "POST", path, body)
	apiCallH(e, rw, "POST", path, body)
	if count() != 4 {
		t.Fatalf("without a key: %d tasks", count())
	}
	for _, k := range []string{strings.Repeat("k", 201), "tab\tkey", "ключ"} {
		if w := apiCallH(e, rw, "POST", path, body, "Idempotency-Key", k); w.Code != http.StatusBadRequest {
			t.Fatalf("key %q: %d", k, w.Code)
		}
	}
	if count() != 4 {
		t.Fatal("a refused key made a task")
	}

	// A first call that still runs: the repeat is told to wait.
	u, _ := e.st.UserByName(ctx, "admin")
	toks, _ := e.st.APITokens(ctx, u.ID)
	var tokID int64
	for _, x := range toks {
		if x.Name == "FullZit" {
			tokID = x.ID
		}
	}
	h := sha256.Sum256([]byte("POST\n" + path + "?\n" + body))
	if prev, err := e.st.ReserveIdempotency(ctx, tokID, "busy", h[:]); err != nil || prev != nil {
		t.Fatalf("reserve: %v %v", prev, err)
	}
	w := apiCallH(e, rw, "POST", path, body, "Idempotency-Key", "busy")
	if w.Code != http.StatusConflict || w.Header().Get("Retry-After") != "1" || count() != 4 {
		t.Fatalf("running first call: %d %q", w.Code, w.Header().Get("Retry-After"))
	}

	// A refused call (4xx) is kept too; the same key gives the same answer.
	bad := apiCallH(e, rw, "POST", path, `{"kind":"format"}`, "Idempotency-Key", "bad-1")
	if bad.Code != http.StatusBadRequest {
		t.Fatalf("bad kind: %d", bad.Code)
	}
	if w := apiCallH(e, rw, "POST", path, `{"kind":"format"}`, "Idempotency-Key", "bad-1"); w.Code != http.StatusBadRequest || w.Header().Get("Idempotent-Replayed") != "true" {
		t.Fatalf("bad kind repeat: %d", w.Code)
	}

	// After 24 hours the key is free again, and the hourly clean-up removes it.
	e.advance(25 * time.Hour)
	if w := apiCallH(e, rw, "POST", path, body, "Idempotency-Key", "k-1"); w.Code != http.StatusAccepted || w.Header().Get("Idempotent-Replayed") != "" || count() != 5 {
		t.Fatalf("after 24 h: %d (tasks %d)", w.Code, count())
	}
	e.advance(25 * time.Hour)
	if err := e.st.PurgeIdempotency(ctx); err != nil {
		t.Fatal(err)
	}
	if prev, err := e.st.ReserveIdempotency(ctx, tokID, "bad-1", []byte("other")); err != nil || prev != nil {
		t.Fatalf("purged key still held: %+v %v", prev, err)
	}
}

// Idempotency-Key on POST /software/{id}/install: no second job.
func TestAPIIdempotencySoftware(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	d := e.device(t, "sw-host", "Microsoft Windows 11 Pro")
	p := &store.SoftwarePackage{Name: "Tool", Version: "1.0", FileName: "tool.msi", Kind: "msi", SHA256: strings.Repeat("ab", 32), Size: 10, SuccessCodes: []int{0}, UpdatedBy: "admin"}
	if err := e.st.SaveSoftwarePackage(context.Background(), p); err != nil {
		t.Fatal(err)
	}
	rw := storeToken(t, e, "admin", "FullZit", "technician")
	var pkgs []struct {
		ID int64 `json:"id"`
	}
	_, body := apiCall(e, rw, "GET", "/api/v1/software", "")
	if err := json.Unmarshal([]byte(body), &pkgs); err != nil || len(pkgs) != 1 {
		t.Fatalf("software: %s", body)
	}
	path := "/api/v1/software/" + itoa(pkgs[0].ID) + "/install"
	req := `{"devices":[` + itoa(d.ID) + `]}`
	a := apiCallH(e, rw, "POST", path, req, "Idempotency-Key", "install-1")
	b := apiCallH(e, rw, "POST", path, req, "Idempotency-Key", "install-1")
	if a.Code != http.StatusAccepted || b.Code != a.Code || b.Body.String() != a.Body.String() {
		t.Fatalf("install: %d %s / %d %s", a.Code, a.Body.String(), b.Code, b.Body.String())
	}
	c := apiCallH(e, rw, "POST", path, req, "Idempotency-Key", "install-2")
	if c.Code != http.StatusAccepted || c.Body.String() == a.Body.String() {
		t.Fatalf("another key made no new job: %s", c.Body.String())
	}
}
