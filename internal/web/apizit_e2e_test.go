package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"testing"
	"time"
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
	for _, f := range []string{} {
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
