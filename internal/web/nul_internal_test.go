package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// A NUL character in a query or form value is refused with 400 before it
// reaches a handler (PostgreSQL cannot store it; it used to give 500).
func TestNoNUL(t *testing.T) {
	reached := false
	h := noNUL(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }))
	for _, tc := range []struct {
		method, target, body string
		ok                   bool
	}{
		{"GET", "/devices?q=abc", "", true},
		{"GET", "/devices?q=a%00b", "", false},
		{"POST", "/customers", "name=Acme", true},
		{"POST", "/customers", "name=Ac%00me", false},
	} {
		reached = false
		r := httptest.NewRequest(tc.method, tc.target, strings.NewReader(tc.body))
		if tc.body != "" {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if reached != tc.ok || (!tc.ok && w.Code != http.StatusBadRequest) {
			t.Errorf("%s %s %q: reached %v, code %d", tc.method, tc.target, tc.body, reached, w.Code)
		}
	}
	// A form value is still readable by the handler after the check.
	var got string
	h = noNUL(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.FormValue("name") }))
	r := httptest.NewRequest("POST", "/customers", strings.NewReader("name=Acme"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if got != "Acme" {
		t.Fatalf("form value after the check: %q", got)
	}
}

func TestAPIBodyNUL(t *testing.T) {
	var v struct{ Name string }
	for body, ok := range map[string]bool{`{"Name":"x"}`: true, `{"Name":"a\u0000b"}`: false} {
		r := httptest.NewRequest("POST", "/api/v1/x", strings.NewReader(body))
		if err := apiBody(r, &v); (err == nil) != ok {
			t.Errorf("%s: %v", body, err)
		}
	}
}

// The API refuses a NUL character in a query value with 400 and JSON
// (it used to reach the database and answer 500); the JSON body keeps its
// own check, and a form-encoded body is not read here.
func TestAPINoNUL(t *testing.T) {
	var reached bool
	var body string
	h := apiNoNUL(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached = true
		b := new(strings.Builder)
		_, _ = io.Copy(b, r.Body)
		body = b.String()
	}))
	for _, tc := range []struct {
		target string
		ok     bool
	}{
		{"/api/v1/devices?q=abc", true},
		{"/api/v1/devices?q=%00", false},
		{"/api/v1/devices?customer=1&q=a%00b", false},
	} {
		reached = false
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", tc.target, nil))
		if reached != tc.ok || (!tc.ok && (w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"error"`))) {
			t.Errorf("%s: reached %v, code %d %s", tc.target, reached, w.Code, w.Body.String())
		}
	}
	r := httptest.NewRequest("POST", "/api/v1/devices/1/tasks", strings.NewReader("a=b%00"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if !reached || body != "a=b%00" {
		t.Fatalf("the body was read: reached %v, %q", reached, body)
	}
}
