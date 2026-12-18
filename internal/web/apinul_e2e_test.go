package web_test

import (
	"net/http"
	"strings"
	"testing"
)

// A NUL character in an API query value is a 400, not an internal error;
// the JSON body keeps its own check.
func TestAPIQueryNUL(t *testing.T) {
	e := newEnv(t)
	admin, sec := e.setupAdmin("192.168.1.10")
	ro := tokenRE.FindString(e.newToken(admin, sec, "name", "reader", "role", "readonly", "days", "30").body)
	rw := tokenRE.FindString(e.newToken(admin, sec, "name", "writer", "role", "admin", "days", "30").body)
	if ro == "" || rw == "" {
		t.Fatal("no token")
	}
	if c, body := apiCall(e, ro, "GET", "/api/v1/devices?q=%00", ""); c != http.StatusBadRequest || !strings.Contains(body, `"error": "a value holds a NUL character"`) {
		t.Fatalf("NUL: %d %s", c, body)
	}
	if c, _ := apiCall(e, ro, "GET", "/api/v1/devices?q=abc", ""); c != http.StatusOK {
		t.Fatalf("plain query: %d", c)
	}
	d := e.device(t, "nul-host", "Microsoft Windows 11 Pro")
	if c, body := apiCall(e, rw, "POST", "/api/v1/devices/"+itoa(d.ID)+"/tasks", `{"kind":"a\u0000"}`); c != http.StatusBadRequest || !strings.Contains(body, "NUL") {
		t.Fatalf("NUL in the body: %d %s", c, body)
	}
}
