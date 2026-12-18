package helper

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A regular server.json of the new version and a console that answers:
// the update counts as healthy.
func TestHealthyReadsServerFile(t *testing.T) {
	h, _ := newHelper(t)
	h.healthWait = 5 * time.Second
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/login" {
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	addr := strings.TrimPrefix(srv.URL, "https://")
	b, _ := json.Marshal(ServerInfo{Version: "0.4.0", MgmtListen: addr})
	_ = os.MkdirAll(h.dir(), 0o750)
	_ = os.WriteFile(filepath.Join(h.dir(), ServerFile), b, 0o600)
	if err := h.healthy(t.Context(), "0.4.0"); err != nil {
		t.Fatal(err)
	}
	// Still the old version: not healthy.
	h.healthWait = 300 * time.Millisecond
	if err := h.healthy(t.Context(), "0.5.0"); err == nil || !strings.Contains(err.Error(), "the new version did not start") {
		t.Fatalf("old version counted: %v", err)
	}
}
