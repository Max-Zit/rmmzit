package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/helper"
	"github.com/max-zit/rmmzit/internal/update"
	"github.com/max-zit/rmmzit/internal/web"
)

// releaseSource serves a signed manifest of version and counts how often
// manifest.json is read.
func releaseSource(t *testing.T, version string) (string, *atomic.Int32) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	raw, _ := json.Marshal(update.Manifest{Product: "rmmzit", Version: version})
	var reads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "/manifest.json"):
			reads.Add(1)
			_, _ = w.Write(raw)
		case strings.HasSuffix(r.URL.Path, "/manifest.json.sig"):
			_, _ = w.Write(update.Sign(raw, priv))
		default:
			http.NotFound(w, r)
		}
	}))
	old := update.TrustedKeys
	update.TrustedKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	t.Cleanup(func() { srv.Close(); update.TrustedKeys = old })
	return srv.URL, &reads
}

// A restart within six hours of the last check does not read the release
// source again; it keeps the checked version (notice, automatic install)
// and waits for the rest of the six hours. After six hours, with another
// source, or with a stored manifest that no longer verifies, it reads it.
func TestUpdateCheckAcrossRestarts(t *testing.T) {
	e := newEnv(t)
	src, reads := releaseSource(t, "99.0.0")
	t.Setenv("RMMZIT_UPDATE_SOURCE", src)
	ctx := context.Background()

	restart := func() *web.Server {
		s, err := web.New(ctx, e.st, slog.New(slog.NewTextHandler(io.Discard, nil)))
		if err != nil {
			t.Fatal(err)
		}
		s.SetClock(func() time.Time { return e.now })
		return s
	}

	// First start: nothing stored, so it checks.
	if w := e.srv.StartUpdateCheckForTest(ctx); w != 6*time.Hour || reads.Load() != 1 || e.srv.LatestForTest() != "99.0.0" {
		t.Fatalf("first start: wait %v, reads %d, latest %q", w, reads.Load(), e.srv.LatestForTest())
	}

	// Restart two hours later: no read, the version is known, the next
	// check comes four hours later.
	e.now = e.now.Add(2 * time.Hour)
	s := restart()
	if w := s.StartUpdateCheckForTest(ctx); w != 4*time.Hour || reads.Load() != 1 || s.LatestForTest() != "99.0.0" {
		t.Fatalf("restart after 2 h: wait %v, reads %d, latest %q", w, reads.Load(), s.LatestForTest())
	}
	// The notice still shows after that restart.
	e.srv, e.h = s, s.Handler()
	admin, sec := e.setupAdmin("192.168.1.10")
	if b := admin.get("/devices").body; !strings.Contains(b, `class="flash warn upd"`) || !strings.Contains(b, "99.0.0") {
		t.Fatal("no update notice after a restart without a check")
	}

	// The automatic installation in the chosen hour works after that
	// restart too (from the stored check, without reading the source).
	if err := e.st.SetSetting(ctx, "server_updates", web.UpdateSettings{Auto: true, Hour: e.now.Hour()}); err != nil {
		t.Fatal(err)
	}
	s.Version, s.DataDir, s.HelperAvailable = "0.17.1", t.TempDir(), func() bool { return true }
	if !s.AutoInstallForTest(ctx) || !helper.Pending(s.DataDir) || reads.Load() != 1 {
		t.Fatalf("automatic install after a restart: pending %v, reads %d", helper.Pending(s.DataDir), reads.Load())
	}

	// Six hours after the check: due, it reads.
	e.now = e.now.Add(4 * time.Hour)
	if w := restart().StartUpdateCheckForTest(ctx); w != 6*time.Hour || reads.Load() != 2 {
		t.Fatalf("restart after 6 h: wait %v, reads %d", w, reads.Load())
	}

	// A manual check counts as the last check too.
	e.now = e.now.Add(5 * time.Hour)
	admin = e.client("192.168.1.10") // the session expired meanwhile
	admin.post("/login", "username", "admin", "password", "admin password 123")
	admin.post("/login/2fa", "code", e.code(sec))
	if r := admin.post("/settings/version/check"); r.code != http.StatusSeeOther || reads.Load() != 3 {
		t.Fatalf("manual check: %d, reads %d", r.code, reads.Load())
	}
	e.now = e.now.Add(time.Hour)
	if w := restart().StartUpdateCheckForTest(ctx); w != 5*time.Hour || reads.Load() != 3 {
		t.Fatalf("restart after a manual check: wait %v, reads %d", w, reads.Load())
	}

	// A clock that went back is not trusted.
	e.now = e.now.Add(-2 * time.Hour)
	if restart().StartUpdateCheckForTest(ctx); reads.Load() != 4 {
		t.Fatalf("clock back: reads %d", reads.Load())
	}

	// Another source (channel change, RMMZIT_UPDATE_SOURCE) checks at once.
	src2, reads2 := releaseSource(t, "99.0.1")
	t.Setenv("RMMZIT_UPDATE_SOURCE", src2)
	if s := restart(); s.StartUpdateCheckForTest(ctx) != 6*time.Hour || reads2.Load() != 1 || s.LatestForTest() != "99.0.1" {
		t.Fatalf("other source: reads %d, latest %q", reads2.Load(), s.LatestForTest())
	}

	// A stored manifest whose key is no longer trusted is not used.
	update.TrustedKeys = []string{base64.StdEncoding.EncodeToString(make([]byte, 32))}
	if s := restart(); s.StartUpdateCheckForTest(ctx) != 6*time.Hour || reads2.Load() != 2 || s.LatestForTest() != "" {
		t.Fatalf("untrusted stored manifest: reads %d, latest %q", reads2.Load(), s.LatestForTest())
	}
}
