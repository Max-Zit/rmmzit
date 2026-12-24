package helper

import (
	"context"
	"encoding/json"
	"errors"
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
	if err := h.healthy(t.Context(), "0.4.0", time.Now()); err != nil {
		t.Fatal(err)
	}
	// Still the old version: not healthy.
	h.healthWait = 300 * time.Millisecond
	if err := h.healthy(t.Context(), "0.5.0", time.Now()); err == nil || !strings.Contains(err.Error(), "the new version did not start") {
		t.Fatalf("old version counted: %v", err)
	}
}

// When the new version never starts, the result says why: the console's
// own start error from its journal since the restart.
func TestHealthyShowsStartError(t *testing.T) {
	h, _ := newHelper(t)
	h.healthWait = 300 * time.Millisecond
	since := time.Unix(1765000000, 0)
	var args []string
	h.Run = func(_ context.Context, name string, a ...string) ([]byte, error) {
		if name != "journalctl" {
			return nil, nil
		}
		args = a
		return []byte("Started rmmzit-server.service - RMMZit server.\n" +
			"error: --dev-no-2fa needs --dev-embedded-db (or RMMZIT_ALLOW_DEV_NO_2FA=1 on a lab server)\n" +
			"rmmzit-server.service: Main process exited, code=exited, status=1/FAILURE\n" +
			"error: --dev-no-2fa needs --dev-embedded-db (or RMMZIT_ALLOW_DEV_NO_2FA=1 on a lab server)\n" +
			"rmmzit-server.service: Failed with result 'exit-code'.\n"), nil
	}
	err := h.healthy(t.Context(), "0.4.0", since)
	want := "the console did not come back: the new version did not start: error: --dev-no-2fa needs --dev-embedded-db (or RMMZIT_ALLOW_DEV_NO_2FA=1 on a lab server)"
	if err == nil || err.Error() != want {
		t.Fatalf("error %v, want %q", err, want)
	}
	if strings.Join(args, " ") != "-u rmmzit-server --since @1765000000 --no-pager -q -o cat -n 500" {
		t.Fatalf("journalctl %v", args)
	}

	// No journalctl (a container): the message stays as it was.
	h.Run = func(_ context.Context, name string, _ ...string) ([]byte, error) {
		if name == "journalctl" {
			return nil, errors.New("exec: \"journalctl\": executable file not found in $PATH")
		}
		return nil, nil
	}
	if err := h.healthy(t.Context(), "0.4.0", since); err == nil || err.Error() != "the console did not come back: the new version did not start" {
		t.Fatalf("without journalctl: %v", err)
	}
}

func TestLastErrors(t *testing.T) {
	long := "error: " + strings.Repeat("x", 400)
	for _, c := range []struct{ name, in, want string }{
		{"empty", "", ""},
		{"no errors: last lines", "a\nb\nc\n", "b | c"},
		{"slog error", "time=1 level=INFO msg=start\ntime=2 level=ERROR msg=\"database\" err=\"connection refused\"\n", "time=2 level=ERROR msg=\"database\" err=\"connection refused\""},
		{"two different", "error: one\nx\nerror: two\nerror: two\n", "error: one | error: two"},
		{"repeated", "error: same\nerror: same\nerror: same\n", "error: same"},
		{"control characters", "error: a\x1b[31mb\tc\r\n", "error: a [31mb c"},
		{"clipped", long, long[:297] + "..."},
		{"error: inside a value is not an error line", "time=1 level=INFO msg=login user=\"error: x\"\nerror: real\n", "error: real"},
		{"level=ERROR inside a value", "time=1 level=WARN msg=\"level=ERROR\"\ntime=2 level=ERROR msg=db\n", "time=2 level=ERROR msg=db"},
	} {
		if got := lastErrors(c.in); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
}

// A console bound to one address is asked there first, then on this
// machine's own address, where it listens too.
func TestConsoleAddrs(t *testing.T) {
	for in, want := range map[string]string{
		":8443":             "127.0.0.1:8443 [::1]:8443",
		"0.0.0.0:8443":      "127.0.0.1:8443 [::1]:8443",
		"192.168.1.10:8443": "192.168.1.10:8443 127.0.0.1:8443 [::1]:8443",
		"127.0.0.1:8443":    "127.0.0.1:8443 [::1]:8443",
		"[fd00::5]:443":     "[fd00::5]:443 127.0.0.1:443 [::1]:443",
		"nonsense":          "",
	} {
		if got := strings.Join(consoleAddrs(in), " "); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
	for in, want := range map[string]string{":8443": "", "0.0.0.0:8443": "", "[::]:8443": "", "127.0.0.1:8443": "", "[::1]:8443": "",
		"192.168.1.10:8443": "127.0.0.1:8443", "[fd00::5]:443": "127.0.0.1:443"} {
		if got := LoopbackListen(in); got != want {
			t.Errorf("loopback of %s: %q", in, got)
		}
	}
}

// The address the console is bound to refuses this machine (allow-list);
// the machine's own address answers.
func TestConsoleAnswersOnLoopback(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	defer srv.Close()
	_, port, _ := strings.Cut(strings.TrimPrefix(srv.URL, "https://"), ":")
	if err := ConsoleAnswers(t.Context(), "127.0.0.77:"+port); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	if err := ConsoleAnswers(t.Context(), "127.0.0.77:"+port); err == nil {
		t.Fatal("nothing listens, but it counts as healthy")
	}
}
