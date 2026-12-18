//go:build !windows

package helper

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// server.json is written by the console user: a link (to /dev/zero) or a
// pipe in its place is refused at once, and the update check neither hangs
// nor reads without end.
func TestServerFileGuard(t *testing.T) {
	h, _ := newHelper(t)
	h.healthWait = 300 * time.Millisecond
	_ = os.MkdirAll(h.dir(), 0o750)
	p := filepath.Join(h.dir(), ServerFile)

	check := func(kind string) {
		t.Helper()
		if _, err := readConsoleFile(p, ServerFile); err == nil {
			t.Fatalf("server.json as %s was read", kind)
		}
		done := make(chan error, 1)
		go func() { done <- h.healthy(t.Context(), "0.4.0", time.Now()) }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatalf("server.json as %s counted as healthy", kind)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("the helper hangs on server.json as %s", kind)
		}
	}

	if err := os.Symlink("/dev/zero", p); err != nil {
		t.Skip("no symlinks here:", err)
	}
	check("a link to /dev/zero")
	_ = os.Remove(p)

	if err := syscall.Mkfifo(p, 0o600); err == nil {
		check("a pipe")
		_ = os.Remove(p)
	}

	_ = os.WriteFile(p, make([]byte, 65<<10), 0o600)
	check("a file over 64 KiB")
}
