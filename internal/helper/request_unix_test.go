//go:build !windows

package helper

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The root helper reads only a regular request file of at most 64 KiB:
// a link (to /dev/zero, a secret) or a pipe is refused and removed, and
// the helper does not hang or read without end.
func TestRequestFileGuard(t *testing.T) {
	h, _ := newHelper(t)
	req := filepath.Join(h.dir(), RequestFile)
	_ = os.MkdirAll(h.dir(), 0o750)

	if err := os.Symlink("/dev/zero", req); err != nil {
		t.Skip("no symlinks here:", err)
	}
	if err := h.Handle(t.Context()); err == nil {
		t.Fatal("a link as request was read")
	}
	if _, err := os.Lstat(req); err == nil {
		t.Fatal("the link was left in place")
	}

	if err := syscall.Mkfifo(req, 0o600); err == nil {
		done := make(chan error, 1)
		go func() { done <- h.Handle(t.Context()) }()
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("a pipe as request was read")
			}
		case <-time.After(5 * time.Second):
			t.Fatal("the helper hangs on a pipe")
		}
	}

	big := make([]byte, 65<<10)
	_ = os.WriteFile(req, big, 0o600)
	if err := h.Handle(t.Context()); err == nil {
		t.Fatal("a request over 64 KiB was read")
	}
}
