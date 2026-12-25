//go:build linux

package agent

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestReadXauthority(t *testing.T) {
	dir := t.TempDir()
	good := filepath.Join(dir, "good")
	if err := os.WriteFile(good, []byte("cookie"), 0o600); err != nil {
		t.Fatal(err)
	}
	link, fifo, big := filepath.Join(dir, "link"), filepath.Join(dir, "fifo"), filepath.Join(dir, "big")
	_ = os.Symlink(good, link)
	_ = syscall.Mkfifo(fifo, 0o600)
	_ = os.WriteFile(big, make([]byte, maxXauthority+1), 0o600)
	me := os.Getuid()
	other := me + 1
	for _, tc := range []struct {
		path string
		uid  int
		ok   bool
	}{
		{good, 0, true}, {link, 0, true}, {good, other, false}, {link, other, false},
		{fifo, 0, false}, {big, 0, false}, {dir, 0, false}, {"good", 0, false}, {filepath.Join(dir, "none"), 0, false},
	} {
		if b, err := readXauthority(tc.path, tc.uid); (err == nil) != tc.ok || tc.ok && string(b) != "cookie" {
			t.Errorf("%s for %d: %q, %v", tc.path, tc.uid, b, err)
		}
	}
	if me != 0 { // the server of a user: the own file, not through a link
		if _, err := readXauthority(good, me); err != nil {
			t.Error(err)
		}
		if _, err := readXauthority(link, me); err == nil {
			t.Error("a link was followed")
		}
	}

	p, remove, err := copyXauthority(dir, xServer{auth: good})
	if err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(p); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatal(fi, err)
	}
	remove()
	if _, err := os.Stat(p); err == nil {
		t.Fatal("the copy is left")
	}
}
