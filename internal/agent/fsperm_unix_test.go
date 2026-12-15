//go:build !windows

package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
)

func modeOf(t *testing.T, p string) os.FileMode {
	t.Helper()
	st, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	return st.Mode().Perm()
}

// A new upload is 0600 unless a mode is given; a replaced file keeps the
// old file's mode; the mode is set before the file has its name.
func TestUploadPermissions(t *testing.T) {
	dir := t.TempDir()
	up := func(name, mode, owner string, overwrite bool) error {
		_, err := call(t, proto.KindFSWrite, proto.FSWrite{Path: filepath.Join(dir, name), Data: []byte("x"), Final: true, Overwrite: overwrite, Mode: mode, Owner: owner})
		return err
	}
	if err := up("new", "", "", false); err != nil || modeOf(t, filepath.Join(dir, "new")) != 0o600 {
		t.Fatalf("new file: %v %v", err, modeOf(t, filepath.Join(dir, "new")))
	}
	if err := up("given", "0644", "", false); err != nil || modeOf(t, filepath.Join(dir, "given")) != 0o644 {
		t.Fatalf("given mode: %v", err)
	}
	old := filepath.Join(dir, "script.sh")
	os.WriteFile(old, []byte("old"), 0o600)
	os.Chmod(old, 0o750)
	if err := up("script.sh", "", "", true); err != nil || modeOf(t, old) != 0o750 {
		t.Fatalf("replace did not keep the mode: %v %v", err, modeOf(t, old))
	}
	if err := up("script.sh", "0700", "", true); err != nil || modeOf(t, old) != 0o700 {
		t.Fatalf("replace with a mode: %v %v", err, modeOf(t, old))
	}
	// Owner by number (the test's own user and group: no root needed).
	me := strconv.Itoa(os.Getuid()) + ":" + strconv.Itoa(os.Getgid())
	if err := up("mine", "0640", me, false); err != nil || modeOf(t, filepath.Join(dir, "mine")) != 0o640 {
		t.Fatalf("own owner: %v", err)
	}
	// A replaced link is not followed for the old mode.
	os.WriteFile(filepath.Join(dir, "real"), []byte("r"), 0o600)
	os.Chmod(filepath.Join(dir, "real"), 0o755)
	os.Symlink("real", filepath.Join(dir, "lnk"))
	if err := up("lnk", "", "", true); err != nil || modeOf(t, filepath.Join(dir, "lnk")) != 0o600 {
		t.Fatalf("replaced link: %v", err)
	}
}

// Bad modes and unknown owners stop an upload before any data is written.
func TestUploadPermissionsRefused(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct{ mode, owner, want string }{
		{"4755", "", "setuid"},
		{"1777", "", "setuid"},
		{"75", "", "octal"},
		{"", "no-such-user-rmmzit", "unknown user"},
		{"", ":no-such-group-rmmzit", "unknown group"},
		{"", "Root;rm", "not a valid owner"},
	} {
		target := filepath.Join(dir, "f")
		_, err := call(t, proto.KindFSWrite, proto.FSWrite{Path: target, Data: []byte("data"), Mode: c.mode, Owner: c.owner})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q %q: %v", c.mode, c.owner, err)
		}
		if _, err := os.Lstat(target + partSuffix); err == nil {
			t.Errorf("%q %q: data written", c.mode, c.owner)
		}
	}
}

func TestChmod(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "f")
	os.WriteFile(f, []byte("x"), 0o600)
	if _, err := call(t, proto.KindFSChmod, proto.FSChmod{Path: f, Mode: "0644"}); err != nil || modeOf(t, f) != 0o644 {
		t.Fatalf("chmod: %v", err)
	}
	sub := filepath.Join(dir, "sub")
	os.Mkdir(sub, 0o700)
	os.WriteFile(filepath.Join(sub, "in"), []byte("x"), 0o600)
	if _, err := call(t, proto.KindFSChmod, proto.FSChmod{Path: sub, Mode: "755"}); err != nil || modeOf(t, sub) != 0o755 {
		t.Fatalf("folder: %v", err)
	}
	if modeOf(t, filepath.Join(sub, "in")) != 0o600 {
		t.Fatal("a folder's chmod changed its contents")
	}
	me := strconv.Itoa(os.Getuid())
	if _, err := call(t, proto.KindFSChmod, proto.FSChmod{Path: f, Owner: me}); err != nil {
		t.Fatalf("owner only: %v", err)
	}
	// Never through a link: the target keeps its mode.
	lnk := filepath.Join(dir, "lnk")
	os.Symlink(f, lnk)
	if _, err := call(t, proto.KindFSChmod, proto.FSChmod{Path: lnk, Mode: "0777"}); err == nil || modeOf(t, f) != 0o644 {
		t.Fatalf("chmod through a link: %v %v", err, modeOf(t, f))
	}
	// A file with a second name (hard link) is refused: the other name may
	// be a file elsewhere that a user linked into their folder.
	hl := filepath.Join(dir, "hl")
	if err := os.Link(f, hl); err == nil {
		if _, err := call(t, proto.KindFSChmod, proto.FSChmod{Path: hl, Mode: "0600"}); err == nil || modeOf(t, f) != 0o644 {
			t.Fatalf("chmod of a hard link: %v %v", err, modeOf(t, f))
		}
		os.Remove(hl)
	}
	for _, a := range []proto.FSChmod{
		{Path: f},
		{Path: f, Mode: "4755"},
		{Path: f, Owner: "no-such-user-rmmzit"},
		{Path: "/"},
		{Path: "/etc", Mode: "0755"},
		{Path: "relative", Mode: "0644"},
	} {
		if _, err := call(t, proto.KindFSChmod, a); err == nil {
			t.Errorf("%+v accepted", a)
		}
	}
	if modeOf(t, f) != 0o644 {
		t.Fatal("a refused chmod changed the file")
	}
}
