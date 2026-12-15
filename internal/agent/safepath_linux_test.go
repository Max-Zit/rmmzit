//go:build linux

package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
	"golang.org/x/sys/unix"
)

// setLinkTrust replaces the "is this link trusted" check for one test.
func setLinkTrust(t *testing.T, f func(path string) bool) {
	t.Helper()
	old := linkTrusted
	linkTrusted = func(p string, _, _ *unix.Stat_t) bool { return f(p) }
	t.Cleanup(func() { linkTrusted = old })
}

// victimDir makes a folder with a file that must survive the test.
func victimDir(t *testing.T, base string) (string, string) {
	t.Helper()
	victim := filepath.Join(base, "victim")
	if err := os.MkdirAll(victim, 0o700); err != nil {
		t.Fatal(err)
	}
	keep := filepath.Join(victim, "keep.txt")
	if err := os.WriteFile(keep, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	return victim, keep
}

// Only a link that belongs to root, in a folder of root that nobody else
// may write to, is followed.
func TestLinkTrustedRule(t *testing.T) {
	for _, c := range []struct {
		linkUID, dirUID, dirMode uint32
		want                     bool
	}{
		{0, 0, unix.S_IFDIR | 0o755, true},
		{0, 0, unix.S_IFDIR | 0o700, true},
		{0, 0, unix.S_IFDIR | 0o1777, false}, // /tmp
		{0, 0, unix.S_IFDIR | 0o775, false},
		{0, 1000, unix.S_IFDIR | 0o755, false},
		{1000, 0, unix.S_IFDIR | 0o755, false},
	} {
		link := unix.Stat_t{Uid: c.linkUID, Mode: unix.S_IFLNK | 0o777}
		dir := unix.Stat_t{Uid: c.dirUID, Mode: c.dirMode}
		if got := linkTrusted("/x/link", &link, &dir); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}

// A user's folder swapped for a link does not redirect a delete, rename,
// new folder or upload: each is refused and nothing behind the link
// changes.
func TestFileManagerRefusesUserLinkInPath(t *testing.T) {
	base := t.TempDir()
	setLinkTrust(t, func(p string) bool { return !strings.HasPrefix(p, base) })
	victim, keep := victimDir(t, base)
	old := filepath.Join(base, "old")
	if err := os.Symlink(victim, old); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(base, "a.txt")
	_ = os.WriteFile(other, []byte("a"), 0o600)

	for name, f := range map[string]func() error{
		"delete": func() error {
			_, err := call(t, proto.KindFSDelete, proto.FSPath{Path: filepath.Join(old, "keep.txt")})
			return err
		},
		"recursive delete": func() error {
			_, err := call(t, proto.KindFSDelete, proto.FSPath{Path: filepath.Join(old, "keep.txt"), Recursive: true})
			return err
		},
		"rename from": func() error {
			_, err := call(t, proto.KindFSRename, proto.FSRename{From: filepath.Join(old, "keep.txt"), To: filepath.Join(base, "k.txt")})
			return err
		},
		"rename to": func() error {
			_, err := call(t, proto.KindFSRename, proto.FSRename{From: other, To: filepath.Join(old, "a.txt")})
			return err
		},
		"new folder": func() error {
			_, err := call(t, proto.KindFSMkdir, proto.FSPath{Path: filepath.Join(old, "new")})
			return err
		},
		"upload": func() error {
			_, err := call(t, proto.KindFSWrite, proto.FSWrite{Path: filepath.Join(old, "up.bin"), Data: []byte("x"), Final: true})
			return err
		},
	} {
		if err := f(); !errors.Is(err, errUserLink) {
			t.Errorf("%s through a user's link: %v", name, err)
		}
	}
	if b, _ := os.ReadFile(keep); string(b) != "keep" {
		t.Fatal("the file behind the link was changed")
	}
	des, _ := os.ReadDir(victim)
	if len(des) != 1 {
		t.Fatalf("the folder behind the link changed: %v", des)
	}
	if _, err := os.Stat(other); err != nil {
		t.Fatal("the rename source moved")
	}
}

// A trusted link on the way (made by root, like /bin -> usr/bin) is
// followed: absolute and relative targets, also with "..".
func TestFileManagerFollowsTrustedLink(t *testing.T) {
	base := t.TempDir()
	vol := filepath.Join(base, "volume")
	_ = os.MkdirAll(filepath.Join(base, "sub"), 0o700)
	_ = os.MkdirAll(vol, 0o700)
	_ = os.WriteFile(filepath.Join(vol, "a.txt"), []byte("a"), 0o600)
	abs := filepath.Join(base, "abs")
	rel := filepath.Join(base, "sub", "rel")
	if err := os.Symlink(vol, abs); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../volume", rel); err != nil {
		t.Fatal(err)
	}
	setLinkTrust(t, func(p string) bool { return p == abs || p == rel || !strings.HasPrefix(p, base) })

	if _, err := call(t, proto.KindFSRename, proto.FSRename{From: filepath.Join(abs, "a.txt"), To: filepath.Join(rel, "b.txt")}); err != nil {
		t.Fatalf("rename through trusted links: %v", err)
	}
	if _, err := call(t, proto.KindFSMkdir, proto.FSPath{Path: filepath.Join(rel, "new")}); err != nil {
		t.Fatalf("new folder through a trusted link: %v", err)
	}
	if _, err := call(t, proto.KindFSWrite, proto.FSWrite{Path: filepath.Join(abs, "up.bin"), Data: []byte("ab"), Final: false}); err != nil {
		t.Fatalf("upload through a trusted link: %v", err)
	}
	if _, err := call(t, proto.KindFSWrite, proto.FSWrite{Path: filepath.Join(abs, "up.bin"), Offset: 2, Data: []byte("cd"), Final: true}); err != nil {
		t.Fatalf("upload through a trusted link: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(vol, "up.bin")); string(b) != "abcd" {
		t.Fatalf("upload: %q", b)
	}
	if _, err := os.Stat(filepath.Join(vol, "new")); err != nil {
		t.Fatal("new folder missing behind the link")
	}
	if _, err := call(t, proto.KindFSDelete, proto.FSPath{Path: filepath.Join(abs, "b.txt")}); err != nil {
		t.Fatalf("delete through a trusted link: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(vol, "b.txt")); err == nil {
		t.Fatal("b.txt not deleted")
	}

	// A loop of trusted links ends with an error.
	loop := filepath.Join(base, "loop")
	_ = os.Symlink("loop", loop)
	setLinkTrust(t, func(string) bool { return true })
	if _, err := call(t, proto.KindFSMkdir, proto.FSPath{Path: filepath.Join(loop, "x")}); err == nil {
		t.Fatal("a loop of links was walked")
	}
}

// A recursive delete removes links inside the folder as links and never
// goes through them; a link as the last element is deleted itself.
func TestRecursiveDeleteKeepsLinkTargets(t *testing.T) {
	base := t.TempDir()
	victim, keep := victimDir(t, base)
	tree := filepath.Join(base, "tree")
	_ = os.MkdirAll(filepath.Join(tree, "a", "b"), 0o700)
	_ = os.WriteFile(filepath.Join(tree, "a", "b", "f.txt"), []byte("f"), 0o600)
	if err := os.Symlink(victim, filepath.Join(tree, "a", "dirlink")); err != nil {
		t.Fatal(err)
	}
	_ = os.Symlink(keep, filepath.Join(tree, "a", "b", "filelink"))

	if _, err := call(t, proto.KindFSDelete, proto.FSPath{Path: tree, Recursive: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(tree); err == nil {
		t.Fatal("the folder is still there")
	}
	if b, _ := os.ReadFile(keep); string(b) != "keep" {
		t.Fatal("a link's target was deleted")
	}

	// The last element is a link to a folder: only the link goes.
	ln := filepath.Join(base, "ln")
	if err := os.Symlink(victim, ln); err != nil {
		t.Fatal(err)
	}
	if _, err := call(t, proto.KindFSDelete, proto.FSPath{Path: ln, Recursive: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(ln); err == nil {
		t.Fatal("the link is still there")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("the link's target was emptied")
	}
}
