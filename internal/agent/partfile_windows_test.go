//go:build windows

package agent

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
	"golang.org/x/sys/windows"
)

// A symbolic link to a folder inside the same drive (relative, so os.Root
// would follow it) is refused on the way like a junction; as the last
// element it is deleted itself.
func TestFileManagerRefusesRelativeSymlinkInPath(t *testing.T) {
	base := t.TempDir()
	victim := filepath.Join(base, "victim")
	_ = os.MkdirAll(victim, 0o700)
	keep := filepath.Join(victim, "keep.txt")
	_ = os.WriteFile(keep, []byte("keep"), 0o600)
	old := filepath.Join(base, "old")
	if err := os.Symlink("victim", old); err != nil {
		t.Skip("no symbolic links here (needs Developer Mode):", err)
	}

	if _, err := call(t, proto.KindFSDelete, proto.FSPath{Path: filepath.Join(old, "keep.txt")}); !errors.Is(err, errThroughLink) {
		t.Fatalf("delete through a symbolic link: %v", err)
	}
	if _, err := call(t, proto.KindFSWrite, proto.FSWrite{Path: filepath.Join(old, "up.bin"), Data: []byte("x"), Final: true}); !errors.Is(err, errThroughLink) {
		t.Fatalf("upload through a symbolic link: %v", err)
	}
	if _, err := call(t, proto.KindFSMkdir, proto.FSPath{Path: filepath.Join(old, "new")}); !errors.Is(err, errThroughLink) {
		t.Fatalf("new folder through a symbolic link: %v", err)
	}
	other := filepath.Join(base, "a.txt")
	_ = os.WriteFile(other, []byte("a"), 0o600)
	if _, err := call(t, proto.KindFSRename, proto.FSRename{From: other, To: filepath.Join(old, "a.txt")}); !errors.Is(err, errThroughLink) {
		t.Fatalf("rename through a symbolic link: %v", err)
	}
	if des, _ := os.ReadDir(victim); len(des) != 1 {
		t.Fatalf("the folder behind the link changed: %v", des)
	}

	if _, err := call(t, proto.KindFSDelete, proto.FSPath{Path: old, Recursive: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(old); err == nil {
		t.Fatal("the link is still there")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("the link's target was emptied")
	}
}

// A junction of SYSTEM/Administrators that a user could delete and make
// anew (it sits in, or itself is, something a user may change) is not a
// root base: the path through it is refused.
func TestJunctionUserCanReplaceIsNoRoot(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "volume")
	_ = os.MkdirAll(target, 0o700)
	_ = os.WriteFile(filepath.Join(target, "a.txt"), []byte("a"), 0o600)
	mnt := filepath.Join(base, "mnt")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", mnt, target).CombinedOutput(); err != nil {
		t.Skipf("no junction here: %v %s", err, out)
	}
	oldT, oldF := reparseTrusted, fixedInPlace
	t.Cleanup(func() { reparseTrusted, fixedInPlace = oldT, oldF })
	reparseTrusted = func(p string) bool { return p == mnt }

	fixedInPlace = func(string) bool { return false }
	if b, _ := rootFor(filepath.Join(mnt, "a.txt")); b == mnt {
		t.Fatal("a replaceable junction is the root")
	}
	if _, err := call(t, proto.KindFSMkdir, proto.FSPath{Path: filepath.Join(mnt, "new")}); !errors.Is(err, errThroughLink) {
		t.Fatalf("new folder through a replaceable junction: %v", err)
	}

	fixedInPlace = func(p string) bool { return p == mnt }
	if b, _ := rootFor(filepath.Join(mnt, "a.txt")); b != mnt {
		t.Fatalf("root %q, want the junction", b)
	}
	if _, err := call(t, proto.KindFSMkdir, proto.FSPath{Path: filepath.Join(mnt, "new")}); err != nil {
		t.Fatalf("new folder under a fixed junction: %v", err)
	}
}

// othersMay sees a user's folder as changeable and the Windows folder as
// not; aceGives counts only allow entries for others on the entry itself.
func TestOthersMayReplace(t *testing.T) {
	if !othersMay(t.TempDir(), replaceChildRights) {
		t.Error("a user's temp folder counts as fixed")
	}
	if othersMay(os.Getenv("SystemRoot"), replaceChildRights) {
		t.Error("the Windows folder counts as changeable by users")
	}
	users, _ := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	creator, _ := windows.CreateWellKnownSid(windows.WinCreatorOwnerSid)
	for _, c := range []struct {
		name   string
		typ    byte
		flags  byte
		mask   uint32
		sid    *windows.SID
		rights uint32
		want   bool
	}{
		{"users delete child", windows.ACCESS_ALLOWED_ACE_TYPE, 0, 0x40, users, replaceChildRights, true},
		{"users delete", windows.ACCESS_ALLOWED_ACE_TYPE, 0, windows.DELETE, users, replaceRights, true},
		{"users full", windows.ACCESS_ALLOWED_ACE_TYPE, 0, 0x1f01ff, users, replaceRights, true},
		{"users add folder", windows.ACCESS_ALLOWED_ACE_TYPE, 0, 0x4, users, replaceChildRights, false},
		{"users inherit-only", windows.ACCESS_ALLOWED_ACE_TYPE, windows.INHERIT_ONLY_ACE, 0x1f01ff, users, replaceRights, false},
		{"users deny", windows.ACCESS_DENIED_ACE_TYPE, 0, 0x40, users, replaceChildRights, false},
		{"system", windows.ACCESS_ALLOWED_ACE_TYPE, 0, 0x1f01ff, system, replaceRights, false},
		{"creator owner", windows.ACCESS_ALLOWED_ACE_TYPE, 0, 0x1f01ff, creator, replaceRights, false},
	} {
		if got := aceGives(c.typ, c.flags, c.mask, c.sid, c.rights); got != c.want {
			t.Errorf("%s: got %v", c.name, got)
		}
	}
}

// A user's folder turned into a junction does not redirect uploads or
// deletes: nothing is written or removed where the junction points.
func TestFileManagerRefusesJunctionInPath(t *testing.T) {
	base := t.TempDir()
	victim := filepath.Join(base, "victim")
	_ = os.MkdirAll(victim, 0o700)
	keep := filepath.Join(victim, "keep.txt")
	_ = os.WriteFile(keep, []byte("keep"), 0o600)
	_ = os.WriteFile(filepath.Join(victim, "up.bin"+partSuffix), []byte("old"), 0o600)
	user := filepath.Join(base, "Downloads")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", user, victim).CombinedOutput(); err != nil {
		t.Skipf("no junction here: %v %s", err, out)
	}

	_, err := call(t, proto.KindFSWrite, proto.FSWrite{Path: filepath.Join(user, "up.bin"), Data: []byte("x"), Final: true})
	if !errors.Is(err, errThroughLink) {
		t.Fatalf("upload through a junction: %v", err)
	}
	if b, _ := os.ReadFile(filepath.Join(victim, "up.bin"+partSuffix)); string(b) != "old" {
		t.Fatal("the part file behind the junction was touched")
	}
	if _, err := os.Stat(filepath.Join(victim, "up.bin")); err == nil {
		t.Fatal("a file was written behind the junction")
	}
	if _, err := call(t, proto.KindFSDelete, proto.FSPath{Path: filepath.Join(user, "keep.txt")}); !errors.Is(err, errThroughLink) {
		t.Fatalf("delete through a junction: %v", err)
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("the file behind the junction was deleted")
	}

	// The junction itself (last in the path) is removed, not its target.
	if _, err := call(t, proto.KindFSDelete, proto.FSPath{Path: user, Recursive: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(user); err == nil {
		t.Fatal("the junction is still there")
	}
	if _, err := os.Stat(keep); err != nil {
		t.Fatal("the junction's target was emptied")
	}
}

// A device name (NUL, CON …) is not read as a file.
func TestReadRefusesDevice(t *testing.T) {
	_, err := call(t, proto.KindFSRead, proto.FSRead{Path: filepath.Join(t.TempDir(), "NUL"), Length: 10})
	if err == nil {
		t.Fatal("a device was read")
	}
}

// A junction in place of the part file is removed, not followed, and the
// upload goes on.
func TestUploadReplacesPartJunction(t *testing.T) {
	base := t.TempDir()
	other := filepath.Join(base, "other")
	_ = os.MkdirAll(other, 0o700)
	_ = os.WriteFile(filepath.Join(other, "keep.txt"), []byte("keep"), 0o600)
	target := filepath.Join(base, "up.bin")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", target+partSuffix, other).CombinedOutput(); err != nil {
		t.Skipf("no junction here: %v %s", err, out)
	}
	if _, err := call(t, proto.KindFSWrite, proto.FSWrite{Path: target, Data: []byte("data"), Final: true}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "data" {
		t.Fatalf("upload: %q", b)
	}
	if _, err := os.Stat(filepath.Join(other, "keep.txt")); err != nil {
		t.Fatal("the junction's target was touched")
	}
}

// Rename and new folder through a user's junction are refused too; through
// a junction or mount point of SYSTEM/Administrators (a volume mounted in a
// folder, C:\ClusterStorage\Volume1) everything works.
func TestFileManagerJunctionOwner(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "volume")
	_ = os.MkdirAll(target, 0o700)
	_ = os.WriteFile(filepath.Join(target, "a.txt"), []byte("a"), 0o600)
	mnt := filepath.Join(base, "mnt")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", mnt, target).CombinedOutput(); err != nil {
		t.Skipf("no junction here: %v %s", err, out)
	}
	old := reparseTrusted
	t.Cleanup(func() { reparseTrusted = old })

	reparseTrusted = func(string) bool { return false }
	if _, err := call(t, proto.KindFSRename, proto.FSRename{From: filepath.Join(mnt, "a.txt"), To: filepath.Join(mnt, "b.txt")}); !errors.Is(err, errThroughLink) {
		t.Fatalf("rename through a user's junction: %v", err)
	}
	if _, err := call(t, proto.KindFSMkdir, proto.FSPath{Path: filepath.Join(mnt, "new")}); !errors.Is(err, errThroughLink) {
		t.Fatalf("new folder through a user's junction: %v", err)
	}

	reparseTrusted = func(p string) bool { return p == mnt }
	if _, err := call(t, proto.KindFSRename, proto.FSRename{From: filepath.Join(mnt, "a.txt"), To: filepath.Join(mnt, "b.txt")}); err != nil {
		t.Fatalf("rename under a trusted mount point: %v", err)
	}
	if _, err := call(t, proto.KindFSMkdir, proto.FSPath{Path: filepath.Join(mnt, "new")}); err != nil {
		t.Fatalf("new folder under a trusted mount point: %v", err)
	}
	if _, err := call(t, proto.KindFSWrite, proto.FSWrite{Path: filepath.Join(mnt, "up.bin"), Data: []byte("x"), Final: true}); err != nil {
		t.Fatalf("upload under a trusted mount point: %v", err)
	}
	if _, err := call(t, proto.KindFSDelete, proto.FSPath{Path: filepath.Join(mnt, "b.txt")}); err != nil {
		t.Fatalf("delete under a trusted mount point: %v", err)
	}
	for _, f := range []string{"new", "up.bin"} {
		if _, err := os.Stat(filepath.Join(target, f)); err != nil {
			t.Fatalf("%s missing behind the mount point: %v", f, err)
		}
	}
	if _, err := os.Stat(filepath.Join(target, "b.txt")); err == nil {
		t.Fatal("b.txt not deleted")
	}
}
