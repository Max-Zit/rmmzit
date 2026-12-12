//go:build windows

package agent

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
)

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
