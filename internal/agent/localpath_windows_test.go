//go:build windows

package agent

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/rd"
)

func junction(t *testing.T, link, target string) {
	t.Helper()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil {
		t.Skipf("no junction here: %v %s", err, out)
	}
}

// Listing, reading and the clipboard go through a user's junction to a
// folder on a local drive, but not through one that leads to an object of
// the system (which can lead to a network share).
func TestReadThroughJunction(t *testing.T) {
	base := t.TempDir()
	real := filepath.Join(base, "real")
	sub := filepath.Join(real, "sub")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "a.txt"), []byte("abc"), 0o600); err != nil {
		t.Fatal(err)
	}
	try := func(under string) (list, listEnd, read error, dir bool) {
		_, list = call(t, proto.KindFSList, proto.FSPath{Path: filepath.Join(under, "sub")})
		_, listEnd = call(t, proto.KindFSList, proto.FSPath{Path: under})
		_, read = call(t, proto.KindFSRead, proto.FSRead{Path: filepath.Join(under, "sub", "a.txt"), Length: 10})
		return list, listEnd, read, rd.FileItems([]string{filepath.Join(under, "sub")})[0].Dir
	}
	if a, b, c, d := try(real); a != nil || b != nil || c != nil || !d {
		t.Fatalf("no link: %v, %v, %v, %v", a, b, c, d)
	}
	near := filepath.Join(base, "near")
	junction(t, near, real)
	if a, b, c, d := try(near); a != nil || b != nil || c != nil || !d {
		t.Fatalf("junction to a folder on the drive: %v, %v, %v, %v", a, b, c, d)
	}
	chain := filepath.Join(base, "chain")
	junction(t, chain, near)
	if a, b, c, d := try(chain); a != nil || b != nil || c != nil || !d {
		t.Fatalf("two junctions: %v, %v, %v, %v", a, b, c, d)
	}

	// The same folder by its device path stands for a target of that kind.
	vol := make([]uint16, 300)
	if err := windows.GetVolumeNameForVolumeMountPoint(windows.StringToUTF16Ptr(base[:3]), &vol[0], uint32(len(vol))); err != nil {
		t.Skip(err)
	}
	away := filepath.Join(base, "away")
	junction(t, away, windows.UTF16ToString(vol)+real[3:])
	if _, err := os.Lstat(filepath.Join(away, "sub", "a.txt")); err != nil {
		t.Fatalf("Windows itself follows it: %v", err)
	}
	if a, b, c, d := try(away); !errors.Is(a, errLinkAway) || !errors.Is(b, errLinkAway) || !errors.Is(c, errLinkAway) || d {
		t.Fatalf("junction to a device path: %v, %v, %v, %v", a, b, c, d)
	}
	loop := filepath.Join(base, "loop")
	junction(t, loop, loop)
	if a, _, _, d := try(loop); a == nil || d {
		t.Fatalf("a junction to itself: %v, %v", a, d)
	}
	// The drive itself, and owners in a listing.
	if _, err := call(t, proto.KindFSList, proto.FSPath{Path: base[:3]}); err != nil {
		t.Fatal(err)
	}
	dir, _, err := openWhere(near)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if sid, err := ownerOf(dir, "sub"); err != nil || !sid.IsValid() {
		t.Fatalf("owner: %v", err)
	}
}

// A disk that an administrator mounted in a folder (no drive letter) can be
// listed, the folder itself as well as what is below it.
func TestListMountedDisk(t *testing.T) {
	base := t.TempDir()
	vol := make([]uint16, 300)
	if err := windows.GetVolumeNameForVolumeMountPoint(windows.StringToUTF16Ptr(base[:3]), &vol[0], uint32(len(vol))); err != nil {
		t.Skip(err)
	}
	mount := filepath.Join(base, "disk")
	junction(t, mount, windows.UTF16ToString(vol))
	list := func(p string) error {
		_, err := call(t, proto.KindFSList, proto.FSPath{Path: p})
		return err
	}
	if list(mount) == nil {
		t.Fatal("made by a user, it is followed")
	}
	old := reparseTrusted
	defer func() { reparseTrusted = old }()
	reparseTrusted = func(p string) bool { return p == mount }
	if err := list(mount); err != nil {
		t.Fatal("the folder itself:", err)
	}
	if err := list(filepath.Join(mount, "Windows")); err != nil {
		t.Fatal("below it:", err)
	}
}

// The links Windows keeps for old programs: what is below them opens, also
// those that nobody may list themselves.
func TestListWindowsLinks(t *testing.T) {
	sys := os.Getenv("SystemDrive") + `\`
	link := filepath.Join(sys, "Documents and Settings", "Public")
	want, err := os.ReadDir(link)
	if err != nil || len(want) == 0 {
		t.Skip("not here:", err)
	}
	raw, err := call(t, proto.KindFSList, proto.FSPath{Path: link})
	if err != nil {
		t.Fatal(err)
	}
	if got := raw.(proto.FSListing); len(got.Entries) != len(want) {
		t.Fatalf("%d of %d entries", len(got.Entries), len(want))
	}
}
