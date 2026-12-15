package agent

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

func TestModeString(t *testing.T) {
	for m, want := range map[os.FileMode]string{
		fs.ModeDir | 0o755:                        "drwxr-xr-x",
		0o600:                                     "-rw-------",
		fs.ModeSymlink | 0o777:                    "lrwxrwxrwx",
		fs.ModeSetuid | 0o755:                     "-rwsr-xr-x",
		fs.ModeSetgid | 0o640:                     "-rw-r-S---",
		fs.ModeDir | fs.ModeSticky | 0o777:        "drwxrwxrwt",
		fs.ModeDir | fs.ModeSticky | 0o770:        "drwxrwx--T",
		fs.ModeNamedPipe | 0o644:                  "prw-r--r--",
		fs.ModeDevice | fs.ModeCharDevice | 0o666: "crw-rw-rw-",
		fs.ModeDevice | 0o660:                     "brw-rw----",
	} {
		if got := modeString(m); got != want {
			t.Errorf("%v → %q, want %q", m, got, want)
		}
	}
}

// A lookup that does not answer ends the lookups of the listing instead
// of holding it up.
func TestNameCacheGivesUpOnSlowLookups(t *testing.T) {
	old := lookupWait
	lookupWait = 20 * time.Millisecond
	defer func() { lookupWait = old }()
	block := make(chan struct{})
	defer close(block)
	c := newNameCache()
	calls := 0
	if n := c.get("a", func() (string, error) { calls++; return "alice", nil }); n != "alice" {
		t.Fatalf("got %q", n)
	}
	c.get("a", func() (string, error) { calls++; return "x", nil })
	if calls != 1 {
		t.Fatal("not cached")
	}
	if n := c.get("b", func() (string, error) { <-block; return "bob", nil }); n != "" {
		t.Fatalf("slow lookup: %q", n)
	}
	if n := c.get("c", func() (string, error) { calls++; return "carol", nil }); n != "" || calls != 1 {
		t.Fatal("looked up again after a slow lookup")
	}
	if n := newNameCache().get("d", func() (string, error) { return "", errors.New("unknown") }); n != "" {
		t.Fatalf("failed lookup: %q", n)
	}
}

// The listing names the mode (Linux) or attributes (Windows) and the owner.
func TestListingPermissions(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "a.txt")
	if err := os.WriteFile(f, []byte("x"), 0o640); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		if err := os.Chmod(f, 0o444); err != nil { // read-only attribute
			t.Fatal(err)
		}
		defer os.Chmod(f, 0o644)
	} else if err := os.Symlink("a.txt", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	out, err := call(t, proto.KindFSList, proto.FSPath{Path: dir})
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]proto.FSEntry{}
	for _, e := range out.(proto.FSListing).Entries {
		byName[e.Name] = e
	}
	a := byName["a.txt"]
	if a.Owner == "" {
		t.Error("no owner")
	}
	if runtime.GOOS == "windows" {
		if a.Attrs != "R" || a.Mode != "" {
			t.Errorf("attrs %q mode %q", a.Attrs, a.Mode)
		}
		return
	}
	if a.Mode != "-rw-r-----" || a.Group == "" {
		t.Errorf("mode %q group %q", a.Mode, a.Group)
	}
	if l := byName["link"]; !l.Link || l.Target != "a.txt" || l.Mode != "lrwxrwxrwx" {
		t.Errorf("link: %+v", l)
	}
}
