package agent

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

// A search made while the clock was far ahead does not stop the searches.
func TestScanDueFutureClock(t *testing.T) {
	for at, want := range map[time.Duration]bool{-time.Hour: false, -24 * time.Hour: true, time.Minute: false, 365 * 24 * time.Hour: true} {
		a := &Agent{patch: &patchState{report: proto.PatchReport{ScannedAt: time.Now().Add(at)}}}
		if got := a.scanDue(); got != want {
			t.Errorf("scan %v from now: due %v", at, got)
		}
	}
}

func TestPendingAge(t *testing.T) {
	dir := t.TempDir()
	if PendingAge(dir) != 0 {
		t.Fatal("no pending enrollment has an age")
	}
	p := filepath.Join(dir, pendingFile)
	_ = os.WriteFile(p, []byte("{}"), 0o600)
	_ = os.Chtimes(p, time.Now(), time.Now().Add(-30*time.Hour))
	if d := PendingAge(dir); d < 29*time.Hour {
		t.Fatal(d)
	}
}

// A copy of the old folder that was cut off does not count as enrolled: the
// configuration comes last, and without the key there is none.
func TestCopyDirConfigLast(t *testing.T) {
	src, dst := t.TempDir(), t.TempDir()
	_ = os.WriteFile(filepath.Join(src, configFile), []byte("c"), 0o600)
	if err := os.Mkdir(filepath.Join(dst, keyFile), 0o700); err != nil { // the key cannot be written
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(src, keyFile), []byte("k"), 0o600)
	if err := copyDir(src, dst); err == nil {
		t.Fatal("no error without the key")
	}
	if exists(filepath.Join(dst, configFile)) {
		t.Fatal("the configuration was copied before the key")
	}
	_ = os.Remove(filepath.Join(dst, keyFile))
	if err := copyDir(src, dst); err != nil || !exists(filepath.Join(dst, configFile)) || !exists(filepath.Join(dst, keyFile)) {
		t.Fatal(err)
	}
}
