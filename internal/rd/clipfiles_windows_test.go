//go:build windows

package rd

import (
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

func TestLocalDrivePath(t *testing.T) {
	for p, want := range map[string]bool{
		`C:\Users\x\file.txt`:      true,
		`d:\data`:                  true,
		`C:\`:                      true,
		`\\attacker\share\x`:       false,
		`\\attacker@80\x`:          false,
		`\\?\UNC\attacker\share\x`: false,
		`\\?\C:\x`:                 false,
		`\\.\pipe\x`:               false,
		`//attacker/share/x`:       false,
		`C:/x//attacker/share`:     false,
		`C:x`:                      false,
		`C:`:                       false,
		`relative\x`:               false,
		`C:\file.txt:stream`:       false,
		"C:\\x\x00":                false,
		`1:\x`:                     false,
		``:                         false,
	} {
		if got := localDrivePath(p); got != want {
			t.Errorf("localDrivePath(%q) = %v, want %v", p, got, want)
		}
	}
}

// Network paths are left out; folders are only looked at on fixed and
// removable drives.
func TestFileItems(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "f.txt")
	_ = os.WriteFile(file, []byte("x"), 0o600)
	save, saveL := driveType, LstatLocal
	t.Cleanup(func() { driveType, LstatLocal = save, saveL })
	LstatLocal = os.Lstat

	driveType = func(string) uint32 { return windows.DRIVE_FIXED }
	got := FileItems([]string{dir, file, `\\attacker\share\x`})
	if len(got) != 2 || !got[0].Dir || got[1].Dir || got[0].Path != dir || got[1].Path != file {
		t.Fatalf("fixed drive: %+v", got)
	}

	driveType = func(string) uint32 { return windows.DRIVE_CDROM }
	got = FileItems([]string{dir})
	if len(got) != 1 || got[0].Dir {
		t.Fatalf("DVD drive: %+v", got)
	}
}
