//go:build windows

package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// winget.exe found on the PATH is only used when it and its folder are
// trusted.
func TestWingetExePathFallback(t *testing.T) {
	t.Setenv("ProgramFiles", t.TempDir()) // no App Installer there
	saveL, saveT := lookPath, pathTrustedFn
	t.Cleanup(func() { lookPath, pathTrustedFn = saveL, saveT })
	exe := filepath.Join(t.TempDir(), "winget.exe")
	_ = os.WriteFile(exe, nil, 0o600)
	lookPath = func(string) (string, error) { return exe, nil }

	pathTrustedFn = func(string) error { return nil }
	if got, err := wingetExe(); err != nil || got != exe {
		t.Fatalf("trusted: %q %v", got, err)
	}
	pathTrustedFn = func(p string) error {
		if p == filepath.Dir(exe) {
			return errors.New("may be changed by Users")
		}
		return nil
	}
	if _, err := wingetExe(); err == nil || !strings.Contains(err.Error(), "not used") {
		t.Fatalf("untrusted folder: %v", err)
	}
	lookPath = func(string) (string, error) { return "winget.exe", nil } // relative
	if _, err := wingetExe(); err == nil {
		t.Fatal("relative path used")
	}
}

func TestAceLetsChange(t *testing.T) {
	sid := func(s string) *windows.SID {
		v, err := windows.StringToSid(s)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	users, admins, system, creator := sid("S-1-5-32-545"), sid("S-1-5-32-544"), sid("S-1-5-18"), sid("S-1-3-0")
	const read = 0x1200a9
	allow, deny := byte(windows.ACCESS_ALLOWED_ACE_TYPE), byte(windows.ACCESS_DENIED_ACE_TYPE)
	inherit := byte(windows.INHERIT_ONLY_ACE | windows.OBJECT_INHERIT_ACE | windows.CONTAINER_INHERIT_ACE)
	for _, tc := range []struct {
		name  string
		typ   byte
		flags byte
		mask  uint32
		sid   *windows.SID
		want  bool
	}{
		{"users read", allow, 0, read, users, false},
		{"users write", allow, 0, windows.GENERIC_WRITE, users, true},
		{"users modify, inherit-only", allow, inherit, windows.GENERIC_ALL, users, true},
		{"users read, inherit-only", allow, inherit, windows.GENERIC_READ, users, false},
		{"users deny write", deny, 0, windows.GENERIC_WRITE, users, false},
		{"admins full", allow, 0, windows.GENERIC_ALL, admins, false},
		{"system full, inherit-only", allow, inherit, windows.GENERIC_ALL, system, false},
		{"creator owner, inherit-only", allow, inherit, windows.GENERIC_ALL, creator, false},
		{"creator owner on the folder", allow, 0, windows.GENERIC_ALL, creator, true},
	} {
		if got := aceLetsChange(tc.typ, tc.flags, tc.mask, tc.sid); got != tc.want {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}
