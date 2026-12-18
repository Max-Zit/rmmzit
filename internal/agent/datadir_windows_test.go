//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// The descriptor: protected, SYSTEM + Administrators (+ the run user), owner when given.
func TestDataDirSDDL(t *testing.T) {
	user, _ := windows.StringToSid("S-1-5-21-1-2-3-1001")
	sy, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	for _, c := range []struct {
		user, owner *windows.SID
		want        string
	}{
		{nil, sy, "O:SYD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"},
		{user, nil, "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-1-2-3-1001)"},
	} {
		sddl := dataDirSDDL(c.user, c.owner)
		sd, err := windows.SecurityDescriptorFromString(sddl)
		if err != nil {
			t.Fatal(sddl, err)
		}
		if got := sd.String(); got != c.want {
			t.Errorf("%s: got %s, want %s", sddl, got, c.want)
		}
		if ctl, _, _ := sd.Control(); ctl&windows.SE_DACL_PROTECTED == 0 {
			t.Errorf("%s: DACL not protected", sddl)
		}
	}
}

// A new folder is created with the protected descriptor at once (nothing
// inherited from the parent); an existing one is left as it is.
func TestMakeDataDir(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "RMMZit Agent")
	if err := makeDataDir(dir); err != nil {
		t.Fatal(err)
	}
	sddl := dirSDDL(t, dir)
	if !strings.Contains(sddl, "D:P") || !strings.Contains(sddl, "(A;OICI;FA;;;SY)") || !strings.Contains(sddl, "(A;OICI;FA;;;BA)") ||
		strings.Contains(sddl, ";ID;") || strings.Contains(sddl, ";BU)") || strings.Contains(sddl, ";WD)") {
		t.Fatalf("new folder: %s", sddl)
	}
	// The test user keeps access (as with ProtectDir).
	if err := os.WriteFile(filepath.Join(dir, "agent.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := makeDataDir(dir); err != nil {
		t.Fatalf("existing folder: %v", err)
	}

	old := filepath.Join(base, "existing")
	if err := os.Mkdir(old, 0o700); err != nil {
		t.Fatal(err)
	}
	before := dirSDDL(t, old)
	if err := makeDataDir(old); err != nil {
		t.Fatal(err)
	}
	if after := dirSDDL(t, old); after != before {
		t.Fatalf("existing folder changed: %s -> %s", before, after)
	}
	// A missing parent is made as usual.
	if err := makeDataDir(filepath.Join(base, "a", "b")); err != nil {
		t.Fatal(err)
	}
	// A file in the way is an error, as with MkdirAll.
	file := filepath.Join(base, "file")
	os.WriteFile(file, nil, 0o600)
	if err := makeDataDir(file); err == nil {
		t.Fatal("file accepted as folder")
	}
}

func dirSDDL(t *testing.T, dir string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}
