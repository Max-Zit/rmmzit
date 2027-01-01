//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func sddl(t *testing.T, p string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	return sd.String()
}

// An upload over a file keeps who may use it; a new file gets the rights of
// its folder.
func TestUploadKeepsRights(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "secret.conf")
	if err := os.WriteFile(target, []byte("old"), 0o600); err != nil {
		t.Fatal(err)
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	upload := func(name string) string {
		t.Helper()
		part, p := filepath.Join(dir, name+".part"), filepath.Join(dir, name)
		f, err := os.OpenFile(part, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString("new")
		if err := applyUpload(f, p, noPlan); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
		if err := finishPart(part, p); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(p); string(b) != "new" {
			t.Fatalf("content %q", b)
		}
		return sddl(t, p)
	}
	inherited := upload("secret.conf") // rights of the folder only
	if strings.Contains(inherited, "D:P") || !strings.Contains(inherited, ";ID;") {
		t.Fatalf("inherited rights: %s", inherited)
	}
	sd, err := windows.SecurityDescriptorFromString("D:P(A;;FA;;;" + u.User.Sid.String() + ")(A;;FA;;;SY)")
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, _ := sd.DACL()
	if err := windows.SetNamedSecurityInfo(target, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
	before := sddl(t, target)
	if after := upload("secret.conf"); after != before || !strings.HasPrefix(after, "D:P") {
		t.Fatalf("rights before %s, after %s", before, after)
	}
	if n := upload("new.conf"); strings.Contains(n, "D:P") {
		t.Fatalf("new file: %s", n)
	}
}

// A backup of the Windows Update settings that was cut off is told from one
// that is not there.
func TestWUBackupDamaged(t *testing.T) {
	p := filepath.Join(t.TempDir(), wuPolicyBackup)
	if _, err := readWUBackup(p); !os.IsNotExist(err) {
		t.Fatal(err)
	}
	for _, c := range []string{"", "null", `{"NoAutoUpdate":{"pre`} {
		_ = os.WriteFile(p, []byte(c), 0o600)
		if _, err := readWUBackup(p); err != errWUBackup {
			t.Fatalf("%q: %v", c, err)
		}
	}
	_ = os.WriteFile(p, []byte(`{"NoAutoUpdate":{"present":true,"value":0}}`), 0o600)
	if m, err := readWUBackup(p); err != nil || !m["NoAutoUpdate"].Present {
		t.Fatal(m, err)
	}
}
