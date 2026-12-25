//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// These tests give files to other accounts, which only an elevated run can
// (the CI runner is one).

const otherUser = "S-1-5-21-1111111111-2222222222-3333333333-1001"

// Like a folder made in ProgramData: users may create files in it.
const looseSDDL = "O:BAD:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICIIO;GA;;;CO)(A;OICI;0x1200a9;;;BU)(A;CI;0x116;;;BU)"

func enableRestore(t *testing.T) {
	t.Helper()
	if !privileged() {
		t.Skip("needs an elevated run")
	}
	var tok windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ADJUST_PRIVILEGES|windows.TOKEN_QUERY, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	name, _ := windows.UTF16PtrFromString("SeRestorePrivilege")
	tp := windows.Tokenprivileges{PrivilegeCount: 1}
	if err := windows.LookupPrivilegeValue(nil, name, &tp.Privileges[0].Luid); err != nil {
		t.Fatal(err)
	}
	tp.Privileges[0].Attributes = windows.SE_PRIVILEGE_ENABLED
	if err := windows.AdjustTokenPrivileges(tok, false, &tp, 0, nil, nil); err != nil {
		t.Fatal(err)
	}
}

func put(t *testing.T, dir, name, owner string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(name), 0o600); err != nil {
		t.Fatal(err)
	}
	sid, err := windows.StringToSid(owner)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, sid, nil, nil, nil); err != nil {
		t.Skipf("cannot give a file away here: %v", err)
	}
}

func names(t *testing.T, dir string) string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "-"
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return strings.Join(out, " ")
}

func TestTrustDataDir(t *testing.T) {
	enableRestore(t)
	const admins = "S-1-5-32-544"
	for _, tc := range []struct {
		name, sddl string
		files      map[string]string // name → owner
		want       string            // what is left ("-": the folder was moved aside)
	}{
		{"the agent's own", dataDirSDDL(nil, nil), map[string]string{configFile: admins, keyFile: admins, LogFile: admins}, "agent.json agent.key agent.log"},
		{"open, enrolled", looseSDDL, map[string]string{configFile: admins, keyFile: admins, "x.dll": otherUser}, "agent.json agent.key"},
		{"open, foreign configuration", looseSDDL, map[string]string{configFile: otherUser, keyFile: otherUser}, "-"},
		{"open, foreign key", looseSDDL, map[string]string{configFile: admins, keyFile: otherUser}, "-"},
		{"open, not enrolled", looseSDDL, map[string]string{"x.txt": otherUser}, ""},
		{"just enrolled by an administrator who owns the files", "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;" + otherUser + ")",
			map[string]string{configFile: otherUser, keyFile: otherUser}, "agent.json agent.key"},
		{"closed, enrolled by such an administrator long ago", dataDirSDDL(nil, nil), map[string]string{configFile: otherUser, keyFile: otherUser}, "agent.json agent.key"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "RMMZit Agent")
			sddl := tc.sddl
			if !strings.HasPrefix(sddl, "O:") {
				sddl = "O:BA" + sddl
			}
			if err := createWithSDDL(dir, sddl); err != nil {
				t.Fatal(err)
			}
			for n, o := range tc.files {
				put(t, dir, n, o)
			}
			if err := trustDataDir(dir); err != nil {
				t.Fatal(err)
			}
			if got := names(t, dir); got != tc.want {
				t.Fatalf("left: %q, want %q", got, tc.want)
			}
			if tc.want != "-" {
				if full, err := fullControl(dir); err != nil || len(full) > 1 {
					t.Fatalf("full control: %v, %v", full, err)
				}
			}
			// A second start changes nothing.
			if err := EnsureDir(dir); err != nil {
				t.Fatal(err)
			}
			if got := names(t, dir); tc.want != "-" && got != tc.want {
				t.Fatalf("second start left %q", got)
			}
		})
	}
}

// A second name of a file elsewhere is taken away; the file itself stays.
func TestCloseDirHardLink(t *testing.T) {
	enableRestore(t)
	base := t.TempDir()
	target := filepath.Join(base, "target.txt")
	if err := os.WriteFile(target, []byte("untouched"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(base, "RMMZit")
	if err := createWithSDDL(dir, looseSDDL); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(target, filepath.Join(dir, "agent-status.json")); err != nil {
		t.Fatal(err)
	}
	if planted, err := closeDir(dir, func() error { return protectDir(dir) }); err != nil || planted {
		t.Fatal(planted, err)
	}
	if got := names(t, dir); got != "" {
		t.Fatalf("left: %q", got)
	}
	if b, _ := os.ReadFile(target); string(b) != "untouched" {
		t.Fatalf("target: %q", b)
	}
}
