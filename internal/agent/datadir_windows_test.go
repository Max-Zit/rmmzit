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
		if e.Name() == checkedFile || strings.HasPrefix(e.Name(), wasOpenPrefix) {
			continue
		}
		n, _, _ := strings.Cut(e.Name(), "-20") // the time of a renamed file
		out = append(out, n)
	}
	return strings.Join(out, " ")
}

func TestTrustDataDir(t *testing.T) {
	enableRestore(t)
	const admins = "S-1-5-32-544"
	for _, tc := range []struct {
		name, sddl string
		files      map[string]string // name → owner
		want       string            // what is left
	}{
		{"the agent's own", dataDirSDDL(nil, nil), map[string]string{configFile: admins, keyFile: admins, LogFile: admins}, "agent.json agent.key agent.log"},
		{"open, enrolled", looseSDDL, map[string]string{configFile: admins, keyFile: admins, "x.dll": otherUser}, "agent.json agent.key"},
		{"open, foreign configuration", looseSDDL, map[string]string{configFile: otherUser, keyFile: otherUser, pendingFile: otherUser}, "agent.json.untrusted agent.key.untrusted pending-enrollment.json.untrusted"},
		{"open, foreign key", looseSDDL, map[string]string{configFile: admins, keyFile: otherUser}, "agent.json.untrusted agent.key.untrusted"},
		{"full control for a group is open", "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;S-1-5-21-1111111111-2222222222-3333333333-513)",
			map[string]string{configFile: otherUser, keyFile: admins}, "agent.json.untrusted agent.key.untrusted"},
		{"closed by an older agent, with something foreign in it", dataDirSDDL(nil, nil), map[string]string{configFile: admins, keyFile: admins, "x.dll": otherUser}, "agent.json agent.key"},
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
			if full, err := fullControl(dir); err != nil || len(full) > 1 {
				t.Fatalf("full control: %v, %v", full, err)
			}
			if own, err := ownEntry(filepath.Join(dir, checkedFile), nil); err != nil || !own {
				t.Fatal("no mark", err)
			}
			// A second start changes nothing.
			if err := EnsureDir(dir); err != nil {
				t.Fatal(err)
			}
			if got := names(t, dir); got != tc.want {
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
	if _, err := closeDir(dir, func() error { return protectDir(dir) }, false); err != nil {
		t.Fatal(err)
	}
	if got := names(t, dir); got != "" {
		t.Fatalf("left: %q", got)
	}
	if b, _ := os.ReadFile(target); string(b) != "untouched" {
		t.Fatalf("target: %q", b)
	}
}

// A foreign file that is held open cannot be moved aside: the folder is not
// used, also not at the next start, although it is closed by then.
func TestTrustDataDirHeldOpen(t *testing.T) {
	enableRestore(t)
	for _, name := range []string{configFile, pendingFile, configFile + ".old", isolationFile} {
		dir := filepath.Join(t.TempDir(), "RMMZit Agent")
		if err := createWithSDDL(dir, looseSDDL); err != nil {
			t.Fatal(err)
		}
		put(t, dir, name, otherUser)
		p, _ := windows.UTF16PtrFromString(filepath.Join(dir, name))
		h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 3 {
			if err := EnsureDir(dir); err == nil {
				t.Fatalf("%s, start %d: the folder is used", name, i+1)
			}
		}
		_ = windows.CloseHandle(h)
		// The next start still knows that the folder was open.
		if err := EnsureDir(dir); err != nil {
			t.Fatal(err)
		}
		want := name + ".untrusted"
		if name == isolationFile {
			want = "" // only the enrollment is kept
		}
		if got := names(t, dir); got != want {
			t.Fatalf("left: %q", got)
		}
	}
}

// Another foreign file that is held open does not stop the agent, and is
// removed at a later start.
func TestTrustDataDirLeftover(t *testing.T) {
	enableRestore(t)
	dir := filepath.Join(t.TempDir(), "RMMZit Agent")
	if err := createWithSDDL(dir, looseSDDL); err != nil {
		t.Fatal(err)
	}
	put(t, dir, configFile, "S-1-5-32-544")
	put(t, dir, "x.dll", otherUser)
	p, _ := windows.UTF16PtrFromString(filepath.Join(dir, "x.dll"))
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	if got := names(t, dir); got != "agent.json x.dll" {
		t.Fatal(got)
	}
	_ = windows.CloseHandle(h)
	if err := EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	if got := names(t, dir); got != "agent.json" {
		t.Fatal(got)
	}
}

func TestAceKinds(t *testing.T) {
	users, _ := windows.CreateWellKnownSid(windows.WinBuiltinUsersSid)
	system, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
	for _, c := range []struct {
		kind byte
		sid  *windows.SID
		want bool
	}{{0, users, true}, {0, system, false}, {1, users, false}, {aceAllowedCallback, users, true}, {aceAllowedCallback, system, false}, {aceAllowedObject, system, true}, {aceAllowedCallbackObject, users, true}, {2, users, false}} {
		if got := aceLetsChange(c.kind, 0, fileAllAccess, c.sid); got != c.want {
			t.Errorf("kind %d for %s: %v", c.kind, c.sid, got)
		}
		if aceLetsChange(c.kind, 0, 0x1200a9, c.sid) {
			t.Errorf("kind %d: reading counts as changing", c.kind)
		}
	}
}

// Marks that somebody else prepared: one that says the folder was open is
// theirs to delete, one that says it was checked counts for nothing.
func TestTrustDataDirForeignMarks(t *testing.T) {
	enableRestore(t)
	dir := filepath.Join(t.TempDir(), "RMMZit Agent")
	if err := createWithSDDL(dir, looseSDDL); err != nil {
		t.Fatal(err)
	}
	put(t, dir, configFile, otherUser)
	put(t, dir, checkedFile, otherUser)
	put(t, dir, wasOpenPrefix+"0", otherUser)
	p, _ := windows.UTF16PtrFromString(filepath.Join(dir, configFile))
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if EnsureDir(dir) == nil {
		t.Fatal("the folder is used")
	}
	_ = os.Remove(filepath.Join(dir, wasOpenPrefix+"0"))
	_ = windows.CloseHandle(h)
	if err := EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	if got := names(t, dir); got != "agent.json.untrusted" {
		t.Fatalf("left: %q", got)
	}
	if m, err := openMarks(dir); err != nil || len(m) > 0 {
		t.Fatal(m, err)
	}
}

// The files of the administrator who enrolled stay the agent's own when the
// first look could not be finished.
func TestTrustDataDirAdminKept(t *testing.T) {
	enableRestore(t)
	dir := filepath.Join(t.TempDir(), "RMMZit Agent")
	if err := createWithSDDL(dir, looseSDDL+"(A;OICI;FA;;;"+otherUser+")"); err != nil {
		t.Fatal(err)
	}
	put(t, dir, configFile, otherUser)
	put(t, dir, keyFile, otherUser)
	put(t, dir, isolationFile, "S-1-5-21-1111111111-2222222222-3333333333-1999")
	p, _ := windows.UTF16PtrFromString(filepath.Join(dir, isolationFile))
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if EnsureDir(dir) == nil {
		t.Fatal("the folder is used")
	}
	_ = windows.CloseHandle(h)
	if err := EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	if got := names(t, dir); got != "agent.json agent.key" {
		t.Fatalf("left: %q", got)
	}
}

// What users put into a working folder goes, what the agent has there stays.
func TestTrustDataDirWorkFolders(t *testing.T) {
	enableRestore(t)
	dir := filepath.Join(t.TempDir(), "RMMZit Agent")
	if err := createWithSDDL(dir, looseSDDL); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(dir, "packages")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	put(t, sub, "setup.exe", "S-1-5-32-544")
	put(t, sub, "version.dll", otherUser)
	if err := EnsureDir(dir); err != nil {
		t.Fatal(err)
	}
	if got := names(t, sub); got != "setup.exe" {
		t.Fatalf("left: %q", got)
	}
}
