//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows/registry"

	"github.com/max-zit/rmmzit/internal/proto"
)

func TestSplitCommand(t *testing.T) {
	for _, c := range []struct{ in, exe, rest string }{
		{`"C:\Program Files (x86)\Winamp\UninstWA.exe"`, `C:\Program Files (x86)\Winamp\UninstWA.exe`, ""},
		{`"C:\Program Files\7-Zip\Uninstall.exe" /S`, `C:\Program Files\7-Zip\Uninstall.exe`, "/S"},
		{`C:\Program Files\App\unins000.exe /SILENT`, `C:\Program Files\App\unins000.exe`, "/SILENT"},
		{`MsiExec.exe /X{11111111-1111-1111-1111-111111111111}`, `MsiExec.exe`, "/X{11111111-1111-1111-1111-111111111111}"},
		{`"C:\broken`, "", ""},
		{`rundll32 something`, "", ""},
	} {
		if exe, rest := splitCommand(c.in); exe != c.exe || rest != c.rest {
			t.Errorf("%q: %q %q", c.in, exe, rest)
		}
	}
}

// The list of this computer: names, valid keys, no duplicates.
func TestListPrograms(t *testing.T) {
	res := listPrograms()
	if len(res.Programs) == 0 {
		t.Fatal("no programs")
	}
	keys := map[string]bool{}
	for _, p := range res.Programs {
		if p.Name == "" || !proto.ValidProgramKey(p.Key) || keys[p.Key] {
			t.Fatalf("bad entry %+v", p)
		}
		keys[p.Key] = true
	}
}

func TestValidProgramKey(t *testing.T) {
	for k, want := range map[string]bool{
		"HKLM64:Winamp": true, "HKLM32:{11111111-1111-1111-1111-111111111111}": true,
		"HKU:S-1-5-21-1-2-3-1001:Spotify": true,
		`HKLM64:..\Run`:                   false, "HKLM64:": false, "HKCU:Winamp": false, "HKU:S-1-5-18:X": false,
	} {
		if proto.ValidProgramKey(k) != want {
			t.Errorf("%q: want %v", k, want)
		}
	}
}

// Entries of single users are only shown: nothing they name is opened or
// run, and the agent never removes itself.
func TestUninstallRefused(t *testing.T) {
	for _, p := range listPrograms().Programs {
		if (strings.HasPrefix(p.Key, "HKU:") || ownProduct(p.Name)) && p.Silent {
			t.Errorf("%s is offered for removal", p.Key)
		}
	}
	sid := ""
	for _, v := range arpViews() {
		if v.root == registry.USERS {
			sid = strings.TrimPrefix(v.id, "HKU:")
		}
	}
	if sid == "" {
		t.Skip("nobody is signed in")
	}
	k, _, err := registry.CreateKey(registry.USERS, sid+`\`+uninstallPath+`\{11111111-1111-1111-1111-111111111111}`, registry.ALL_ACCESS)
	if err != nil {
		t.Skip(err)
	}
	defer func() {
		_ = k.Close()
		_ = registry.DeleteKey(registry.USERS, sid+`\`+uninstallPath+`\{11111111-1111-1111-1111-111111111111}`)
	}()
	_ = k.SetStringValue("DisplayName", "RMMZit test entry")
	_ = k.SetDWordValue("WindowsInstaller", 1)
	if _, err := uninstallProgram(t.Context(), "HKU:"+sid+":{11111111-1111-1111-1111-111111111111}", false); err == nil || !strings.Contains(err.Error(), "one user only") {
		t.Fatalf("removal of a user's entry: %v", err)
	}
	for _, p := range listPrograms().Programs {
		if p.Name == "RMMZit test entry" && p.Silent {
			t.Fatal("a user's Windows Installer entry is offered for removal")
		}
	}
}

func TestOwnProductAndDrives(t *testing.T) {
	for n, want := range map[string]bool{"RMMZit Agent": true, " rmmzit agent 0.30.0": true, "ControlZit Agent": true, "Winamp": false, "RMM": false} {
		if ownProduct(n) != want {
			t.Errorf("%q: want %v", n, want)
		}
	}
	for p, want := range map[string]bool{`C:\Windows\x.exe`: true, `\\server\share\x.exe`: false, `x.exe`: false, `C:x.exe`: false, ``: false, `\\?\C:\x.exe`: false} {
		if localFixed(p) != want {
			t.Errorf("%q: want %v", p, want)
		}
	}
	if err := uninstallerTrusted(filepath.Join(os.Getenv("SystemRoot"), "System32", "msiexec.exe")); err != nil {
		t.Errorf("a program of Windows: %v", err)
	}
}
