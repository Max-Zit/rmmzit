//go:build windows

package agent

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/max-zit/rmmzit/internal/proto"
)

// The PowerShell command for scripts as the user takes the script on stdin
// and behaves like the SYSTEM runner's script file: UTF-8 both ways, all
// streams, exit codes, multi-line statements.
func TestUserPowerShellCommand(t *testing.T) {
	run := func(script string) (string, int) {
		t.Helper()
		cmd := exec.Command(powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", userPowerShellCommand) // #nosec G204 -- test
		cmd.SysProcAttr = hiddenProc
		cmd.Stdin = strings.NewReader(script)
		out, err := cmd.CombinedOutput()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return decodeOutput(out), code
	}
	out, code := run("function Say($x) {\n  if ($x) {\n    Write-Output \"hello $x čćšđž\"\n  }\n  else { 'none' }\n}\nSay 'from stdin'\nWrite-Error 'bad thing'\nexit 3")
	if code != 3 || !strings.Contains(out, "hello from stdin čćšđž") || !strings.Contains(out, "bad thing") || strings.Contains(out, "CLIXML") {
		t.Fatalf("script: %d %q", code, out)
	}
	if out, code = run("param($a = 'dflt')\n\"value $a\""); code != 0 || !strings.Contains(out, "value dflt") {
		t.Fatalf("param block: %d %q", code, out)
	}
	if out, code = run("Get-Date | Out-Null"); code != 0 {
		t.Fatalf("no exit: %d %q", code, out)
	}
	if out, code = run("cmd /c exit 7"); code != 7 {
		t.Fatalf("native exit code: %d %q", code, out)
	}
	if out, code = run("this is { not valid"); code != 1 || !strings.Contains(out, "Missing closing") {
		t.Fatalf("parse error: %d %q", code, out)
	}
	// The script never shows up on the command line.
	if strings.Contains(userPowerShellCommand, "%") || strings.Contains(userPowerShellCommand, `"`) {
		t.Fatal("the command needs no quoting")
	}
}

// writeUserScript: a new folder per run with the file in it, both with
// exactly two entries (the agent: full, the user: read), nothing inherited;
// an existing file is never reused; cleanup removes both.
func TestWriteUserScript(t *testing.T) {
	base := filepath.Join(t.TempDir(), "userscripts")
	guests, err := windows.CreateWellKnownSid(windows.WinBuiltinGuestsSid)
	if err != nil {
		t.Fatal(err)
	}
	path, cleanup, err := writeUserScript(base, guests, cmdBody("echo hi"))
	if err != nil {
		t.Fatal(err)
	}
	path2, cleanup2, err := writeUserScript(base, guests, cmdBody("echo two"))
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(path) == filepath.Dir(path2) || filepath.Dir(filepath.Dir(path)) != base {
		t.Fatalf("folders: %s %s", path, path2)
	}
	b, err := os.ReadFile(path) // #nosec G304 -- test file
	if err != nil || string(b) != "@echo off\r\nchcp 65001 >nul\r\necho hi\r\n" {
		t.Fatalf("content: %q %v", b, err)
	}
	me, _ := windows.GetCurrentProcessToken().GetTokenUser()
	for _, p := range []string{path, filepath.Dir(path)} {
		aces := daclOf(t, p)
		if len(aces) != 2 || aces[0].sid != me.User.Sid.String() || aces[0].mask != 0x1f01ff ||
			aces[1].sid != guests.String() || aces[1].mask != 0x1200a9 {
			t.Fatalf("%s: %+v", p, aces)
		}
	}
	// The base folder: the agent and Administrators only.
	aces := daclOf(t, base)
	if len(aces) != 2 || aces[1].sid != "S-1-5-32-544" {
		t.Fatalf("base: %+v", aces)
	}
	// CREATE_NEW: an existing file (or a link put there) is never opened.
	if err := writeNewFile(path, "D:P(A;;FA;;;SY)", "x"); err == nil {
		t.Fatal("existing file overwritten")
	}
	cleanup()
	cleanup2()
	if _, err := os.Stat(filepath.Dir(path)); !os.IsNotExist(err) {
		t.Fatalf("not removed: %v", err)
	}
	// A junction in place of the base folder is moved aside.
	if err := os.RemoveAll(base); err != nil {
		t.Fatal(err)
	}
	target := t.TempDir()
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", base, target).CombinedOutput(); err != nil { // #nosec G204 -- test
		t.Skipf("no junction: %v %s", err, out)
	}
	path, cleanup, err = writeUserScript(base, guests, cmdBody("echo hi"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if entries, _ := os.ReadDir(target); len(entries) != 0 {
		t.Fatalf("wrote through the junction: %v", entries)
	}
	if fi, err := os.Lstat(base); err != nil || isLink(fi) || !strings.HasPrefix(path, base) {
		t.Fatalf("base after the junction: %v %v", fi, err)
	}
}

type aceInfo struct {
	sid  string
	mask uint32
}

// daclOf lists the allow entries of a file's DACL and checks that it is
// protected (nothing inherited).
func daclOf(t *testing.T, path string) []aceInfo {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	ctl, _, err := sd.Control()
	if err != nil || ctl&windows.SE_DACL_PROTECTED == 0 {
		t.Fatalf("%s: DACL not protected (%x %v)", path, ctl, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	var out []aceInfo
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			t.Fatalf("%s: entry %d type %d flags %x", path, i, ace.Header.AceType, ace.Header.AceFlags)
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) // #nosec G103 -- the SID follows the ACE header
		out = append(out, aceInfo{sid.String(), uint32(ace.Mask)})
	}
	return out
}

// runWithToken with the test's own token (the service uses the signed-in
// user's): output, exit codes, stdin, the time limit stopping the whole
// tree, the output cap. Skipped where the account may not start a process
// with a token.
func TestRunWithToken(t *testing.T) {
	var self windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &self); err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	var tok windows.Token
	if err := windows.DuplicateTokenEx(self, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &tok); err != nil {
		t.Fatal(err)
	}
	defer tok.Close()
	ps := []string{powershell(), "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-Command", userPowerShellCommand}
	ctx := context.Background()
	res, err := runWithToken(ctx, tok, ps, []byte("Write-Output \"user $env:USERNAME šđž\"\nexit 4"))
	if errors.Is(err, windows.ERROR_PRIVILEGE_NOT_HELD) {
		t.Skip("this account may not start processes with a token")
	}
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode != 4 || !strings.Contains(res.Output, "user "+os.Getenv("USERNAME")+" šđž") || res.TimedOut {
		t.Fatalf("powershell: %+v", res)
	}

	// cmd from a file.
	me, _ := windows.GetCurrentProcessToken().GetTokenUser()
	path, cleanup, err := writeUserScript(filepath.Join(t.TempDir(), "userscripts"), me.User.Sid, cmdBody("echo from cmd čć\nexit /b 5"))
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	res, err = runWithToken(ctx, tok, []string{filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/d", "/c", path}, nil)
	if err != nil || res.ExitCode != 5 || !strings.Contains(res.Output, "from cmd čć") {
		t.Fatalf("cmd: %+v %v", res, err)
	}

	// The time limit stops the script and what it started.
	tctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	start := time.Now()
	res, err = runWithToken(tctx, tok, ps, []byte("Start-Process -WindowStyle Hidden cmd -ArgumentList '/c','ping -n 60 127.0.0.1'\nStart-Sleep 60"))
	if err != nil || !res.TimedOut || res.ExitCode != -1 || time.Since(start) > 20*time.Second {
		t.Fatalf("timeout: %+v %v after %v", res, err, time.Since(start))
	}

	// A child that keeps the output open ends with the script (job).
	start = time.Now()
	res, err = runWithToken(ctx, tok, ps, []byte("Start-Process -NoNewWindow cmd -ArgumentList '/c','ping -n 60 127.0.0.1 >nul'\n'parent done'"))
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Output, "parent done") || time.Since(start) > 30*time.Second {
		t.Fatalf("leftover child: %+v %v after %v", res, err, time.Since(start))
	}

	// The output cap.
	res, err = runWithToken(ctx, tok, ps, []byte("1..30000 | ForEach-Object { 'x' * 60 }"))
	if err != nil || !res.Truncated || len(res.Output) > proto.MaxScriptOutput {
		t.Fatalf("cap: truncated %v, %d bytes, %v", res.Truncated, len(res.Output), err)
	}
}

// The service path refuses outside SYSTEM, and never runs as SYSTEM or
// as the agent instead.
func TestRunScriptAsUserNeedsTheService(t *testing.T) {
	if isSystem() {
		t.Skip("runs as SYSTEM")
	}
	helperDir = t.TempDir()
	marker := filepath.Join(helperDir, "ran.txt")
	for _, shell := range []string{"powershell", "cmd"} {
		raw := []byte(`{"shell":"` + shell + `","script":"echo x > ` + strings.ReplaceAll(marker, `\`, `\\`) + `","timeout":30,"run_as":"user"}`)
		if _, err := runScript(context.Background(), raw); err == nil || !strings.Contains(err.Error(), "SYSTEM") {
			t.Fatalf("%s: %v", shell, err)
		}
	}
	for _, raw := range []string{
		`{"shell":"powershell","script":"x","timeout":30,"run_as":"system"}`,
		`{"shell":"powershell","script":"x","timeout":30,"user":"ana"}`,
		`{"shell":"powershell","script":"x","timeout":30,"run_as":"admin"}`,
	} {
		if _, err := runScript(context.Background(), []byte(raw)); err == nil {
			t.Fatalf("%s accepted", raw)
		}
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("a refused script ran")
	}
}

// The token checks read real tokens: the test's own (not elevated, as the
// shell is not) passes like a signed-in user's limited token would.
func TestReadTokenFacts(t *testing.T) {
	tok := windows.GetCurrentProcessToken()
	f, err := readTokenFacts(tok)
	if err != nil {
		t.Fatal(err)
	}
	if f.Service || f.Integrity == 0 || (f.ElevationType != elevationDefault && f.ElevationType != elevationLimited && f.ElevationType != elevationFull) {
		t.Fatalf("facts: %+v", f)
	}
	if tok.IsElevated() {
		if checkUserToken(f) == nil {
			t.Fatalf("elevated token accepted: %+v", f)
		}
	} else if err := checkUserToken(f); err != nil {
		t.Fatalf("plain token refused: %+v %v", f, err)
	}
	// Listing sessions works without SYSTEM; the users' tokens need SYSTEM.
	if _, err := signedInSessions(); err != nil {
		t.Fatal(err)
	}
}
