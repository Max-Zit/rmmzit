//go:build windows

package agent

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// ownPrimaryToken is a primary copy of the test's own token.
func ownPrimaryToken(t *testing.T) windows.Token {
	t.Helper()
	var self windows.Token
	if err := windows.OpenProcessToken(windows.CurrentProcess(), windows.TOKEN_ALL_ACCESS, &self); err != nil {
		t.Fatal(err)
	}
	defer self.Close()
	var tok windows.Token
	if err := windows.DuplicateTokenEx(self, windows.MAXIMUM_ALLOWED, nil, windows.SecurityImpersonation, windows.TokenPrimary, &tok); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tok.Close() })
	return tok
}

// startWithHandles (the helper's and the user scripts' start): the child
// gets its stdin pipe like the remote desktop helper gets its session
// token, and inherits no other handle, not even an inheritable one that is
// open in the agent at the same moment (a concurrent start).
func TestStartWithHandles(t *testing.T) {
	tok := ownPrimaryToken(t)
	out := filepath.Join(t.TempDir(), "got.txt")

	// What the helper does: the secret goes in on stdin.
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	if err := windows.SetHandleInformation(windows.Handle(r.Fd()), windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		t.Fatal(err)
	}
	// Another start's pipe end, inheritable but not ours to give.
	otherR, otherW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer otherR.Close()
	if err := windows.SetHandleInformation(windows.Handle(otherW.Fd()), windows.HANDLE_FLAG_INHERIT, windows.HANDLE_FLAG_INHERIT); err != nil {
		t.Fatal(err)
	}

	argv := []string{powershell(), "-NoProfile", "-NonInteractive", "-Command",
		"[Console]::In.ReadLine() | Set-Content -Encoding ascii '" + strings.ReplaceAll(out, "'", "''") + "'; Start-Sleep 4"}
	si := windows.StartupInfo{Flags: windows.STARTF_USESTDHANDLES | windows.STARTF_USESHOWWINDOW, StdInput: windows.Handle(r.Fd()), ShowWindow: windows.SW_HIDE}
	pi, err := startWithHandles(tok, argv, windows.CREATE_NO_WINDOW|windows.CREATE_UNICODE_ENVIRONMENT, nil, "", &si, []windows.Handle{windows.Handle(r.Fd())})
	if err == windows.ERROR_PRIVILEGE_NOT_HELD {
		t.Skip("this account may not start processes with a token")
	}
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(pi.Process)
	_ = windows.CloseHandle(pi.Thread)
	_, _ = w.Write([]byte("secret-token\n"))
	_ = w.Close()

	// Our copy of the other write end goes; if the child had inherited it,
	// the read would wait until the child ends.
	_ = otherW.Close()
	eof := make(chan struct{})
	go func() { _, _ = io.Copy(io.Discard, otherR); close(eof) }()
	select {
	case <-eof:
	case <-time.After(2 * time.Second):
		t.Fatal("the child inherited a handle that was not in its list")
	}
	if ev, _ := windows.WaitForSingleObject(pi.Process, 0); ev != uint32(windows.WAIT_TIMEOUT) {
		t.Fatal("the child ended too early for the check to mean anything")
	}
	if ev, _ := windows.WaitForSingleObject(pi.Process, 30000); ev != windows.WAIT_OBJECT_0 {
		t.Fatal("the child did not end")
	}
	b, err := os.ReadFile(out) // #nosec G304 -- test file
	if err != nil || strings.TrimSpace(string(b)) != "secret-token" {
		t.Fatalf("stdin did not arrive: %q %v", b, err)
	}

	// No handles: nothing is inherited, and the start still works.
	si = windows.StartupInfo{}
	pi, err = startWithHandles(tok, []string{filepath.Join(os.Getenv("SystemRoot"), "System32", "cmd.exe"), "/c", "exit", "6"}, windows.CREATE_NO_WINDOW, nil, "", &si, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(pi.Process)
	_ = windows.CloseHandle(pi.Thread)
	_, _ = windows.WaitForSingleObject(pi.Process, 30000)
	var code uint32
	if err := windows.GetExitCodeProcess(pi.Process, &code); err != nil || code != 6 {
		t.Fatalf("exit code %d %v", code, err)
	}
	if _, err := startWithHandles(tok, nil, 0, nil, "", &si, nil); err == nil {
		t.Fatal("empty argv accepted")
	}
}
