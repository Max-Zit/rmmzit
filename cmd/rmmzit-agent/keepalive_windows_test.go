//go:build windows

package main

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func TestStartFailed(t *testing.T) {
	for _, c := range []struct {
		name  string
		start uint32
		st    svc.Status
		stop  bool
		want  bool
	}{
		{"timed out at the start of Windows (seen on Windows 11: exit code 0)", mgr.StartAutomatic, svc.Status{State: svc.Stopped}, false, true},
		{"never started since the start of Windows", mgr.StartAutomatic, svc.Status{State: svc.Stopped, Win32ExitCode: uint32(windows.ERROR_SERVICE_NEVER_STARTED)}, false, true},
		{"stopped on purpose", mgr.StartAutomatic, svc.Status{State: svc.Stopped}, true, false},
		{"running", mgr.StartAutomatic, svc.Status{State: svc.Running}, false, false},
		{"starting", mgr.StartAutomatic, svc.Status{State: svc.StartPending, Win32ExitCode: uint32(windows.ERROR_SERVICE_NEVER_STARTED)}, false, false},
		{"disabled", mgr.StartDisabled, svc.Status{State: svc.Stopped, Win32ExitCode: uint32(windows.ERROR_SERVICE_REQUEST_TIMEOUT)}, false, false},
		{"manual", mgr.StartManual, svc.Status{State: svc.Stopped, Win32ExitCode: uint32(windows.ERROR_SERVICE_NEVER_STARTED)}, false, false},
	} {
		if got := startFailed(c.start, c.st, c.stop); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}

func TestNoteStop(t *testing.T) {
	old := stopRoot
	defer func() { stopRoot = old }()
	stopRoot = registry.CURRENT_USER
	const key = `SOFTWARE\rmmzit-test-stop`
	defer forgetStop(key)
	if stopNoted(key) {
		t.Fatal("noted before")
	}
	for range 2 {
		if err := noteStop(key); err != nil || !stopNoted(key) {
			t.Fatal(err)
		}
	}
	if forgetStop(key); stopNoted(key) {
		t.Fatal("still noted")
	}
}

func TestStartTaskRight(t *testing.T) {
	const exe = `C:\Program Files\R&D\rmmzit-agent.exe`
	ours := startTaskXML(exe)
	if !startTaskRight([]byte(ours), exe) {
		t.Fatal("our own task is not recognized")
	}
	if !startTaskRight([]byte(strings.Replace(ours, "<Settings>", "<Settings><Enabled>false</Enabled>", 1)), exe) {
		t.Fatal("a task somebody disabled would be switched on again")
	}
	for name, raw := range map[string]string{
		"other program": startTaskXML(`C:\Temp\x.exe`),
		"other account": strings.Replace(ours, "S-1-5-18", "S-1-5-21-1-2-3-1001", 1),
		"other command": strings.Replace(ours, ">start-service<", ">run<", 1),
		"no XML":        "ERROR: The system cannot find the file specified.",
		"ours only in the description": strings.Replace(strings.Replace(ours, "S-1-5-18", "S-1-5-21-1-2-3-1001", 1),
			"MaxZit", "S-1-5-18 start-service "+"PT3M", 1),
	} {
		if startTaskRight([]byte(raw), exe) {
			t.Errorf("%s: taken for ours", name)
		}
	}
}

func TestInstalling(t *testing.T) { _ = installing() } // no crash without an installation
