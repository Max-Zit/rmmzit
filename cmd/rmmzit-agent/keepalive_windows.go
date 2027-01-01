//go:build windows

package main

import (
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// When Windows starts very slowly (a disk check, an old disk), it stops
// waiting for the service after 30 seconds (event 7009, error 1053) and does
// not try again before its next start: the recovery actions of a service
// cover one that ended, not one that never began. A scheduled task looks
// after that case: it runs "rmmzit-agent start-service", which starts the
// service unless somebody stopped or disabled it.

const (
	startTaskName = `\MaxZit\RMMZit Agent start`
	startCommand  = "start-service"
)

// startTaskXML is the task: as SYSTEM, several times in the first hour after
// the start of Windows and then once an hour.
func startTaskXML(exe string) string {
	var e strings.Builder
	_ = xml.EscapeText(&e, []byte(exe))
	return `<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Author>MaxZit</Author>
    <Description>Starts the RMMZit Agent service when Windows could not start it (a very slow start of the computer). It does nothing while the service runs, when it was stopped on purpose or when it is disabled.</Description>
  </RegistrationInfo>
  <Triggers>
    <BootTrigger>
      <Repetition><Interval>PT10M</Interval><Duration>PT1H</Duration></Repetition>
      <Delay>PT3M</Delay>
    </BootTrigger>
    <TimeTrigger>
      <Repetition><Interval>PT1H</Interval></Repetition>
      <StartBoundary>2026-01-01T00:17:00</StartBoundary>
    </TimeTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT10M</ExecutionTimeLimit>
  </Settings>
  <Actions Context="Author">
    <Exec><Command>` + e.String() + `</Command><Arguments>` + startCommand + `</Arguments></Exec>
  </Actions>
</Task>
`
}

// startTaskRight reports whether the registered task is ours: as SYSTEM,
// with this program. Whether somebody disabled it does not matter: that is
// their decision, it stays so.
func startTaskRight(raw []byte, exe string) bool {
	var t struct {
		Delay    string `xml:"Triggers>BootTrigger>Delay"`
		User     string `xml:"Principals>Principal>UserId"`
		Commands []struct {
			Command   string `xml:"Command"`
			Arguments string `xml:"Arguments"`
		} `xml:"Actions>Exec"`
	}
	d := xml.NewDecoder(strings.NewReader(string(raw)))
	// The header says UTF-16, the output of schtasks is not.
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	if d.Decode(&t) != nil {
		return false
	}
	if t.User != "S-1-5-18" || t.Delay != "PT3M" || len(t.Commands) != 1 || t.Commands[0].Arguments != startCommand {
		return false
	}
	// schtasks writes in the code page of the console: letters outside ASCII
	// in the path do not come back as they were.
	return strings.EqualFold(asciiOnly(strings.Trim(t.Commands[0].Command, `"`)), asciiOnly(exe))
}

func asciiOnly(s string) string {
	return strings.Map(func(r rune) rune {
		if r > 126 {
			return -1
		}
		return r
	}, s)
}

func schtasks(ctx context.Context, args ...string) ([]byte, error) {
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, filepath.Join(dir, "schtasks.exe"), args...) // #nosec G204 -- the system's program, fixed arguments
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return out, fmt.Errorf("schtasks: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return out, nil
}

// ensureStartTask registers the task when it is missing or not ours. dir is
// the agent's data folder (only administrators write there).
func ensureStartTask(ctx context.Context, dir string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	if out, err := schtasks(ctx, "/query", "/tn", startTaskName, "/xml"); err == nil && startTaskRight(out, exe) {
		return nil
	}
	u, err := windows.UTF16FromString(startTaskXML(exe))
	if err != nil {
		return err
	}
	b := []byte{0xff, 0xfe}
	for _, c := range u[:len(u)-1] {
		b = append(b, byte(c), byte(c>>8)) // #nosec G115 -- the two halves of a UTF-16 unit
	}
	f, err := os.CreateTemp(dir, "task-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.Write(b)
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	_, err = schtasks(ctx, "/create", "/f", "/tn", startTaskName, "/xml", f.Name())
	return err
}

// removeStartTask deletes the task (uninstall).
func removeStartTask() {
	forgetStop(stopKey)
	if _, err := schtasks(context.Background(), "/query", "/tn", startTaskName); err != nil {
		return // there is none
	}
	_, _ = schtasks(context.Background(), "/delete", "/f", "/tn", startTaskName)
}

// startFailed decides whether Windows should have the service running but
// has not. The service's exit code does not tell: it is 0 after a start that
// timed out as well as after a stop on purpose. So the service notes a stop
// on purpose itself (noteStop).
func startFailed(startType uint32, st svc.Status, onPurpose bool) bool {
	return startType == mgr.StartAutomatic && st.State == svc.Stopped && !onPurpose
}

// stopKey exists from a stop on purpose until the next start of the service
// or of Windows (a volatile key: it is never written to the disk).
const stopKey = `SOFTWARE\MaxZit\RMMZit Agent\Stopped`

var procRegCreateKeyEx = windows.NewLazySystemDLL("advapi32.dll").NewProc("RegCreateKeyExW")

// noteStop records that somebody stopped the service.
func noteStop(key string) error {
	name, err := windows.UTF16PtrFromString(key)
	if err != nil {
		return err
	}
	const volatile = 1
	var h windows.Handle
	r, _, _ := procRegCreateKeyEx.Call(uintptr(stopRoot), uintptr(unsafe.Pointer(name)), 0, 0, volatile, registry.WRITE|registry.WOW64_64KEY, 0, uintptr(unsafe.Pointer(&h)), 0) // #nosec G103 -- Win32 string and out-parameter
	if r != 0 {
		return syscall.Errno(r)
	}
	return registry.Key(h).Close()
}

// stopRoot is where stopKey is (tests use their own).
var stopRoot = registry.LOCAL_MACHINE

func stopNoted(key string) bool {
	k, err := registry.OpenKey(stopRoot, key, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return false
	}
	_ = k.Close()
	return true
}

func forgetStop(key string) { _ = registry.DeleteKey(stopRoot, key) }

// startServiceCmd is "rmmzit-agent start-service" (run by the task).
func startServiceCmd(dir string) error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("service manager (run as administrator): %w", err)
	}
	defer m.Disconnect()
	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("service %s: %w", serviceName, err)
	}
	defer s.Close()
	c, err := s.Config()
	if err != nil {
		return err
	}
	st, err := s.Query()
	if err != nil {
		return err
	}
	if !startFailed(c.StartType, st, stopNoted(stopKey)) || installing() {
		return nil
	}
	const msg = "Windows did not start the service; it is started again"
	err = s.Start()
	if errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return nil
	}
	if err != nil {
		err = fmt.Errorf("%s: %w", msg, err)
		eventLog(err.Error())
		return err
	}
	eventLog(msg)
	logLine(dir, msg)
	return nil
}

var procOpenMutex = windows.NewLazySystemDLL("kernel32.dll").NewProc("OpenMutexW")

// installing reports whether Windows Installer is at work: an update of the
// agent stops and starts the service itself.
func installing() bool {
	// A mutex belongs to the thread that took it.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	name, err := windows.UTF16PtrFromString(`Global\_MSIExecute`)
	if err != nil {
		return false
	}
	h, _, _ := procOpenMutex.Call(windows.SYNCHRONIZE, 0, uintptr(unsafe.Pointer(name))) // #nosec G103 -- Win32 string
	if h == 0 {
		return false
	}
	defer windows.CloseHandle(windows.Handle(h)) //nolint:errcheck
	ev, err := windows.WaitForSingleObject(windows.Handle(h), 0)
	if err == nil && (ev == windows.WAIT_OBJECT_0 || ev == windows.WAIT_ABANDONED) {
		_ = windows.ReleaseMutex(windows.Handle(h))
		return false
	}
	return true
}
