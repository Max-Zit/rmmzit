//go:build windows

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/rd"
)

// protectDir gives only SYSTEM and Administrators access (no inherited
// "Users: read" from ProgramData). When the agent runs as another user
// (enrolled from an elevated prompt, or a test run), that user keeps access.
func protectDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString(dataDirSDDL(processUser(), nil))
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	// The owner too: an owner keeps the right to change the permissions.
	return setDirSecurity(dir, dacl)
}

// processUser is the user the agent runs as, unless that is SYSTEM.
func processUser() *windows.SID {
	if tu, err := windows.GetCurrentProcessToken().GetTokenUser(); err == nil && !tu.User.Sid.IsWellKnown(windows.WinLocalSystemSid) {
		return tu.User.Sid
	}
	return nil
}

// dataDirSDDL is the data folder's protected descriptor: full control for
// SYSTEM, Administrators and user (when not nil), nothing inherited; owner
// when not nil.
func dataDirSDDL(user, owner *windows.SID) string {
	sddl := ""
	if owner != nil {
		sddl = "O:" + owner.String()
	}
	sddl += "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	if user != nil {
		sddl += "(A;OICI;FA;;;" + user.String() + ")"
	}
	return sddl
}

// makeDataDir creates a missing data folder already protected, so there is no
// moment in which it inherits "Users: create files" from ProgramData. An
// existing folder is used only when it is trusted (a real folder owned by
// SYSTEM or Administrators): one that appeared after TrustDir moved an
// untrusted one aside, or a junction, is refused before ProtectDir could
// make it look trusted.
func makeDataDir(dir string) error {
	for try := 0; ; try++ {
		if _, err := os.Lstat(dir); !errors.Is(err, os.ErrNotExist) {
			if !dirTrusted(dir) {
				return fmt.Errorf("%s is not a folder owned by SYSTEM or Administrators; remove it and start the agent again", dir)
			}
			return nil
		}
		// Parents (unusual: ProgramData exists) as usual, the folder itself protected.
		if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil { // #nosec G301 -- only missing parents; the data folder is protected
			return err
		}
		err := createProtectedDir(dir)
		if !errors.Is(err, windows.ERROR_ALREADY_EXISTS) || try > 0 {
			return err
		}
		// Someone else made it in between: check it like any existing one.
		if err := TrustDir(dir); err != nil {
			return err
		}
	}
}

func createProtectedDir(dir string) error {
	sd, err := windows.SecurityDescriptorFromString(dataDirSDDL(processUser(), ownerSID()))
	if err != nil {
		return err
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa)) // #nosec G103 G115 -- Win32 structure size
	return windows.CreateDirectory(p, sa)
}

var (
	wtsapi32                       = windows.NewLazySystemDLL("wtsapi32.dll")
	procWTSQuerySessionInformation = wtsapi32.NewProc("WTSQuerySessionInformationW")
	kernel32                       = windows.NewLazySystemDLL("kernel32.dll")
	procGetTickCount64             = kernel32.NewProc("GetTickCount64")
)

const (
	wtsUserName   = 5
	wtsDomainName = 7
)

func wtsString(session uint32, class int) string {
	var buf *uint16
	var n uint32
	r, _, _ := procWTSQuerySessionInformation.Call(0, uintptr(session), uintptr(class), uintptr(unsafe.Pointer(&buf)), uintptr(unsafe.Pointer(&n))) // #nosec G103 -- Win32 out-parameters
	if r == 0 || buf == nil {
		return ""
	}
	defer windows.WTSFreeMemory(uintptr(unsafe.Pointer(buf))) // #nosec G103 -- memory returned by WTSQuerySessionInformation
	return windows.UTF16PtrToString(buf)
}

// consoleUser is DOMAIN\user of the active console session, or "".
func consoleUser() string {
	id := windows.WTSGetActiveConsoleSessionId()
	if id == 0xFFFFFFFF {
		return ""
	}
	u := wtsString(id, wtsUserName)
	if u == "" {
		return ""
	}
	if d := wtsString(id, wtsDomainName); d != "" {
		return d + `\` + u
	}
	return u
}

func bootTime() time.Time {
	ms, _, _ := procGetTickCount64.Call()
	return time.Now().Add(-time.Duration(ms) * time.Millisecond).Truncate(time.Second).UTC() // #nosec G115 -- uptime in ms fits int64
}

// basicInfo reads the OS version from the registry (fast; no WMI).
func basicInfo() SysInfo {
	si := SysInfo{OS: "Windows", BootTime: bootTime(), LoggedOnUser: consoleUser()}
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SOFTWARE\Microsoft\Windows NT\CurrentVersion`, registry.QUERY_VALUE)
	if err != nil {
		return si
	}
	defer k.Close()
	name, _, _ := k.GetStringValue("ProductName")
	build, _, _ := k.GetStringValue("CurrentBuild")
	ubr, _, _ := k.GetIntegerValue("UBR")
	disp, _, _ := k.GetStringValue("DisplayVersion")
	maj, _, err1 := k.GetIntegerValue("CurrentMajorVersionNumber")
	minr, _, _ := k.GetIntegerValue("CurrentMinorVersionNumber")
	ver, _, _ := k.GetStringValue("CurrentVersion")
	if err1 == nil {
		ver = fmt.Sprintf("%d.%d", maj, minr)
	}
	// Windows 11 still says "Windows 10" in ProductName.
	if b := atoi(build); b >= 22000 && strings.HasPrefix(name, "Windows 10") {
		name = "Windows 11" + strings.TrimPrefix(name, "Windows 10")
	}
	if name != "" {
		si.OS = name
		if disp != "" {
			si.OS += " " + disp
		}
	}
	si.OSVersion = ver
	if build != "" {
		si.OSBuild = fmt.Sprintf("%s.%d", build, ubr)
	}
	return si
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return n
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// hiddenProc runs PowerShell without a console window.
var hiddenProc = &syscall.SysProcAttr{HideWindow: true, CreationFlags: windows.CREATE_NO_WINDOW}

// markEnrolled records the enrollment in the registry, where the MSI looks
// for it (an upgrade then does not ask for a code again).
func markEnrolled(on bool) {
	const path = `SOFTWARE\MaxZit\RMMZit Agent`
	_ = registry.DeleteKey(registry.LOCAL_MACHINE, `SOFTWARE\MaxZit\ControlZit Agent`) // the marker from before the rename
	if !on {
		// The value by itself: a key with others in it (the installer makes
		// one) cannot be deleted.
		if k, err := registry.OpenKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE|registry.WOW64_64KEY); err == nil {
			_ = k.DeleteValue("Enrolled")
			_ = k.Close()
		}
		_ = registry.DeleteKey(registry.LOCAL_MACHINE, path)
		return
	}
	k, _, err := registry.CreateKey(registry.LOCAL_MACHINE, path, registry.SET_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return
	}
	defer k.Close()
	_ = k.SetStringValue("Enrolled", "1")
}

const isWindows = true

func hidden(fi os.FileInfo) bool {
	if a, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return a.FileAttributes&(windows.FILE_ATTRIBUTE_HIDDEN|windows.FILE_ATTRIBUTE_SYSTEM) != 0
	}
	return false
}

func systemFolders() []string {
	return []string{os.Getenv("SystemRoot"), os.Getenv("ProgramFiles"), os.Getenv("ProgramFiles(x86)"), os.Getenv("ProgramData"),
		filepath.Join(os.Getenv("SystemDrive")+`\`, "Users")}
}

// drives lists the drive letters with type, label and space.
func drives() ([]proto.FSDrive, error) { return driveList(false) }

// fixedDrives lists only the local disks, for the metrics: the type is
// known without touching the drive, so an optical, removable or network
// drive that does not answer (a hung DVD drive blocks for good, #28) is
// never asked for its size.
func fixedDrives() ([]proto.FSDrive, error) { return driveList(true) }

func driveList(fixedOnly bool) ([]proto.FSDrive, error) {
	mask, err := windows.GetLogicalDrives()
	if err != nil {
		return nil, err
	}
	types := map[uint32]string{windows.DRIVE_REMOVABLE: "removable", windows.DRIVE_FIXED: "fixed", windows.DRIVE_REMOTE: "network",
		windows.DRIVE_CDROM: "cdrom", windows.DRIVE_RAMDISK: "ramdisk"}
	var out []proto.FSDrive
	for i := 0; i < 26; i++ {
		if mask&(1<<uint(i)) == 0 {
			continue
		}
		root := string(rune('A'+i)) + `:\`
		r16, _ := windows.UTF16PtrFromString(root)
		d := proto.FSDrive{Path: root, Type: types[windows.GetDriveType(r16)]}
		if d.Type == "" {
			d.Type = "other"
		}
		if fixedOnly && d.Type != "fixed" {
			continue
		}
		if d.Type == "fixed" {
			d.Label, d.Size, d.Free = queryVolume(root)
		} else {
			// The file manager lists every drive, but a DVD or network
			// drive that does not answer must not block the listing.
			d.Label, d.Size, d.Free, _ = limitedVolume(root, volumeLimit)
		}
		out = append(out, d)
	}
	return out, nil
}

// queryVolume reads a drive's label and size (tests replace it).
var queryVolume = func(root string) (label string, size, free uint64) {
	r16, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return "", 0, 0
	}
	var buf [261]uint16
	if windows.GetVolumeInformation(r16, &buf[0], uint32(len(buf)), nil, nil, nil, nil, 0) == nil {
		label = windows.UTF16ToString(buf[:])
	}
	var total, avail uint64
	if windows.GetDiskFreeSpaceEx(r16, nil, &total, &avail) == nil {
		size, free = total, avail
	}
	return label, size, free
}

const volumeLimit = 3 * time.Second

// volumeBusy holds the drives whose query has not returned yet: a drive
// that hangs is not asked again until it answers, so stuck queries do not
// pile up.
var volumeBusy sync.Map

// limitedVolume is queryVolume with a time limit; ok is false when the
// drive did not answer in time (or still hangs from an earlier listing).
func limitedVolume(root string, limit time.Duration) (label string, size, free uint64, ok bool) {
	type result struct {
		label      string
		size, free uint64
	}
	if _, busy := volumeBusy.LoadOrStore(root, true); busy {
		return "", 0, 0, false
	}
	ch, q := make(chan result, 1), queryVolume
	go func() {
		defer volumeBusy.Delete(root)
		var r result
		r.label, r.size, r.free = q(root)
		ch <- r
	}()
	t := time.NewTimer(limit)
	defer t.Stop()
	select {
	case r := <-ch:
		return r.label, r.size, r.free, true
	case <-t.C:
		return "", 0, 0, false
	}
}

// isLink reports reparse points (junctions, symbolic links), which
// "Application Data"-style folders use to point back into the profile.
func isLink(fi os.FileInfo) bool {
	if a, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok {
		return a.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0
	}
	return false
}

// publicStatusDir is ProgramData\RMMZit, writable by SYSTEM and
// administrators and readable by users, when the agent runs as SYSTEM.
func publicStatusDir() string {
	if !isSystem() {
		return ""
	}
	pd := os.Getenv("ProgramData")
	if pd == "" {
		return ""
	}
	dir := filepath.Join(pd, "RMMZit")
	// A folder (or junction) a user made beforehand is moved aside, so the
	// status is never written through it.
	if trustDir(dir) != nil {
		return ""
	}
	// Made with its permissions, so users can never create files in it.
	if err := createWithSDDL(dir, "O:SY"+rd.StatusDirDACL); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return ""
	}
	lock := func() error {
		sd, err := windows.SecurityDescriptorFromString(rd.StatusDirDACL)
		if err != nil {
			return err
		}
		dacl, _, err := sd.DACL()
		if err != nil {
			return err
		}
		return setDirSecurity(dir, dacl)
	}
	// An existing one that users could write to: closed, and what they put
	// in is removed (a link there would lead SYSTEM to another file).
	if _, err := closeDir(dir, lock, false); err != nil {
		return ""
	}
	if lock() != nil {
		return ""
	}
	// What could not be removed (held open) is never written through.
	status := filepath.Join(dir, statusFile)
	if own, err := ownEntry(status, nil); !dirTrusted(dir) || !own && !errors.Is(err, os.ErrNotExist) {
		return ""
	}
	return dir
}
