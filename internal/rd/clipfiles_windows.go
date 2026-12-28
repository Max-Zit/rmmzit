//go:build windows

package rd

import (
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Files on the clipboard, the way Explorer copies them: CF_HDROP (a
// DROPFILES header followed by the paths) and "Preferred DropEffect" = copy,
// so a paste copies instead of moving.

const (
	cfHDrop       = 15
	gmemZeroInit  = 0x0040
	dropFilesSize = 20 // pFiles, pt.x, pt.y, fNC, fWide
	dropEffectCpy = 1
)

var (
	pRegisterClipboardFormat = user32.NewProc("RegisterClipboardFormatW")
)

// SetFiles puts files on the clipboard as copied files.
func (c *Clipboard) SetFiles(paths []string) error {
	done := make(chan error, 1)
	c.req <- func() { done <- c.setFiles(paths) }
	return <-done
}

func globalBytes(b []byte) (uintptr, error) {
	h, _, _ := pGlobalAlloc.Call(gmemMoveable|gmemZeroInit, uintptr(len(b)))
	if h == 0 {
		return 0, errors.New("out of memory")
	}
	p, _, _ := pGlobalLock.Call(h)
	if p == 0 {
		_, _, _ = pGlobalFree.Call(h)
		return 0, errors.New("GlobalLock failed")
	}
	copy(unsafe.Slice((*byte)(ptrOf(p)), len(b)), b) // #nosec G103 -- allocated for len(b) bytes
	_, _, _ = pGlobalUnlock.Call(h)
	return h, nil
}

func (c *Clipboard) setFiles(paths []string) error {
	var u []uint16
	for _, p := range paths {
		u = append(u, utf16.Encode([]rune(p))...)
		u = append(u, 0)
	}
	u = append(u, 0)
	b := make([]byte, dropFilesSize+2*len(u))
	binary.LittleEndian.PutUint32(b[0:], dropFilesSize) // the paths follow the header
	binary.LittleEndian.PutUint32(b[16:], 1)            // fWide: UTF-16 paths
	for i, v := range u {
		binary.LittleEndian.PutUint16(b[dropFilesSize+2*i:], v)
	}
	hDrop, err := globalBytes(b)
	if err != nil {
		return err
	}
	effect := make([]byte, 4)
	binary.LittleEndian.PutUint32(effect, dropEffectCpy)
	hEffect, err := globalBytes(effect)
	if err != nil {
		_, _, _ = pGlobalFree.Call(hDrop)
		return err
	}
	name, _ := windows.UTF16PtrFromString("Preferred DropEffect")
	cfEffect, _, _ := pRegisterClipboardFormat.Call(uintptr(unsafe.Pointer(name))) // #nosec G103 -- Win32 string
	if err := c.open(); err != nil {
		_, _, _ = pGlobalFree.Call(hDrop)
		_, _, _ = pGlobalFree.Call(hEffect)
		return err
	}
	_, _, _ = pEmptyClipboard.Call()
	r, _, serr := pSetClipboardData.Call(cfHDrop, hDrop)
	if r == 0 {
		_, _, _ = pCloseClipboard.Call()
		_, _, _ = pGlobalFree.Call(hDrop)
		_, _, _ = pGlobalFree.Call(hEffect)
		return errors.New("SetClipboardData: " + serr.Error())
	}
	if cfEffect == 0 || func() bool { r, _, _ := pSetClipboardData.Call(cfEffect, hEffect); return r == 0 }() {
		_, _, _ = pGlobalFree.Call(hEffect)
	}
	_, _, _ = pCloseClipboard.Call()
	// Do not report these files back as copied on the remote computer.
	c.lastSeq, _, _ = pGetClipboardSequenceNumber.Call()
	return nil
}

// readFiles returns the copied files, if the clipboard holds files (on the
// clipboard thread).
func (c *Clipboard) readFiles() ([]string, error) {
	if r, _, _ := pIsClipboardFormatAvailable.Call(cfHDrop); r == 0 {
		return nil, nil
	}
	if err := c.open(); err != nil {
		return nil, err
	}
	defer func() { _, _, _ = pCloseClipboard.Call() }()
	h, _, _ := pGetClipboardData.Call(cfHDrop)
	if h == 0 {
		return nil, nil
	}
	p, _, _ := pGlobalLock.Call(h)
	if p == 0 {
		return nil, nil
	}
	defer func() { _, _, _ = pGlobalUnlock.Call(h) }()
	size, _, _ := pGlobalSize.Call(h)
	if size < dropFilesSize+2 || size > 16<<20 {
		return nil, nil
	}
	b := unsafe.Slice((*byte)(ptrOf(p)), int(size)) // #nosec G103 -- locked global memory of size bytes
	off := int(binary.LittleEndian.Uint32(b[0:]))
	wide := binary.LittleEndian.Uint32(b[16:]) != 0
	if !wide || off < dropFilesSize || off >= len(b) {
		return nil, nil // ANSI file lists are not used by current Windows programs
	}
	var out []string
	var cur []uint16
	for i := off; i+1 < len(b); i += 2 {
		v := binary.LittleEndian.Uint16(b[i:])
		if v != 0 {
			cur = append(cur, v)
			continue
		}
		if len(cur) == 0 {
			break // the double zero at the end
		}
		out = append(out, string(utf16.Decode(cur)))
		cur = cur[:0]
		if len(out) >= proto.MaxClipFiles {
			break
		}
	}
	return out, nil
}

// FileItems marks which copied paths are folders. The paths come from the
// user's clipboard and the helper runs as SYSTEM: only local drive paths
// (C:\…) are offered, the rest is left out, as the file manager does. A
// network path (\\server\share, WebDAV) would make SYSTEM sign in there
// with the computer's account. Only fixed and removable drives are asked
// whether a path is a folder (a hung DVD drive blocks for good, #28), and
// links are not followed.
func FileItems(paths []string) []proto.RDFileItem {
	out := make([]proto.RDFileItem, 0, len(paths))
	for _, p := range paths {
		if !localDrivePath(p) {
			continue
		}
		it := proto.RDFileItem{Path: p}
		if t := driveType(p[:3]); t == windows.DRIVE_FIXED || t == windows.DRIVE_REMOVABLE {
			st, err := LstatLocal(p) // a link could point to a network path
			it.Dir = err == nil && st.IsDir()
		}
		out = append(out, it)
	}
	return out
}

// LstatLocal is os.Lstat for a path that must not lead away from the local
// drives through a junction or link in the middle. Package agent, which has
// the rules for such paths, sets it; without it no path is looked at.
var LstatLocal = func(string) (os.FileInfo, error) { return nil, errors.New("not set") }

// driveType is GetDriveType (tests replace it).
var driveType = func(root string) uint32 {
	r16, err := windows.UTF16PtrFromString(root)
	if err != nil {
		return windows.DRIVE_UNKNOWN
	}
	return windows.GetDriveType(r16)
}

// localDrivePath accepts X:\… only: no network or device paths (\\…, //…),
// no relative paths and no alternate data streams.
func localDrivePath(p string) bool {
	if len(p) < 3 || strings.ContainsRune(p, 0) || p[1] != ':' || p[2] != '\\' {
		return false
	}
	c := p[0]
	if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z') {
		return false
	}
	return !strings.Contains(p[2:], ":") && !strings.Contains(p, "/")
}

// StageDir makes a fresh folder for files the technician pastes. It lies
// under ProgramData\RMMZit\stage, which belongs to SYSTEM (the helper runs
// as SYSTEM): a folder in the user's own Temp could be swapped for a
// junction, and SYSTEM would then delete or write wherever it points. The
// new folder may be read by the user signed in to this session, so the
// user's programs can open the files. Staging folders older than a day are
// removed.
func StageDir() (string, error) {
	user, err := sessionUserSID()
	if err != nil {
		return "", err
	}
	base, err := stageBase()
	if err != nil {
		return "", err
	}
	if old, err := os.ReadDir(base); err == nil {
		for _, e := range old {
			if info, err := e.Info(); err == nil && e.IsDir() && info.Mode()&os.ModeSymlink == 0 && time.Since(info.ModTime()) > 24*time.Hour {
				_ = os.RemoveAll(filepath.Join(base, e.Name()))
			}
		}
	}
	dir := filepath.Join(base, time.Now().Format("20060102-150405.000"))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", err
	}
	// SYSTEM and Administrators: full; the session's user: read.
	if err := secureFolder(dir, "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;"+user+")"); err != nil {
		_ = os.RemoveAll(dir)
		return "", err
	}
	return dir, nil
}

// InStage reports whether every path lies in a staging folder.
func InStage(paths []string) bool {
	base, err := stageRoot()
	if err != nil || len(paths) == 0 || len(paths) > proto.MaxClipFiles {
		return false
	}
	base = strings.ToLower(base) + string(filepath.Separator)
	for _, p := range paths {
		if !strings.HasPrefix(strings.ToLower(filepath.Clean(p)), base) || strings.Contains(p, "..") {
			return false
		}
	}
	return true
}

// stageRoot is ProgramData\RMMZit\stage.
func stageRoot() (string, error) {
	pd := os.Getenv("ProgramData")
	if !filepath.IsAbs(pd) {
		return "", errors.New("no ProgramData folder")
	}
	return filepath.Join(pd, "RMMZit", "stage"), nil
}

// stageBase makes sure ProgramData\RMMZit and its stage folder are real
// folders owned by SYSTEM or Administrators (a user could have made them
// first), with access for SYSTEM and Administrators only.
func stageBase() (string, error) {
	base, err := stageRoot()
	if err != nil {
		return "", err
	}
	for _, d := range []struct{ dir, dacl string }{{filepath.Dir(base), StatusDirDACL}, {base, "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"}} {
		if err := makeFolder(d.dir, d.dacl); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
			return "", err
		}
		if !safeFolder(d.dir) {
			return "", errors.New(d.dir + " is not a folder of SYSTEM or Administrators; remove it on the remote computer")
		}
		// Also an existing one: the parent is closed before the folder in
		// it is looked at.
		if err := secureFolder(d.dir, d.dacl); err != nil {
			return "", err
		}
	}
	return base, nil
}

// StatusDirDACL are the permissions of ProgramData\RMMZit: users read the
// status of the agent there, only SYSTEM and Administrators write.
const StatusDirDACL = "D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)"

// makeFolder creates a folder that has its permissions from the start.
func makeFolder(dir, dacl string) error {
	sd, err := windows.SecurityDescriptorFromString(dacl)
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

// safeFolder: a real folder (no junction or link) owned by SYSTEM or
// Administrators.
func safeFolder(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() {
		return false
	}
	if a, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok && a.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return false
	}
	if !isSystemToken() {
		return true // a test run as a plain user
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	return err == nil && (owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid))
}

// secureFolder sets a protected DACL and, for SYSTEM, SYSTEM as owner.
func secureFolder(dir, sddl string) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	var owner *windows.SID
	if isSystemToken() {
		owner, _ = windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		info |= windows.OWNER_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, info, owner, nil, dacl, nil)
}

// sessionUserSID is the SID of the user signed in to this session.
func sessionUserSID() (string, error) {
	var sid uint32
	if err := windows.ProcessIdToSessionId(windows.GetCurrentProcessId(), &sid); err != nil {
		return "", err
	}
	var tok windows.Token
	if err := windows.WTSQueryUserToken(sid, &tok); err != nil {
		if !isSystemToken() {
			// A test run: this process's own user.
			tu, err := windows.GetCurrentProcessToken().GetTokenUser()
			if err != nil {
				return "", err
			}
			return tu.User.Sid.String(), nil
		}
		return "", errors.New("nobody is signed in to the remote computer")
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return tu.User.Sid.String(), nil
}

func isSystemToken() bool {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	return err == nil && tu.User.Sid.IsWellKnown(windows.WinLocalSystemSid)
}
