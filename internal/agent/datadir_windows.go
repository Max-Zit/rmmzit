//go:build windows

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The owner alone does not say who can put files into a folder: one that
// SYSTEM or an administrator made in ProgramData without permissions of its
// own lets every user create files in it. Such a folder is not thrown away
// (it may hold the enrollment of a working agent): it is closed first, and
// then what somebody else put in is taken out. A mark in the folder says
// that this was done to the end; without it the next start does it again,
// so an attempt that failed halfway never counts. Folders of agents before
// 0.30 have no mark either and are looked through once.

// checkedFile is the mark. wasOpenFile says that others could put files into
// the folder and that it was not cleaned to the end since: it is written
// before the folder is closed, because afterwards nobody could tell.
const (
	checkedFile = "folder-checked"
	wasOpenFile = "folder-was-open"
)

// enrollmentFiles are what the agent believes about itself. One that
// somebody else put in is renamed, never read and never deleted.
var enrollmentFiles = []string{configFile, keyFile, pendingFile}

// workDirs hold installers and scripts for the time they run.
var workDirs = []string{"packages", "scripts", "updates"}

// dirNotes collects what was found, for the agent's log (which lies in the
// folder that is being looked at).
var dirNotes struct {
	sync.Mutex
	list []string
}

func dirNote(format string, a ...any) {
	dirNotes.Lock()
	defer dirNotes.Unlock()
	if s := fmt.Sprintf(format, a...); len(dirNotes.list) < 50 && !slices.Contains(dirNotes.list, s) {
		dirNotes.list = append(dirNotes.list, s)
	}
}

// takeDirNotes returns and forgets the notes.
func takeDirNotes() []string {
	dirNotes.Lock()
	defer dirNotes.Unlock()
	l := dirNotes.list
	dirNotes.list = nil
	return l
}

// trustDataDir is trustDir for the folder with the agent's enrollment.
func trustDataDir(dir string) error {
	if err := trustDir(dir); err != nil {
		return err
	}
	return closeDir(dir, func() error { return ProtectDir(dir) }, true)
}

// closeDir makes sure that an existing folder of SYSTEM or Administrators
// is closed (with lock) and that nothing in it is somebody else's. data: it
// is the data folder. An error means the folder must not be used now; it is
// looked at again at the next start. A missing folder and a plain
// (unelevated) run change nothing.
func closeDir(dir string, lock func() error, data bool) error {
	if !privileged() {
		return nil
	}
	hold, err := holdDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer hold()
	full, err := fullControl(dir) // before it is locked
	if err != nil {
		return err
	}
	open := pathTrustedBut(dir, full)
	mark, openMark := filepath.Join(dir, checkedFile), filepath.Join(dir, wasOpenFile)
	wasOpen := open != nil || exists(openMark)
	if open == nil && !wasOpen {
		if own, err := ownEntry(mark, nil); err == nil && own {
			return nil
		}
	}
	if open != nil {
		dirNote("%s was open to others and is closed now: %v", dir, open)
		_ = os.WriteFile(openMark, nil, 0o600) // #nosec G703 -- the agent's own fixed folders (ProgramData)
		if err := lock(); err != nil {
			return fmt.Errorf("%s cannot be protected: %w", dir, err)
		}
		// Whoever could write until now may have taken it away again.
		if err := os.WriteFile(openMark, nil, 0o600); err != nil { // #nosec G703 -- as above
			return err
		}
		// By path again: the folder is still the one that was looked at.
		if !dirTrusted(dir) {
			return fmt.Errorf("%s was changed while it was being protected", dir)
		}
		if err := os.RemoveAll(mark); err != nil { // #nosec G703 -- the agent's own fixed folders (ProgramData)
			return err
		}
	}
	complete, err := cleanDir(dir, full, wasOpen, data)
	if err != nil || !complete {
		return err
	}
	if err := os.WriteFile(mark, nil, 0o600); err != nil { // #nosec G703 -- as above
		dirNote("cannot write %s: %v", mark, err)
		return nil
	}
	if err := os.RemoveAll(openMark); err != nil { // #nosec G703 -- as above
		dirNote("cannot remove %s: %v", openMark, err)
	}
	return nil
}

// cleanDir takes out what others put into a closed folder. wasOpen: they
// could until now. complete is false when something is left for the next
// start; an error when the enrollment cannot be told from a foreign one.
func cleanDir(dir string, full []*windows.SID, wasOpen, data bool) (complete bool, err error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	complete = true
	for _, e := range ents {
		p := filepath.Join(dir, e.Name())
		if data && slices.ContainsFunc(enrollmentFiles, func(n string) bool { return strings.EqualFold(n, e.Name()) }) {
			own, err := ownEnrollment(p, full)
			switch {
			case err != nil:
				return false, fmt.Errorf("cannot tell whose %s is: %w", p, err)
			case own:
			case !wasOpen && regular(p):
				// Closed for as long as we know: an administrator whose files
				// carry their own name may have enrolled this agent.
				dirNote("%s belongs to a single account, not to SYSTEM or Administrators; it is used. If you do not know why, enroll the agent again", p)
			default:
				aside := fmt.Sprintf("%s.untrusted-%s", p, time.Now().UTC().Format("20060102-150405"))
				if err := os.Rename(p, aside); err != nil { // #nosec G703 -- as above
					return false, fmt.Errorf("%s was put there by another user and cannot be moved aside: %w", p, err)
				}
				dirNote("%s was put into the open folder by another user and is not used; it was renamed to %s", p, aside)
			}
			continue
		}
		if wasOpen && data && slices.ContainsFunc(workDirs, func(n string) bool { return strings.EqualFold(n, e.Name()) }) {
			// Users could put files beside an installer in there.
			if err := os.RemoveAll(p); err != nil { // #nosec G703 -- as above
				dirNote("%s cannot be emptied: %v", p, err)
				complete = false
			}
			continue
		}
		if strings.Contains(e.Name(), ".untrusted-") || e.Name() == wasOpenFile {
			continue // moved aside earlier; the note above
		}
		own, err := ownEntry(p, full)
		if err != nil {
			dirNote("cannot tell whose %s is: %v", p, err)
			complete = false
			continue
		}
		if own {
			continue
		}
		// RemoveAll removes a link or junction itself, not its target.
		if err := os.RemoveAll(p); err != nil { // #nosec G703 -- as above
			dirNote("%s was put there by another user and cannot be removed: %v", p, err)
			complete = false
			continue
		}
		dirNote("%s was put there by another user and was removed", p)
	}
	return complete, nil
}

// holdDir opens a folder so that it can be neither renamed nor exchanged
// until the returned function is called. It refuses a link or junction.
func holdDir(dir string) (func(), error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil, err
	}
	open := func(share uint32) (windows.Handle, error) {
		return windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY, share, nil, windows.OPEN_EXISTING,
			windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	}
	h, err := open(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE)
	if errors.Is(err, windows.ERROR_SHARING_VIOLATION) {
		// Somebody holds it open for deleting (a backup program may): then
		// only the checks after the lock are left.
		h, err = open(windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: dir, Err: err}
	}
	var i windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &i); err != nil {
		_ = windows.CloseHandle(h)
		return nil, err
	}
	if i.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 || i.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		_ = windows.CloseHandle(h)
		return nil, fmt.Errorf("%s is a link or no folder", dir)
	}
	return func() { _ = windows.CloseHandle(h) }, nil
}

// regular: a file, not a link or folder.
func regular(path string) bool {
	fi, err := os.Lstat(path) // #nosec G703 -- in the agent's own fixed folders
	return err == nil && fi.Mode().IsRegular() && !isLink(fi)
}

// ownEnrollment: a real file that belongs to SYSTEM, Administrators or one
// of full.
func ownEnrollment(path string, full []*windows.SID) (bool, error) {
	if !regular(path) {
		return false, nil
	}
	return ownedBy(path, full)
}

// ownEntry: a real file (with no second name elsewhere, through which a
// write would reach another file) or a real folder that belongs to SYSTEM,
// Administrators or one of full. A missing one is not.
func ownEntry(path string, full []*windows.SID) (bool, error) {
	fi, err := os.Lstat(path) // #nosec G703 -- in the agent's own fixed folders
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if isLink(fi) || (!fi.IsDir() && !fi.Mode().IsRegular()) {
		return false, nil
	}
	if !fi.IsDir() {
		n, err := hardLinks(path)
		if err != nil {
			return false, err
		}
		if n != 1 {
			return false, nil
		}
	}
	return ownedBy(path, full)
}

func ownedBy(path string, full []*windows.SID) (bool, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false, err
	}
	return adminSID(owner) || slices.ContainsFunc(full, owner.Equals), nil
}

// hardLinks is the number of names of a file.
func hardLinks(path string) (uint32, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0, err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var i windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &i); err != nil {
		return 0, err
	}
	return i.NumberOfLinks, nil
}

const fileAllAccess = 0x1f01ff

// fullControl lists the user accounts with full control over a folder of
// SYSTEM or Administrators itself. Only an administrator can have given it:
// it is the one who enrolled the agent (dataDirSDDL), whose files are the
// agent's own. A group is never one.
func fullControl(dir string) ([]*windows.SID, error) {
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return nil, err // no list at all: everybody, so nobody in particular
	}
	var out []*windows.SID
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return nil, err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 || ace.Mask&fileAllAccess != fileAllAccess {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) // #nosec G103 -- the SID follows the ACE header
		if !userSID(sid) {
			continue
		}
		c, err := sid.Copy()
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// userSID: a user account of this computer, a domain (S-1-5-21-…) or Entra
// ID (S-1-12-1-…). One whose name cannot be found now (no domain
// controller in reach, a deleted account) counts by the form of its SID,
// without the groups every domain has (513 Domain Users, 515 …).
func userSID(s *windows.SID) bool {
	a, n := s.IdentifierAuthority(), s.SubAuthorityCount()
	domain := a == windows.SECURITY_NT_AUTHORITY && n == 5 && s.SubAuthority(0) == 21
	entra := a.Value == [6]byte{0, 0, 0, 0, 0, 12} && n == 5 && s.SubAuthority(0) == 1
	if !domain && !entra {
		return false
	}
	if _, _, use, err := s.LookupAccount(""); err == nil {
		return use == windows.SidTypeUser || use == windows.SidTypeDeletedAccount
	}
	return entra || s.SubAuthority(4) == 500 || s.SubAuthority(4) >= 1000
}

// cleanLegacy prepares the trusted data folder of the old name for its
// move: closed, and without anything other users put in.
func cleanLegacy(old string) error {
	return closeDir(old, func() error { return ProtectDir(old) }, true)
}
