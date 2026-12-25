//go:build windows

package agent

import (
	"crypto/rand"
	"encoding/hex"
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

// checkedFile is the mark. A file with wasOpenPrefix says that others could
// put files into the folder and that it was not cleaned to the end since:
// afterwards nobody could tell.
const (
	checkedFile   = "folder-checked"
	wasOpenPrefix = "folder-was-open-"
)

// enrollmentSets are what the agent believes about itself, each set only
// together. Foreign ones are renamed, never read and never deleted.
var enrollmentSets = [][]string{{configFile, keyFile}, {configFile + ".old", keyFile + ".old"}, {pendingFile}}

// usedNames is how the names of everything else begin that the agent reads,
// writes or runs in its folders: with a foreign one left there, the folder
// is not used.
var usedNames = []string{configFile, keyFile, pendingFile, isolationFile, patchFile, wuPolicyBackup, LogFile, "uninstall.log",
	"packages", "scripts", "updates", "userscripts", statusFile}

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
	_, err := closeDir(dir, func() error { return ProtectDir(dir) }, true)
	return err
}

// closeDir makes sure that an existing folder of SYSTEM or Administrators
// is closed (with lock) and that nothing in it is somebody else's. data: it
// is the data folder. An error means the folder must not be used now;
// complete is false when something harmless could not be removed. Both are
// looked at again at the next start. A missing folder and a plain
// (unelevated) run change nothing.
func closeDir(dir string, lock func() error, data bool) (complete bool, err error) {
	if !privileged() {
		return true, nil
	}
	closeMu.Lock()
	defer closeMu.Unlock()
	hold, err := holdDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return true, nil
	}
	if err != nil {
		return false, err
	}
	defer hold()
	full, err := fullControl(dir) // before it is locked
	if err != nil {
		return false, err
	}
	open := pathTrustedBut(dir, full)
	marks, err := openMarks(dir)
	if err != nil {
		return false, err
	}
	mark := filepath.Join(dir, checkedFile)
	if open == nil && len(marks) == 0 {
		if own, err := ownEntry(mark, nil); err == nil && own {
			return true, nil
		}
	}
	if open != nil {
		dirNote("%s was open to others and is closed now (%v). If other people use this computer and you do not trust them, enroll the agent again", dir, open)
		// One mark for the case that this process ends right after the lock.
		// Others can still remove it, so the one that counts is made after.
		if err := newMark(dir); err != nil {
			return false, err
		}
		if err := lock(); err != nil {
			return false, fmt.Errorf("%s cannot be protected: %w", dir, err)
		}
		if err := newMark(dir); err != nil {
			return false, err
		}
		// By path again: the folder is still the one that was looked at.
		if !dirTrusted(dir) {
			return false, fmt.Errorf("%s was changed while it was being protected", dir)
		}
	}
	// Whatever has this name now does not count.
	if err := os.RemoveAll(mark); err != nil { // #nosec G703 -- the agent's own fixed folders (ProgramData)
		return false, err
	}
	complete, err = cleanDir(dir, full, open != nil || len(marks) > 0, data)
	if err != nil || !complete {
		return false, err
	}
	if err := newFile(mark); err != nil && !errors.Is(err, os.ErrExist) { // another process of the agent may be as far
		dirNote("cannot write %s: %v", mark, err)
		return true, nil
	}
	removeOpenMarks(dir)
	return true, nil
}

// closeMu: the service opens its log and its folder from several places.
var closeMu sync.Mutex

// newFile makes an empty file that did not exist: nothing is written
// through a link or into a file somebody else put there.
func newFile(path string) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600) // #nosec G304 G703 -- in the agent's own fixed folders
	if err != nil {
		return err
	}
	return f.Close()
}

// newMark notes that the folder was open, under a name nobody can take
// beforehand.
func newMark(dir string) error {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return err
	}
	return newFile(filepath.Join(dir, wasOpenPrefix+hex.EncodeToString(b[:])))
}

// openMarks are the notes that the folder was open. One that somebody else
// made counts too: it only makes the check stricter.
func openMarks(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if hasPrefixFold(e.Name(), wasOpenPrefix) {
			out = append(out, filepath.Join(dir, e.Name()))
		}
	}
	return out, nil
}

func removeOpenMarks(dir string) {
	marks, _ := openMarks(dir)
	for _, m := range marks {
		if err := os.RemoveAll(m); err != nil { // #nosec G703 -- in the agent's own fixed folders
			dirNote("cannot remove %s: %v", m, err)
		}
	}
}

// removeDirMarks removes the marks of a folder that is given up.
func removeDirMarks(dir string) {
	_ = os.Remove(filepath.Join(dir, checkedFile))
	removeOpenMarks(dir)
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// cleanDir takes out what others put into a closed folder. wasOpen: they
// could until now. complete is false when something the agent never uses is
// left for the next start; an error when something it does use is somebody
// else's and cannot be taken out, or cannot be told from a foreign one.
func cleanDir(dir string, full []*windows.SID, wasOpen, data bool) (complete bool, err error) {
	if data {
		// First, while full is known: the lock has taken it off the folder.
		var errs []error
		for _, set := range enrollmentSets {
			errs = append(errs, cleanEnrollment(dir, set, full, wasOpen))
		}
		if err := errors.Join(errs...); err != nil {
			return false, err
		}
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	complete = true
	for _, e := range ents {
		name := e.Name()
		if strings.Contains(name, ".untrusted-") || hasPrefixFold(name, wasOpenPrefix) || strings.EqualFold(name, checkedFile) ||
			data && slices.ContainsFunc(enrollmentSets, func(set []string) bool {
				return slices.ContainsFunc(set, func(n string) bool { return strings.EqualFold(n, name) })
			}) {
			continue
		}
		if err := removeForeign(filepath.Join(dir, name), full); err != nil {
			if slices.ContainsFunc(usedNames, func(n string) bool { return hasPrefixFold(name, n) }) {
				return false, err
			}
			dirNote("%v", err)
			complete = false
		}
	}
	return complete, nil
}

// cleanEnrollment looks at files that only make sense together: with one of
// them foreign, all are renamed, because half an enrollment would keep the
// agent from being enrolled again.
func cleanEnrollment(dir string, set []string, full []*windows.SID, wasOpen bool) error {
	var there []string
	foreign := ""
	for _, n := range set {
		p := filepath.Join(dir, n)
		if _, err := os.Lstat(p); errors.Is(err, os.ErrNotExist) { // #nosec G703 -- in the agent's own fixed folders
			continue
		}
		own, err := ownEnrollment(p, full)
		switch {
		case errors.Is(err, os.ErrNotExist): // gone meanwhile
			continue
		case err != nil:
			return fmt.Errorf("cannot tell whose %s is: %w", p, err)
		case own:
			// The folder does not say any more whose files these are once it
			// is locked, so they say it themselves.
			if err := takeOwnership(p); err != nil {
				dirNote("%s keeps its owner: %v", p, err)
			}
		case !wasOpen && regular(p):
			// Closed for as long as we know: an administrator whose files
			// carry their own name may have enrolled this agent.
			dirNote("%s belongs to a single account, not to SYSTEM or Administrators; it is used. If you do not know why, enroll the agent again", p)
		default:
			foreign = p
		}
		there = append(there, p)
	}
	if foreign == "" {
		return nil
	}
	stamp := time.Now().UTC().Format("20060102-150405")
	var errs []error
	for _, p := range there {
		aside := p + ".untrusted-" + stamp
		if err := os.Rename(p, aside); err != nil { // #nosec G703 -- in the agent's own fixed folders
			if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("%s was put there by another user, and %s cannot be moved aside: %w", foreign, p, err))
			}
			continue
		}
		dirNote("%s was put into the open folder by another user; %s is not used and was renamed to %s", foreign, p, aside)
	}
	return errors.Join(errs...)
}

// removeForeign removes path when it is somebody else's, and in a folder of
// the agent's own everything that is.
func removeForeign(path string, full []*windows.SID) error {
	fi, err := os.Lstat(path) // #nosec G703 -- in the agent's own fixed folders
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	own, err := ownEntry(path, full)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("cannot tell whose %s is: %w", path, err)
	}
	if !own {
		// RemoveAll removes a link or junction itself, not its target.
		if err := os.RemoveAll(path); err != nil { // #nosec G703 -- as above
			return fmt.Errorf("%s was put there by another user and cannot be removed: %w", path, err)
		}
		dirNote("%s was put there by another user and was removed", path)
		return nil
	}
	if !fi.IsDir() {
		return nil
	}
	ents, err := os.ReadDir(path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var errs []error
	for _, e := range ents {
		errs = append(errs, removeForeign(filepath.Join(path, e.Name()), full))
	}
	return errors.Join(errs...)
}

// takeOwnership gives a file of an administrator to the agent.
func takeOwnership(path string) error {
	if own, err := ownedBy(path, nil); err != nil || own {
		return err
	}
	owner := ownerSID()
	if owner == nil {
		return nil
	}
	return windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION, owner, nil, nil, nil)
}

// holdDir opens a folder so that it can be neither renamed nor exchanged
// until the returned function is called. It refuses a link or junction, and
// a folder that somebody else holds open for renaming (after two seconds).
func holdDir(dir string) (func(), error) {
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return nil, err
	}
	var h windows.Handle
	for try := 0; ; try++ {
		h, err = windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES|windows.FILE_LIST_DIRECTORY, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE,
			nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
		if !errors.Is(err, windows.ERROR_SHARING_VIOLATION) || try == 10 {
			break
		}
		time.Sleep(200 * time.Millisecond)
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
	complete, err := closeDir(old, func() error { return ProtectDir(old) }, true)
	if err == nil && !complete {
		err = errors.New("something of another user is still in it")
	}
	return err
}
