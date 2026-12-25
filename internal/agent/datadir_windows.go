//go:build windows

package agent

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The owner alone does not say who can put files into a folder: one that
// SYSTEM or an administrator made in ProgramData without permissions of its
// own lets every user create files in it. Such a folder is not thrown away
// (it may hold the enrollment of a working agent): it is closed first, and
// then everything is taken out that somebody without full control put in.

// trustDataDir is trustDir for the folder with the agent's enrollment.
func trustDataDir(dir string) error {
	if err := trustDir(dir); err != nil {
		return err
	}
	planted, err := closeDir(dir, func() error { return ProtectDir(dir) }, configFile, keyFile)
	if err != nil {
		return err
	}
	if planted {
		return moveAside(dir)
	}
	return nil
}

// closeDir locks (with lock) an existing folder that others may change and
// removes what they put in. planted reports that one of the files in keep
// is not the agent's own; then nothing was removed and the folder must not
// be used. A folder that is closed already, a missing one and a plain
// (unelevated) run change nothing.
func closeDir(dir string, lock func() error, keep ...string) (planted bool, err error) {
	if _, err := os.Lstat(dir); os.IsNotExist(err) || !privileged() { // #nosec G703 -- the agent's own fixed folders (ProgramData)
		return false, nil
	}
	full, err := fullControl(dir)
	if err != nil {
		return false, err
	}
	if pathTrustedBut(dir, full) == nil {
		// Closed (but for an administrator who enrolled or started it). A link in place of the enrollment is still never read.
		for _, n := range keep {
			if fi, err := os.Lstat(filepath.Join(dir, n)); err == nil && (!fi.Mode().IsRegular() || isLink(fi)) { // #nosec G703 -- as above
				return true, nil
			}
		}
		return false, nil
	}
	if err := lock(); err != nil {
		return false, fmt.Errorf("%s cannot be protected: %w", dir, err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	var foreign []string
	for _, e := range ents {
		p := filepath.Join(dir, e.Name())
		if ownEntry(p, full) {
			continue
		}
		if slices.Contains(keep, e.Name()) {
			return true, nil
		}
		foreign = append(foreign, p)
	}
	for _, p := range foreign {
		// RemoveAll removes a link or junction itself, not its target.
		if err := os.RemoveAll(p); err != nil { // #nosec G703 -- as above
			return false, fmt.Errorf("%s was put there by another user and cannot be removed: %w", p, err)
		}
	}
	return false, nil
}

// ownEntry: a real file (with no second name elsewhere) or a real folder
// that belongs to SYSTEM, Administrators or one of full.
func ownEntry(path string, full []*windows.SID) bool {
	fi, err := os.Lstat(path) // #nosec G703 -- in the agent's own fixed folders
	if err != nil || isLink(fi) || (!fi.IsDir() && !fi.Mode().IsRegular()) {
		return false
	}
	if !fi.IsDir() && hardLinks(path) != 1 {
		return false
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false
	}
	return adminSID(owner) || slices.ContainsFunc(full, owner.Equals)
}

// hardLinks is the number of names of a file (0: unknown).
func hardLinks(path string) uint32 {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0
	}
	h, err := windows.CreateFile(p, windows.FILE_READ_ATTRIBUTES, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return 0
	}
	defer func() { _ = windows.CloseHandle(h) }()
	var i windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &i) != nil {
		return 0
	}
	return i.NumberOfLinks
}

const fileAllAccess = 0x1f01ff

// fullControl lists the accounts with full control over a folder of SYSTEM
// or Administrators itself. Only an administrator can have given it: it is
// the one who enrolled the agent (dataDirSDDL), whose files are the
// agent's own.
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
			continue // Everyone, Users and other groups own no files
		}
		c, err := sid.Copy()
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// userSID: an account of this computer, a domain (S-1-5-21-…) or Entra ID
// (S-1-12-1-…).
func userSID(s *windows.SID) bool {
	a := s.IdentifierAuthority()
	n := s.SubAuthorityCount()
	return (a == windows.SECURITY_NT_AUTHORITY && n == 5 && s.SubAuthority(0) == 21) ||
		(a.Value == [6]byte{0, 0, 0, 0, 0, 12} && n == 5 && s.SubAuthority(0) == 1)
}

// cleanLegacy prepares the trusted data folder of the old name for its
// move: closed, and without anything other users put in.
func cleanLegacy(old string) error {
	planted, err := closeDir(old, func() error { return ProtectDir(old) }, configFile, keyFile)
	if err == nil && planted {
		err = fmt.Errorf("the enrollment in %s was put there by another user", old)
	}
	return err
}
