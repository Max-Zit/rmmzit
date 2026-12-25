//go:build windows

package agent

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// privileged reports an agent running as SYSTEM or elevated (the service,
// the installer's enrollment, an administrator's prompt): only then do the
// owner checks apply (a test run as a plain user owns its own folders).
func privileged() bool {
	if isSystem() {
		return true
	}
	return windows.GetCurrentProcessToken().IsElevated()
}

// trustedOwner: SYSTEM or the Administrators group. A plain user can
// create folders in ProgramData and owns them, keeping the right to change
// their permissions, so such a folder is never trusted.
func trustedOwner(path string) (bool, error) {
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false, err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return false, err
	}
	return owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid), nil
}

// dirTrusted reports whether an existing folder may be used as it is: a
// real folder (not a junction or link) owned by SYSTEM or Administrators.
// A folder that does not exist counts as trusted (it is created safely).
func dirTrusted(dir string) bool {
	fi, err := os.Lstat(dir) // #nosec G703 -- the agent's own fixed folders (ProgramData)
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil || !fi.IsDir() || isLink(fi) {
		return false
	}
	if !privileged() {
		return true
	}
	ok, err := trustedOwner(dir)
	return err == nil && ok
}

// fileTrusted reports whether a file in a trusted folder may be read as the
// agent's own: a real file (not a link) owned by SYSTEM or Administrators.
// A file that does not exist counts as trusted.
func fileTrusted(path string) bool {
	fi, err := os.Lstat(path) // #nosec G703 -- the agent's own fixed folders (ProgramData)
	if errors.Is(err, os.ErrNotExist) {
		return true
	}
	if err != nil || !fi.Mode().IsRegular() || isLink(fi) {
		return false
	}
	if !privileged() {
		return true
	}
	ok, err := trustedOwner(path)
	return err == nil && ok
}

// trustDir prepares dir for the agent's secrets: a folder another user
// created (or a junction) is moved aside, so nothing in it is ever read,
// and a new one is made in its place.
func trustDir(dir string) error {
	if dirTrusted(dir) {
		return nil
	}
	return moveAside(dir)
}

// moveAside renames an untrusted folder out of the way.
func moveAside(dir string) error {
	aside := fmt.Sprintf("%s.untrusted-%s", dir, time.Now().UTC().Format("20060102-150405"))
	if err := os.Rename(dir, aside); err != nil { // #nosec G703 -- the agent's own fixed folders (ProgramData)
		return fmt.Errorf("%s is not owned by SYSTEM or Administrators and cannot be moved aside: %w", dir, err)
	}
	return nil
}

// ownerSID is the owner the agent gives its folders: SYSTEM for the
// service, Administrators for an elevated prompt (nil: leave it).
func ownerSID() *windows.SID {
	if isSystem() {
		s, _ := windows.CreateWellKnownSid(windows.WinLocalSystemSid)
		return s
	}
	if windows.GetCurrentProcessToken().IsElevated() {
		s, _ := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
		return s
	}
	return nil
}

// setDirSecurity sets the owner (when privileged) and a protected DACL.
func setDirSecurity(dir string, dacl *windows.ACL) error {
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION)
	owner := ownerSID()
	if owner != nil {
		info |= windows.OWNER_SECURITY_INFORMATION
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, info, owner, nil, dacl, nil)
}

// Rights that let someone change a file or folder (or what a folder
// holds): data, append/sub-folder, extended attributes, attributes,
// delete child, delete, permissions, owner and the generic ones.
const changeRights = 0x2 | 0x4 | 0x10 | 0x100 | 0x40 | windows.DELETE | windows.WRITE_DAC | windows.WRITE_OWNER |
	windows.GENERIC_WRITE | windows.GENERIC_ALL

// pathTrusted reports why an existing file or folder must not be run or
// read as SYSTEM: a junction or link, an owner other than SYSTEM or
// Administrators, or a permission that lets anyone else change it. A
// plain (unelevated) run, such as a test, skips the owner and permission
// checks.
func pathTrusted(path string) error { return pathTrustedBut(path, nil) }

// pathTrustedBut is pathTrusted with accounts that may change it too.
func pathTrustedBut(path string, also []*windows.SID) error {
	return pathTrustedFor(path, also, changeRights)
}

// pathTrustedFor is pathTrustedBut for some rights only.
func pathTrustedFor(path string, also []*windows.SID, rights uint32) error {
	fi, err := os.Lstat(path) // #nosec G703 -- fixed tool paths under ProgramData
	if err != nil {
		return err
	}
	if isLink(fi) {
		return fmt.Errorf("%s is a link or junction", path)
	}
	if !privileged() {
		return nil
	}
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	if !adminSID(owner) {
		return fmt.Errorf("%s is not owned by SYSTEM or Administrators", path)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	if dacl == nil {
		return fmt.Errorf("%s has no permissions set (everyone may change it)", path)
	}
	for i := uint16(0); i < dacl.AceCount; i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(i), &ace); err != nil {
			return err
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) // #nosec G103 -- the SID follows the ACE header
		if aceLetsChange(ace.Header.AceType, ace.Header.AceFlags, uint32(ace.Mask)&rights, sid) && (ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || !slices.ContainsFunc(also, sid.Equals)) {
			if t := ace.Header.AceType; t == aceAllowedObject || t == aceAllowedCallbackObject {
				return fmt.Errorf("%s has permissions of an unusual kind", path)
			}
			if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
				return fmt.Errorf("what is inside %s may be changed by %s", path, sidName(sid))
			}
			return fmt.Errorf("%s may be changed by %s", path, sidName(sid))
		}
	}
	return nil
}

// aceLetsChange reports a permission entry that lets someone other than
// SYSTEM, Administrators or TrustedInstaller change the file or folder, or
// (inherit-only) what is created inside the folder. Deny entries only take
// rights away. CREATOR OWNER in an inherit-only entry only gives the
// creator of a new file rights on it, and creating one needs a right on
// the folder itself, which is checked on its own.
func aceLetsChange(aceType, flags byte, mask uint32, sid *windows.SID) bool {
	switch aceType {
	case windows.ACCESS_ALLOWED_ACE_TYPE, aceAllowedCallback:
	case aceAllowedObject, aceAllowedCallbackObject:
		return mask&changeRights != 0 // its SID is elsewhere: not read
	default:
		return false
	}
	if mask&changeRights == 0 || adminSID(sid) {
		return false
	}
	if flags&windows.INHERIT_ONLY_ACE != 0 && sid.IsWellKnown(windows.WinCreatorOwnerSid) {
		return false
	}
	return true
}

// The other kinds of entries that give rights: with a condition, and for
// objects (only administrators can set them on files).
const (
	aceAllowedObject         = 5
	aceAllowedCallback       = 9
	aceAllowedCallbackObject = 11
)

// adminSID: SYSTEM, Administrators or TrustedInstaller.
func adminSID(s *windows.SID) bool {
	if s.IsWellKnown(windows.WinLocalSystemSid) || s.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return true
	}
	return s.String() == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464" // NT SERVICE\TrustedInstaller
}

func sidName(s *windows.SID) string {
	if acc, dom, _, err := s.LookupAccount(""); err == nil {
		if dom != "" {
			return dom + `\` + acc
		}
		return acc
	}
	return s.String()
}
