//go:build windows

package agent

import (
	"errors"
	"fmt"
	"os"
	"time"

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

// trustDir prepares dir for the agent's secrets: a folder another user
// created (or a junction) is moved aside, so nothing in it is ever read,
// and a new one is made in its place.
func trustDir(dir string) error {
	if dirTrusted(dir) {
		return nil
	}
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
