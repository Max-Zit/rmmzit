//go:build windows

package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/max-zit/rmmzit/internal/proto"
)

// fillPerms adds the attributes (R, H, S) and the owner (DOMAIN\name) to
// an entry. Links are not opened: their target may be a network share
// that does not answer.
func fillPerms(e *proto.FSEntry, dir *os.File, full string, fi os.FileInfo, c *nameCache) {
	a, ok := fi.Sys().(*syscall.Win32FileAttributeData)
	if !ok {
		return
	}
	for _, x := range []struct {
		bit    uint32
		letter string
	}{{windows.FILE_ATTRIBUTE_READONLY, "R"}, {windows.FILE_ATTRIBUTE_HIDDEN, "H"}, {windows.FILE_ATTRIBUTE_SYSTEM, "S"}} {
		if a.FileAttributes&x.bit != 0 {
			e.Attrs += x.letter
		}
	}
	if a.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return
	}
	owner, err := ownerOf(dir, filepath.Base(full))
	if err != nil || owner == nil || !owner.IsValid() {
		return
	}
	sid := owner.String()
	e.Owner = c.get(sid, func() (string, error) {
		s, err := windows.StringToSid(sid)
		if err != nil {
			return "", err
		}
		name, domain, _, err := s.LookupAccount("")
		if err != nil {
			return "", err
		}
		if domain == "" {
			return name, nil
		}
		return domain + `\` + name, nil
	})
	if e.Owner == "" {
		e.Owner = sid // an account that no longer exists
	}
}

// Windows agents set no mode or owner (checkPermArgs refuses them).
func planPerms(mode, owner string) (permPlan, error) {
	if mode != "" || owner != "" {
		return noPlan, errPermsUnix
	}
	return noPlan, nil
}

// applyUpload gives the finished upload the access rights of the file it
// replaces: the folder it is made in may let everybody read, the file with a
// password or a key did not. It works on the open part file, so the file
// never has its name with other rights. The owner is the agent's account.
func applyUpload(f *os.File, target string, _ permPlan) error {
	r, rel, err := inVolume(target)
	if err != nil {
		return err
	}
	defer r.Close()
	if li, err := r.Lstat(rel); errors.Is(err, os.ErrNotExist) {
		return nil // a new file: the rights of its folder
	} else if err != nil {
		return rootErr(err)
	} else if !li.Mode().IsRegular() {
		return nil // a link there is replaced itself
	}
	old, err := r.Open(rel)
	if err != nil {
		return rootErr(err)
	}
	defer old.Close()
	sd, err := windows.GetSecurityInfo(windows.Handle(old.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("cannot read the access rights of the file to replace: %w", err)
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return nil // none at all means everybody: the rights of the folder are stricter
	}
	h, err := reopenForRights(f)
	if err != nil {
		return fmt.Errorf("cannot set the access rights of the file: %w", err)
	}
	defer windows.CloseHandle(h) //nolint:errcheck
	// What the folder gives is worked out anew unless the file was cut off
	// from it.
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION | windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		info = windows.DACL_SECURITY_INFORMATION | windows.PROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("cannot set the access rights of the file: %w", err)
	}
	return nil
}

var procReOpenFile = windows.NewLazySystemDLL("kernel32.dll").NewProc("ReOpenFile")

// reopenForRights opens the same file (not its name) with the right to
// change who may use it.
func reopenForRights(f *os.File) (windows.Handle, error) {
	h, _, err := procReOpenFile.Call(f.Fd(), windows.READ_CONTROL|windows.WRITE_DAC, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, 0)
	if windows.Handle(h) == windows.InvalidHandle {
		return 0, err
	}
	return windows.Handle(h), nil
}

func chmodPath(string, permPlan) error { return errPermsUnix }
