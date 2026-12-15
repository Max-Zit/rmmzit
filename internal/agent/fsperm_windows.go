//go:build windows

package agent

import (
	"os"
	"syscall"

	"golang.org/x/sys/windows"

	"github.com/max-zit/rmmzit/internal/proto"
)

// fillPerms adds the attributes (R, H, S) and the owner (DOMAIN\name) to
// an entry. Links are not opened: their target may be a network share
// that does not answer.
func fillPerms(e *proto.FSEntry, full string, fi os.FileInfo, c *nameCache) {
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
	sd, err := windows.GetNamedSecurityInfo(full, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return
	}
	owner, _, err := sd.Owner()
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

func applyUpload(*os.File, string, permPlan) error { return nil }

func chmodPath(string, permPlan) error { return errPermsUnix }
