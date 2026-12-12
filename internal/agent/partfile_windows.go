//go:build windows

package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/windows"
)

// Uploads and deletes in the file manager work in folders a user may own,
// while the agent runs as SYSTEM. Every step goes through an os.Root opened
// at the drive's root: it walks the path one folder at a time and refuses
// junctions and links on the way. A user can thus not redirect the agent by
// turning one of their own folders into a junction (for example to
// \RPC Control, where an object-manager link can point at any file). The
// price: a path that goes through a junction (a profile folder moved with a
// junction, say) cannot be uploaded to or deleted from; its real path can.

var errThroughLink = errors.New("the path goes through a junction or link; use the folder it points to")

// inVolume opens the drive's root of p and returns p relative to it.
func inVolume(p string) (*os.Root, string, error) {
	if len(p) <= 3 || p[1] != ':' || p[2] != '\\' {
		return nil, "", errors.New("not a path on a drive")
	}
	r, err := os.OpenRoot(p[:3])
	if err != nil {
		return nil, "", err
	}
	return r, p[3:], nil
}

// rootErr names the refusal of a junction or link on the way.
func rootErr(err error) error {
	if err != nil && (errors.Is(err, syscall.ELOOP) || strings.Contains(err.Error(), "path escapes from parent")) {
		return errThroughLink
	}
	return err
}

// createPart makes the upload's part file anew: an old one (or a link a
// user put there) is removed, and the new file is created exclusively.
func createPart(part string) (*os.File, error) {
	r, rel, err := inVolume(part)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	if fi, err := r.Lstat(rel); err == nil && !fi.IsDir() {
		_ = r.Remove(rel) // removes a link itself, not what it points to
	}
	f, err := r.OpenFile(rel, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return nil, rootErr(err)
	}
	if err := checkPart(r, rel, f); err != nil {
		_ = f.Close()
		_ = r.Remove(rel)
		return nil, err
	}
	return f, nil
}

// openPart reopens the part file for the next chunk, only if it is still
// the agent's own: a regular file, not a link, owned by SYSTEM or
// Administrators when the agent is privileged.
func openPart(part string) (*os.File, error) {
	r, rel, err := inVolume(part)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	if li, err := r.Lstat(rel); err != nil || isLink(li) {
		return nil, errPartSwapped // never opened through a link
	}
	f, err := r.OpenFile(rel, os.O_WRONLY, 0)
	if err != nil {
		return nil, rootErr(err)
	}
	if err := checkPart(r, rel, f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

var errPartSwapped = errors.New("the partial upload was changed on the computer; upload again")

func checkPart(r *os.Root, rel string, f *os.File) error {
	li, err := r.Lstat(rel)
	if err != nil || isLink(li) || !li.Mode().IsRegular() {
		return errPartSwapped
	}
	if fi, err := f.Stat(); err != nil || !os.SameFile(li, fi) {
		return errPartSwapped
	}
	if privileged() {
		// The owner of the open file itself, not of whatever the name
		// points to by now.
		sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
		if err != nil {
			return errPartSwapped
		}
		owner, _, err := sd.Owner()
		if err != nil || !(owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid)) {
			return errPartSwapped
		}
	}
	return nil
}

// openRead opens a file for a download.
func openRead(p string) (*os.File, error) {
	return os.Open(p) // #nosec G304 -- the file manager reads files chosen by the technician
}

// finishPart moves the complete upload to its name.
func finishPart(part, p string) error {
	if !strings.EqualFold(filepath.VolumeName(part), filepath.VolumeName(p)) {
		return errors.New("not on the same drive")
	}
	r, rel, err := inVolume(part)
	if err != nil {
		return err
	}
	defer r.Close()
	return rootErr(r.Rename(rel, p[3:]))
}

// dropPart removes the part file (not what a link there points to).
func dropPart(part string) {
	if r, rel, err := inVolume(part); err == nil {
		_ = r.Remove(rel)
		_ = r.Close()
	}
}

// removePath deletes a file or folder for the file manager; a link is
// removed itself, never what it points to.
func removePath(p string, recursive bool) error {
	r, rel, err := inVolume(p)
	if err != nil {
		return err
	}
	defer r.Close()
	st, err := r.Lstat(rel)
	if err != nil {
		return rootErr(err)
	}
	if st.IsDir() && recursive {
		return rootErr(r.RemoveAll(rel))
	}
	return rootErr(r.Remove(rel))
}
