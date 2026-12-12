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
// while the agent runs as SYSTEM. Every step goes through an os.Root: it
// walks the path one folder at a time and refuses junctions and links on
// the way. A user can thus not redirect the agent by turning one of their
// own folders into a junction (for example to \RPC Control, where an
// object-manager link can point at any file). The root starts at the
// drive, or at the deepest folder on the way that is a junction or mount
// point made by SYSTEM or Administrators (a volume mounted in a folder,
// C:\ClusterStorage\Volume1): those a user cannot make. A path through a
// junction a user made cannot be changed from the console; its real path
// can.

var errThroughLink = errors.New("the path goes through a junction or link; use the folder it points to")

// reparseTrusted reports whether the junction or mount point itself (not
// what it points to) belongs to SYSTEM or Administrators. A variable for
// tests (a test cannot make an administrator's junction).
var reparseTrusted = func(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	h, err := windows.CreateFile(p, windows.READ_CONTROL, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return false
	}
	owner, _, err := sd.Owner()
	return err == nil && (owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid))
}

// rootFor returns where the os.Root for p starts: the drive, or the
// deepest trusted junction or mount point among p's parent folders.
func rootFor(p string) (string, error) {
	if len(p) <= 3 || p[1] != ':' || p[2] != '\\' {
		return "", errors.New("not a path on a drive")
	}
	base := p[:3]
	cur := base
	for _, part := range strings.Split(filepath.Dir(p)[3:], `\`) {
		if part == "" {
			continue
		}
		cur = filepath.Join(cur, part)
		attrs, err := windows.GetFileAttributes(windows.StringToUTF16Ptr(cur))
		if err != nil {
			break // not there (yet): the root reports it
		}
		if attrs&windows.FILE_ATTRIBUTE_REPARSE_POINT == 0 {
			continue
		}
		if !reparseTrusted(cur) {
			break // a user's junction: the root refuses it
		}
		base = cur
	}
	return base, nil
}

// inVolume opens the root for p and returns p relative to it.
func inVolume(p string) (*os.Root, string, error) {
	base, err := rootFor(p)
	if err != nil {
		return nil, "", err
	}
	r, err := os.OpenRoot(base)
	if err != nil {
		return nil, "", rootErr(err)
	}
	return r, strings.TrimPrefix(p[len(base):], `\`), nil
}

// inSameRoot opens the root for a and returns a and b relative to it; b
// must lie under the same root (a rename within one volume).
func inSameRoot(a, b string) (*os.Root, string, string, error) {
	base, err := rootFor(a)
	if err != nil {
		return nil, "", "", err
	}
	if len(b) <= len(base) || !strings.EqualFold(b[:len(base)], base) || (len(base) > 3 && b[len(base)] != '\\') {
		return nil, "", "", errors.New("not on the same drive")
	}
	r, err := os.OpenRoot(base)
	if err != nil {
		return nil, "", "", rootErr(err)
	}
	return r, strings.TrimPrefix(a[len(base):], `\`), strings.TrimPrefix(b[len(base):], `\`), nil
}

// makeDir creates a folder for the file manager (not through a link).
func makeDir(p string) error {
	r, rel, err := inVolume(p)
	if err != nil {
		return err
	}
	defer r.Close()
	return rootErr(r.Mkdir(rel, 0o755))
}

// renamePath renames a file or folder for the file manager (not through a
// link; a link as the last element is renamed itself).
func renamePath(from, to string) error {
	r, a, b, err := inSameRoot(from, to)
	if err != nil {
		return err
	}
	defer r.Close()
	return rootErr(r.Rename(a, b))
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
func finishPart(part, p string) error { return renamePath(part, p) }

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
