//go:build windows

package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/max-zit/rmmzit/internal/rd"
)

// Looking at files (listing, download, the folders among copied files) may
// go through a junction or link a user made, as long as it leads to a
// folder on a local drive. It must not lead SYSTEM anywhere else: a link
// can point to a network share, and SYSTEM would sign in there with the
// computer's account. The path is therefore walked one folder at a time;
// at a link its target is read and checked, and the walk starts again
// there. What is opened in the end is opened through an os.Root, which
// refuses a junction put on the way in between.

func init() { rd.LstatLocal = lstatLocal }

// maxLinks is how many links one path may go through.
const maxLinks = 32

var errLinkAway = errors.New("the path goes through a junction or link that does not lead to a folder on a local drive")

// openLocal opens the root for p with the links on the way (last: also the
// last element) replaced by what they point to. rel is the path below the
// root, real the whole path.
func openLocal(p string, last bool) (r *os.Root, rel, real string, err error) {
	for range maxLinks {
		if len(p) == 3 && p[1] == ':' && p[2] == '\\' { // the drive itself
			r, err := os.OpenRoot(p)
			return r, ".", p, err
		}
		// An administrator's link counts as part of the drive also when it is
		// the last element: a disk mounted in a folder instead of a letter.
		look := p
		if last {
			look += `\x`
		}
		base, err := rootFor(look)
		if err != nil {
			return nil, "", "", err
		}
		// Links of Windows itself such as "C:\Documents and Settings" cannot be
		// opened, only what they lead to.
		if len(base) > 3 {
			if t, err := os.Readlink(base); err == nil {
				if t, err = cleanPath(t); err == nil && !strings.EqualFold(t, base) {
					p = filepath.Join(t, p[len(base):])
					continue
				}
			}
		}
		r, err := os.OpenRoot(base)
		if err != nil {
			return nil, "", "", rootErr(err)
		}
		rel := strings.TrimPrefix(p[len(base):], `\`)
		if rel == "" {
			return r, ".", p, nil
		}
		next, err := nextLink(r, base, rel, last)
		if err == nil && next == "" {
			return r, rel, p, nil
		}
		_ = r.Close()
		if err != nil {
			return nil, "", "", err
		}
		if !strings.EqualFold(next[:1], p[:1]) && windows.GetDriveType(windows.StringToUTF16Ptr(next[:3])) == windows.DRIVE_REMOTE {
			return nil, "", "", errLinkAway
		}
		p = next
	}
	return nil, "", "", errLinkAway
}

// nextLink looks for the first link in rel and returns the path with it
// replaced ("": there is none).
func nextLink(r *os.Root, base, rel string, last bool) (string, error) {
	parts := strings.Split(rel, `\`)
	n := len(parts)
	if !last {
		n--
	}
	for i := 1; i <= n; i++ {
		at := strings.Join(parts[:i], `\`)
		fi, err := r.Lstat(at)
		if err != nil {
			return "", rootErr(err)
		}
		if fi.IsDir() || !isLink(fi) && fi.Mode()&os.ModeSymlink == 0 {
			continue
		}
		target, err := r.Readlink(at)
		if err != nil {
			continue // another kind of reparse point (a file kept online)
		}
		switch {
		case strings.HasPrefix(target, `\\`):
			return "", errLinkAway
		case strings.HasPrefix(target, `\`):
			target = base[:2] + target
		case len(target) < 2 || target[1] != ':':
			target = filepath.Join(filepath.Dir(filepath.Join(base, at)), target)
		}
		// Not a share, a device or an object of the system.
		if target, err = cleanPath(target); err != nil {
			return "", errLinkAway
		}
		return filepath.Join(append([]string{target}, parts[i:]...)...), nil
	}
	return "", nil
}

// openRead opens a file for a download.
func openRead(p string) (*os.File, error) {
	f, _, err := openWhere(p)
	return f, err
}

// openWhere opens a file or folder for reading and returns its real path.
func openWhere(p string) (*os.File, string, error) {
	r, rel, real, err := openLocal(p, true)
	if err != nil {
		return nil, "", err
	}
	defer r.Close()
	f, err := r.Open(rel)
	return f, real, rootErr(err)
}

// statLocal is os.Stat, lstatLocal os.Lstat, for a path of the file manager.
func statLocal(p string) (os.FileInfo, error) {
	r, rel, _, err := openLocal(p, true)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	fi, err := r.Lstat(rel) // nothing left to follow
	return fi, rootErr(err)
}

func lstatLocal(p string) (os.FileInfo, error) {
	r, rel, _, err := openLocal(p, false)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	fi, err := r.Lstat(rel)
	return fi, rootErr(err)
}

// ownerOf reads the owner of an entry of the open folder dir. Opened by its
// name below the folder: the path of the folder may lead elsewhere by now.
func ownerOf(dir *os.File, name string) (*windows.SID, error) {
	n, err := windows.NewNTUnicodeString(name)
	if err != nil {
		return nil, err
	}
	oa := &windows.OBJECT_ATTRIBUTES{RootDirectory: windows.Handle(dir.Fd()), ObjectName: n}
	oa.Length = uint32(unsafe.Sizeof(*oa)) // #nosec G103 -- the size of a Win32 structure
	var h windows.Handle
	if err := windows.NtCreateFile(&h, windows.READ_CONTROL, oa, &windows.IO_STATUS_BLOCK{}, nil, 0,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, windows.FILE_OPEN,
		windows.FILE_OPEN_REPARSE_POINT|windows.FILE_OPEN_FOR_BACKUP_INTENT, 0, 0); err != nil {
		return nil, err
	}
	defer windows.CloseHandle(h)
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return nil, err
	}
	owner, _, err := sd.Owner()
	return owner, err
}
