//go:build !windows

package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

// The file manager's write operations run as root in folders a user may
// own. A path is therefore walked from "/" one folder at a time with open
// folder handles, never by name: a user who turns one of their folders
// into a link between the technician's listing and the action cannot
// redirect a delete, rename, new folder or upload (for example into
// /etc). A link on the way is followed only when no user can have made or
// changed it (system links such as /bin -> usr/bin or /var/run -> /run);
// any other link is refused. The last element is never followed.

var errUserLink = errors.New("a link on the way to this path was made by a user; open the real folder instead")

// maxLinkHops limits links followed while walking one path (as the kernel
// does), so a loop of links ends.
const maxLinkHops = 40

const dirFlags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_NOFOLLOW | unix.O_CLOEXEC

// linkTrusted reports whether a link met on the way may be followed: the
// link belongs to root and so does the folder that holds it, which nobody
// else may write to (then no user can have placed or replaced the link).
// path is the link's path as walked. A variable for tests (a test does
// not run as root).
var linkTrusted = func(path string, link, dir *unix.Stat_t) bool {
	return link.Uid == 0 && dir.Uid == 0 && uint32(dir.Mode)&0o022 == 0
}

// openDir opens the folder p, walking from "/" without following links a
// user could have made. The caller closes the returned handle.
func openDir(p string) (int, error) {
	fd, err := unix.Open("/", dirFlags, 0)
	if err != nil {
		return -1, &os.PathError{Op: "open", Path: "/", Err: err}
	}
	cur := "/" // the folder fd stands for, as walked
	todo := splitPath(p)
	hops := 0
	for len(todo) > 0 {
		name := todo[0]
		todo = todo[1:]
		if name == "." {
			continue
		}
		nfd, err := unix.Openat(fd, name, dirFlags, 0)
		if err == nil {
			_ = unix.Close(fd)
			fd = nfd
			if name == ".." {
				cur = filepath.Dir(cur)
			} else {
				cur = filepath.Join(cur, name)
			}
			continue
		}
		// A link gives ELOOP (or ENOTDIR on Linux with O_DIRECTORY).
		var lst unix.Stat_t
		if (err != unix.ELOOP && err != unix.ENOTDIR) ||
			unix.Fstatat(fd, name, &lst, unix.AT_SYMLINK_NOFOLLOW) != nil || lst.Mode&unix.S_IFMT != unix.S_IFLNK {
			_ = unix.Close(fd)
			return -1, &os.PathError{Op: "open", Path: filepath.Join(cur, name), Err: err}
		}
		var dst unix.Stat_t
		if err := unix.Fstat(fd, &dst); err != nil || !linkTrusted(filepath.Join(cur, name), &lst, &dst) {
			_ = unix.Close(fd)
			return -1, errUserLink
		}
		if hops++; hops > maxLinkHops {
			_ = unix.Close(fd)
			return -1, &os.PathError{Op: "open", Path: p, Err: unix.ELOOP}
		}
		target, err := readLinkAt(fd, name)
		if err != nil {
			_ = unix.Close(fd)
			return -1, &os.PathError{Op: "readlink", Path: filepath.Join(cur, name), Err: err}
		}
		if strings.HasPrefix(target, "/") {
			// An absolute target starts again at "/".
			rfd, err := unix.Open("/", dirFlags, 0)
			if err != nil {
				_ = unix.Close(fd)
				return -1, &os.PathError{Op: "open", Path: "/", Err: err}
			}
			_ = unix.Close(fd)
			fd, cur = rfd, "/"
		}
		todo = append(splitPath(target), todo...)
	}
	return fd, nil
}

// splitPath returns the elements of a path, without empty ones.
func splitPath(p string) []string {
	var out []string
	for _, s := range strings.Split(p, "/") {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func readLinkAt(fd int, name string) (string, error) {
	buf := make([]byte, 256)
	for {
		n, err := unix.Readlinkat(fd, name, buf)
		if err != nil {
			return "", err
		}
		if n < len(buf) {
			return string(buf[:n]), nil
		}
		if len(buf) >= 1<<16 {
			return "", unix.ENAMETOOLONG
		}
		buf = make([]byte, len(buf)*2)
	}
}

// openParent opens the folder that holds p (walked safely) and returns it
// with p's last element, which is never followed.
func openParent(p string) (int, string, error) {
	dir, name := filepath.Split(filepath.Clean(p))
	if name == "" || name == "." || name == ".." {
		return -1, "", &os.PathError{Op: "open", Path: p, Err: unix.EINVAL}
	}
	fd, err := openDir(dir)
	if err != nil {
		return -1, "", err
	}
	return fd, name, nil
}

// removeAllAt deletes name in the folder dirfd with everything inside it.
// Sub-folders are opened relative to their parent and never through a
// link; a link inside is removed itself, not what it points to.
func removeAllAt(dirfd int, name string) error {
	var st unix.Stat_t
	if err := unix.Fstatat(dirfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return unix.Unlinkat(dirfd, name, 0)
	}
	fd, err := unix.Openat(dirfd, name, dirFlags, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name) // #nosec G115 -- a valid file descriptor
	names, err := f.Readdirnames(-1)
	for _, n := range names {
		if e := removeAllAt(fd, n); e != nil && !errors.Is(e, unix.ENOENT) && err == nil {
			err = e
		}
	}
	_ = f.Close()
	if e := unix.Unlinkat(dirfd, name, unix.AT_REMOVEDIR); e != nil && !errors.Is(e, unix.ENOENT) && err == nil {
		err = e
	}
	return err
}
