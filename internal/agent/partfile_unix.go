//go:build !windows

package agent

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// The write operations below act on the folder that holds the path, opened
// by openParent (safepath_unix.go): no link a user made on the way is
// followed, and the last element never is.

// createPart makes the upload's part file anew: an old one (or a link a
// user put there) is removed, and the new file is created exclusively,
// never through a link.
func createPart(part string) (*os.File, error) {
	dfd, name, err := openParent(part)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dfd)
	var st unix.Stat_t
	if unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT != unix.S_IFDIR {
		_ = unix.Unlinkat(dfd, name, 0) // removes a link itself, not what it points to
	}
	fd, err := unix.Openat(dfd, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: part, Err: err}
	}
	return os.NewFile(uintptr(fd), part), nil // #nosec G115 -- a valid file descriptor
}

// openPart reopens the part file for the next chunk, only if it is still
// the agent's own: a regular file (not a link), with one name, owned by
// the agent's user (root). Anything else means someone swapped it.
// O_NONBLOCK keeps a named pipe put there from blocking the open.
func openPart(part string) (*os.File, error) {
	dfd, name, err := openParent(part)
	if err != nil {
		return nil, err
	}
	defer unix.Close(dfd)
	fd, err := unix.Openat(dfd, name, unix.O_WRONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: part, Err: err}
	}
	f := os.NewFile(uintptr(fd), part) // #nosec G115 -- a valid file descriptor
	st, err := f.Stat()
	if err == nil {
		s, ok := st.Sys().(*syscall.Stat_t)
		if !st.Mode().IsRegular() || !ok || s.Nlink != 1 || int(s.Uid) != os.Geteuid() {
			err = errors.New("the partial upload was changed on the computer; upload again")
		}
	}
	if err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

// openRead opens a file for a download without blocking: opening a FIFO
// (named pipe) would otherwise wait for a writer forever. Reads of regular
// files are not affected by O_NONBLOCK; anything else is refused after
// the open.
func openRead(p string) (*os.File, error) {
	return os.OpenFile(p, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- the file manager reads files chosen by the technician
}

// openWhere opens a folder for reading and returns its path; statLocal and
// lstatLocal are os.Stat and os.Lstat (Windows has more to look at).
func openWhere(p string) (*os.File, string, error) {
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_DIRECTORY, 0) // #nosec G304 -- the file manager lists folders chosen by the technician
	return f, p, err
}

func statLocal(p string) (os.FileInfo, error) { return os.Stat(p) }

func lstatLocal(p string) (os.FileInfo, error) { return os.Lstat(p) }

// finishPart moves the complete upload to its name.
func finishPart(part, p string) error { return renamePath(part, p) }

// dropPart removes the part file (a link itself, not what it points to).
func dropPart(part string) {
	if dfd, name, err := openParent(part); err == nil {
		_ = unix.Unlinkat(dfd, name, 0)
		_ = unix.Close(dfd)
	}
}

// removePath deletes a file or folder for the file manager; a link is
// removed itself, never what it points to.
func removePath(p string, recursive bool) error {
	dfd, name, err := openParent(p)
	if err != nil {
		return err
	}
	defer unix.Close(dfd)
	var st unix.Stat_t
	if err := unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return &os.PathError{Op: "remove", Path: p, Err: err}
	}
	switch {
	case st.Mode&unix.S_IFMT != unix.S_IFDIR:
		err = unix.Unlinkat(dfd, name, 0)
	case recursive:
		err = removeAllAt(dfd, name)
	default:
		err = unix.Unlinkat(dfd, name, unix.AT_REMOVEDIR)
	}
	if err != nil {
		return &os.PathError{Op: "remove", Path: p, Err: err}
	}
	return nil
}

// makeDir creates a folder for the file manager (not through a link).
func makeDir(p string) error {
	dfd, name, err := openParent(p)
	if err != nil {
		return err
	}
	defer unix.Close(dfd)
	if err := unix.Mkdirat(dfd, name, 0o755); err != nil { // #nosec G301 -- normal folder permissions on the managed machine
		return &os.PathError{Op: "mkdir", Path: p, Err: err}
	}
	return nil
}

// renamePath renames a file or folder for the file manager (both parent
// folders walked safely; a link as the last element is renamed itself).
func renamePath(from, to string) error {
	ofd, oname, err := openParent(from)
	if err != nil {
		return err
	}
	defer unix.Close(ofd)
	nfd, nname, err := openParent(to)
	if err != nil {
		return err
	}
	defer unix.Close(nfd)
	if err := unix.Renameat(ofd, oname, nfd, nname); err != nil {
		return &os.LinkError{Op: "rename", Old: from, New: to, Err: err}
	}
	return nil
}
