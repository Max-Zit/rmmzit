//go:build !windows

package agent

import (
	"errors"
	"os"
	"syscall"
)

// createPart makes the upload's part file anew: an old one (or a link a
// user put there) is removed, and the new file is created exclusively,
// never through a link.
func createPart(part string) (*os.File, error) {
	if fi, err := os.Lstat(part); err == nil && !fi.IsDir() {
		_ = os.Remove(part) // removes a link itself, not what it points to
	}
	return os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600) // #nosec G304 -- upload target chosen by the technician
}

// openPart reopens the part file for the next chunk, only if it is still
// the agent's own: a regular file (not a link), with one name, owned by
// the agent's user (root). Anything else means someone swapped it.
func openPart(part string) (*os.File, error) {
	f, err := os.OpenFile(part, os.O_WRONLY|syscall.O_NOFOLLOW, 0) // #nosec G304 -- upload target chosen by the technician
	if err != nil {
		return nil, err
	}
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

// finishPart moves the complete upload to its name.
func finishPart(part, p string) error { return os.Rename(part, p) }

// dropPart removes the part file (a link itself, not what it points to).
func dropPart(part string) { _ = os.Remove(part) }

// removePath deletes a file or folder for the file manager; a link is
// removed itself, never what it points to.
func removePath(p string, recursive bool) error {
	st, err := os.Lstat(p)
	if err != nil {
		return err
	}
	if st.IsDir() && recursive {
		return os.RemoveAll(p)
	}
	return os.Remove(p)
}

func makeDir(p string) error { return os.Mkdir(p, 0o755) } // #nosec G301 -- normal folder permissions on the managed machine

func renamePath(from, to string) error { return os.Rename(from, to) }
