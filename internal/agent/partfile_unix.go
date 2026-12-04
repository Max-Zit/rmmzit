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
