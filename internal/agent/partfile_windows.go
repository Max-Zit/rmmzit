//go:build windows

package agent

import (
	"errors"
	"os"
)

// createPart makes the upload's part file anew: an old one (or a link a
// user put there) is removed, and the new file is created exclusively.
func createPart(part string) (*os.File, error) {
	if fi, err := os.Lstat(part); err == nil && !fi.IsDir() {
		_ = os.Remove(part) // removes a link itself, not what it points to
	}
	f, err := os.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- upload target chosen by the technician
	if err != nil {
		return nil, err
	}
	if err := checkPart(part, f); err != nil {
		_ = f.Close()
		_ = os.Remove(part)
		return nil, err
	}
	return f, nil
}

// openPart reopens the part file for the next chunk, only if it is still
// the agent's own: a regular file, not a link, owned by SYSTEM or
// Administrators when the agent is privileged.
func openPart(part string) (*os.File, error) {
	f, err := os.OpenFile(part, os.O_WRONLY, 0) // #nosec G304 -- upload target chosen by the technician
	if err != nil {
		return nil, err
	}
	if err := checkPart(part, f); err != nil {
		_ = f.Close()
		return nil, err
	}
	return f, nil
}

func checkPart(part string, f *os.File) error {
	errSwapped := errors.New("the partial upload was changed on the computer; upload again")
	li, err := os.Lstat(part)
	if err != nil || isLink(li) || !li.Mode().IsRegular() {
		return errSwapped
	}
	if fi, err := f.Stat(); err != nil || !os.SameFile(li, fi) {
		return errSwapped
	}
	if privileged() {
		if ok, err := trustedOwner(part); err != nil || !ok {
			return errSwapped
		}
	}
	return nil
}
