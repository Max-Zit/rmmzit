//go:build linux

package agent

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// The cookie file of an X server run by a user is named by that user (the
// command line of the server). The helper runs as root, so the agent reads
// the file itself, only when it is what it should be, and gives the helper
// a copy that nobody else can change.

const maxXauthority = 64 << 10

// copyXauthority copies the cookie file of server x into dir and returns
// the copy and what removes it.
func copyXauthority(dir string, x xServer) (string, func(), error) {
	b, err := readXauthority(x.auth, x.uid)
	if err != nil {
		return "", nil, fmt.Errorf("the cookie file of the X server cannot be used: %w", err)
	}
	f, err := os.CreateTemp(dir, "xauth-*") // 0600
	if err != nil {
		return "", nil, err
	}
	remove := func() { _ = os.Remove(f.Name()) }
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		remove()
		return "", nil, err
	}
	return f.Name(), remove, nil
}

// sweepXauthority removes copies that an agent left that was stopped with
// its helper.
func sweepXauthority(dir string) {
	old, _ := filepath.Glob(filepath.Join(dir, "xauth-*"))
	for _, f := range old {
		_ = os.Remove(f)
	}
}

// readXauthority reads the file: a regular one of sensible size, and for the
// server of a user one that belongs to this user or that everybody may read
// (so not a file only root may read that the name leads to).
func readXauthority(path string, uid int) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("not a full path")
	}
	// O_NONBLOCK: a pipe must not hold up the agent.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0) // #nosec G304 -- checked right below, on the open file (also behind a link)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxXauthority {
		return nil, errors.New("not a regular file of sensible size")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); uid != 0 && (!ok || int(st.Uid) != uid && fi.Mode().Perm()&0o004 == 0) {
		return nil, errors.New("it does not belong to the user of the X server")
	}
	return io.ReadAll(io.LimitReader(f, maxXauthority))
}
