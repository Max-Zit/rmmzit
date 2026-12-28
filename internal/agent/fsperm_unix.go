//go:build !windows

package agent

import (
	"errors"
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"github.com/max-zit/rmmzit/internal/proto"
)

// fillPerms adds mode, owner, group and a link's target to an entry.
func fillPerms(e *proto.FSEntry, _ *os.File, full string, fi os.FileInfo, c *nameCache) {
	e.Mode = modeString(fi.Mode())
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		uid := strconv.FormatUint(uint64(st.Uid), 10)
		gid := strconv.FormatUint(uint64(st.Gid), 10)
		e.Owner = c.get("u"+uid, func() (string, error) {
			u, err := user.LookupId(uid)
			if err != nil {
				return "", err
			}
			return u.Username, nil
		})
		if e.Owner == "" {
			e.Owner = uid
		}
		e.Group = c.get("g"+gid, func() (string, error) {
			g, err := user.LookupGroupId(gid)
			if err != nil {
				return "", err
			}
			return g.Name, nil
		})
		if e.Group == "" {
			e.Group = gid
		}
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		if t, err := os.Readlink(full); err == nil {
			e.Target = cutTarget(t)
		}
	}
}

// planPerms resolves a checked mode and owner; an unknown user or group
// is an error before any data is written.
func planPerms(mode, owner string) (permPlan, error) {
	plan := noPlan
	if mode != "" {
		m, err := proto.ParseFSMode(mode)
		if err != nil {
			return plan, err
		}
		if m > 0o777 { // ParseFSMode already refuses this; the check keeps the conversion bounded
			return plan, errors.New("invalid file mode")
		}
		plan.mode = int(m)
	}
	if owner == "" {
		return plan, nil
	}
	u, g, err := proto.SplitFSOwner(owner)
	if err != nil {
		return plan, err
	}
	if u != "" {
		if plan.uid, err = resolveID(u, func(n string) (string, error) {
			x, err := user.Lookup(n)
			if err != nil {
				return "", err
			}
			return x.Uid, nil
		}); err != nil {
			return plan, fmt.Errorf("unknown user %q", u)
		}
	}
	if g != "" {
		if plan.gid, err = resolveID(g, func(n string) (string, error) {
			x, err := user.LookupGroup(n)
			if err != nil {
				return "", err
			}
			return x.Gid, nil
		}); err != nil {
			return plan, fmt.Errorf("unknown group %q", g)
		}
	}
	return plan, nil
}

// resolveID takes a number as it is and looks a name up.
func resolveID(s string, lookup func(string) (string, error)) (int, error) {
	if s[0] >= '0' && s[0] <= '9' {
		n, err := strconv.ParseUint(s, 10, 31) // 31 bits: always fits a non-negative int (also on 32-bit builds)
		return int(n), err
	}
	id, err := lookup(s)
	if err != nil {
		return 0, err
	}
	n, err := strconv.ParseUint(id, 10, 31)
	return int(n), err
}

// applyUpload sets mode and owner of the finished upload on its open part
// file, before it gets its name. What is not given is taken from the file
// it replaces (a regular file, not a link; read through the safely walked
// folder like the other write operations); a new file stays 0600 root.
func applyUpload(f *os.File, target string, plan permPlan) error {
	if dfd, name, err := openParent(target); err == nil {
		var st unix.Stat_t
		if unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && st.Mode&unix.S_IFMT == unix.S_IFREG {
			if plan.mode < 0 {
				plan.mode = int(st.Mode & 0o777)
			}
			if plan.uid < 0 {
				plan.uid = int(st.Uid)
			}
			if plan.gid < 0 {
				plan.gid = int(st.Gid)
			}
		}
		_ = unix.Close(dfd)
	}
	return applyPlan(f, plan)
}

// applyPlan changes the owner first (a change of owner may clear mode
// bits), then the mode. An owner that is already right is not set again.
func applyPlan(f *os.File, plan permPlan) error {
	st, err := f.Stat()
	if err != nil {
		return err
	}
	if s, ok := st.Sys().(*syscall.Stat_t); ok {
		if plan.uid == int(s.Uid) {
			plan.uid = -1
		}
		if plan.gid == int(s.Gid) {
			plan.gid = -1
		}
	}
	if plan.uid >= 0 || plan.gid >= 0 {
		if err := f.Chown(plan.uid, plan.gid); err != nil {
			return err
		}
	}
	if plan.mode >= 0 {
		m := os.FileMode(plan.mode) // #nosec G115 -- 0o777 at most (ParseFSMode, Perm)
		if st.IsDir() {
			// Like chmod(1) with a number: a folder keeps its setuid and
			// setgid bits (new files there keep the folder's group).
			m |= st.Mode() & (os.ModeSetuid | os.ModeSetgid)
		}
		if err := f.Chmod(m); err != nil {
			return err
		}
	}
	return nil
}

var errNotFileOrFolder = errors.New("permissions can be changed for files and folders only, not for links or devices")

// chmodPath changes mode and owner of a file or folder, never through a
// symbolic link, never opening a device or pipe (opening some devices
// does something, such as arming a watchdog) and never through a second
// name of a file (a hard link a user made to a file elsewhere). The folder
// that holds it is walked like the other write operations (openParent): a
// user's link on the way is refused.
func chmodPath(p string, plan permPlan) error {
	dfd, name, err := openParent(p)
	if err != nil {
		return err
	}
	defer unix.Close(dfd)
	var before unix.Stat_t
	if err := unix.Fstatat(dfd, name, &before, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return &os.PathError{Op: "stat", Path: p, Err: err}
	}
	switch before.Mode & unix.S_IFMT {
	case unix.S_IFDIR:
	case unix.S_IFREG:
		if before.Nlink > 1 {
			return errHardLink
		}
	default:
		return errNotFileOrFolder
	}
	fd, err := unix.Openat(dfd, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ELOOP) {
		return errNotFileOrFolder
	}
	if err != nil {
		return &os.PathError{Op: "open", Path: p, Err: err}
	}
	f := os.NewFile(uintptr(fd), p)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return err
	}
	if st.Dev != before.Dev || st.Ino != before.Ino || st.Nlink != before.Nlink {
		return errors.New("the file was changed on the computer; try again")
	}
	return applyPlan(f, plan)
}

var errHardLink = errors.New("this file has other names (hard links); change it at its real place")

// maxTarget limits the shown target of a symbolic link.
const maxTarget = 200

// cutTarget shortens a link target and replaces control characters (a
// user picks the target; escaped, each would take six bytes of the answer).
func cutTarget(t string) string {
	if len(t) > maxTarget {
		t = t[:maxTarget] + "…"
	}
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return '?'
		}
		return r
	}, strings.ToValidUTF8(t, "?"))
}
