//go:build !windows

package agent

import (
	"os"
	"os/user"
	"strconv"
	"syscall"

	"github.com/max-zit/rmmzit/internal/proto"
)

// fillPerms adds mode, owner, group and a link's target to an entry.
func fillPerms(e *proto.FSEntry, full string, fi os.FileInfo, c *nameCache) {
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
