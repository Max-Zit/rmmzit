//go:build !windows

package helper

import (
	"os/exec"
	"syscall"
)

// noFollow makes OpenFile refuse a symbolic link.
const noFollow = syscall.O_NOFOLLOW

// nonBlock: opening a FIFO does not wait for a writer.
const nonBlock = syscall.O_NONBLOCK

// ownGroup runs the program in its own process group, and a cancelled or
// timed-out run kills the whole group: apt-get leaves dpkg and package
// scripts behind otherwise, holding the dpkg lock.
func ownGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
}
