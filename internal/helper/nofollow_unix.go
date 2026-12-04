//go:build !windows

package helper

import "syscall"

// noFollow makes OpenFile refuse a symbolic link.
const noFollow = syscall.O_NOFOLLOW

// nonBlock: opening a FIFO does not wait for a writer.
const nonBlock = syscall.O_NONBLOCK
