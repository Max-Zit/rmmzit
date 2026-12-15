//go:build windows

package helper

import "os/exec"

// noFollow: the helper runs only on Linux (tests on Windows).
const noFollow = 0

// nonBlock: not needed on Windows (tests only).
const nonBlock = 0

// ownGroup: nothing to do on Windows (tests only).
func ownGroup(*exec.Cmd) {}
