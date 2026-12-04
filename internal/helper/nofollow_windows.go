//go:build windows

package helper

// noFollow: the helper runs only on Linux (tests on Windows).
const noFollow = 0

// nonBlock: not needed on Windows (tests only).
const nonBlock = 0
