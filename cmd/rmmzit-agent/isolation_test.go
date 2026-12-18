package main

import (
	"strings"
	"testing"
)

// The local isolation command takes exactly "status" or "release".
func TestIsolationCmdUsage(t *testing.T) {
	for _, args := range [][]string{nil, {"stop"}, {"release", "now"}} {
		if err := isolationCmd(t.TempDir(), args); err == nil || !strings.Contains(err.Error(), "usage: rmmzit-agent isolation status|release") {
			t.Errorf("%v: %v", args, err)
		}
	}
}
