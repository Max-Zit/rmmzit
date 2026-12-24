package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A stopped package manager gets the chance to end by itself.
func TestRunPkgStopsGently(t *testing.T) {
	dir := t.TempDir()
	sh := filepath.Join(dir, "pkg")
	if err := os.WriteFile(sh, []byte("#!/bin/sh\ntrap 'echo tidy; exit 7' TERM\necho begin\nwhile :; do sleep 0.1; done\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, code, err := runPkg(ctx, sh)
	if err != nil || code != 7 || !strings.Contains(out, "begin") || !strings.Contains(out, "tidy") {
		t.Fatalf("%q %d %v", out, code, err)
	}
	out, code, err = runPkg(context.Background(), "sh", "-c", "echo out; echo err >&2; exit 3")
	if err != nil || code != 3 || !strings.Contains(out, "out") || !strings.Contains(out, "err") {
		t.Fatalf("%q %d %v", out, code, err)
	}
}
