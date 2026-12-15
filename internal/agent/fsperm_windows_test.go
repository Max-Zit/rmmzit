//go:build windows

package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Windows agents refuse a mode or owner with a clear message.
func TestPermissionsRefusedOnWindows(t *testing.T) {
	target := filepath.Join(t.TempDir(), "f.txt")
	_, err := call(t, proto.KindFSWrite, proto.FSWrite{Path: target, Data: []byte("x"), Final: true, Mode: "0644"})
	if err == nil || !strings.Contains(err.Error(), "Linux and macOS only") {
		t.Fatalf("upload with a mode: %v", err)
	}
	if _, err := os.Stat(target); err == nil {
		t.Fatal("file written")
	}
	os.WriteFile(target, []byte("x"), 0o600)
	if _, err := call(t, proto.KindFSChmod, proto.FSChmod{Path: target, Owner: "root"}); err == nil || !strings.Contains(err.Error(), "Linux and macOS only") {
		t.Fatalf("chmod: %v", err)
	}
	// Without mode and owner the upload works as before.
	if _, err := call(t, proto.KindFSWrite, proto.FSWrite{Path: target, Data: []byte("y"), Final: true, Overwrite: true}); err != nil {
		t.Fatal(err)
	}
}
