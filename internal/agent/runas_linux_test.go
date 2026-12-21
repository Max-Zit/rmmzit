//go:build linux

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Linux agents refuse scripts as the signed-in user and never run them as
// root instead; unknown run_as values and a user without run_as too.
func TestRunAsUserRefusedOnLinux(t *testing.T) {
	helperDir = t.TempDir()
	marker := filepath.Join(helperDir, "ran")
	for _, raw := range []string{
		`{"shell":"sh","script":"touch ` + marker + `","timeout":30,"run_as":"user"}`,
		`{"shell":"sh","script":"touch ` + marker + `","timeout":30,"run_as":"user","user":"root"}`,
		`{"shell":"sh","script":"touch ` + marker + `","timeout":30,"run_as":"system"}`,
		`{"shell":"sh","script":"touch ` + marker + `","timeout":30,"user":"root"}`,
	} {
		_, err := runShellScript(context.Background(), []byte(raw))
		if err == nil {
			t.Fatalf("%s accepted", raw)
		}
	}
	if _, err := runShellScript(context.Background(), []byte(`{"shell":"sh","script":"true","timeout":30,"run_as":"user"}`)); !errors.Is(err, errRunAsUserWindowsOnly) {
		t.Fatalf("message: %v", err)
	}
	if _, err := os.Stat(marker); !os.IsNotExist(err) {
		t.Fatal("a refused script ran")
	}
}
