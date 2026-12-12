//go:build windows

package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// A junction in place of the data folder is never used: it is moved aside
// and a real folder takes its place.
func TestTrustDirJunction(t *testing.T) {
	base := t.TempDir()
	target := filepath.Join(base, "elsewhere")
	_ = os.MkdirAll(target, 0o700)
	_ = os.WriteFile(filepath.Join(target, configFile), []byte(`{"server_url":"https://evil.example"}`), 0o600)
	dir := filepath.Join(base, "RMMZit Agent")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", dir, target).CombinedOutput(); err != nil {
		t.Skipf("no junction here: %v %s", err, out)
	}
	if dirTrusted(dir) {
		t.Fatal("a junction counts as a trusted folder")
	}
	if err := trustDir(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(dir); err == nil {
		t.Fatal("the junction is still in place")
	}
	ents, _ := os.ReadDir(base)
	moved := false
	for _, e := range ents {
		moved = moved || strings.HasPrefix(e.Name(), "RMMZit Agent.untrusted-")
	}
	if !moved {
		t.Fatal("the junction was not moved aside")
	}
	if b, _ := os.ReadFile(filepath.Join(target, configFile)); !strings.Contains(string(b), "evil") {
		t.Fatal("the junction's target was touched")
	}
}

// agent.json or agent.key must be real files: a folder or a link in their
// place is not trusted (a missing file is).
func TestFileTrusted(t *testing.T) {
	base := t.TempDir()
	file := filepath.Join(base, "agent.json")
	_ = os.WriteFile(file, []byte("{}"), 0o600)
	_ = os.MkdirAll(filepath.Join(base, "folder"), 0o700)
	if !fileTrusted(file) || !fileTrusted(filepath.Join(base, "missing")) {
		t.Fatal("a plain or missing file counts as untrusted")
	}
	if fileTrusted(filepath.Join(base, "folder")) {
		t.Fatal("a folder counts as a trusted file")
	}
	link := filepath.Join(base, "link")
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", link, filepath.Join(base, "folder")).CombinedOutput(); err != nil {
		t.Skipf("no junction here: %v %s", err, out)
	}
	if fileTrusted(link) {
		t.Fatal("a junction counts as a trusted file")
	}
}
