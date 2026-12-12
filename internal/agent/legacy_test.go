package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCopyDir(t *testing.T) {
	src, dst := t.TempDir(), filepath.Join(t.TempDir(), "new")
	_ = os.MkdirAll(filepath.Join(src, "updates"), 0o700)
	for _, f := range []string{configFile, keyFile, filepath.Join("updates", "x.msi")} {
		if err := os.WriteFile(filepath.Join(src, f), []byte(f), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := copyDir(src, dst); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{configFile, keyFile, filepath.Join("updates", "x.msi")} {
		if b, err := os.ReadFile(filepath.Join(dst, f)); err != nil || string(b) != f {
			t.Errorf("%s: %q %v", f, b, err)
		}
	}
}

// An old folder that is not trusted is never taken over: it is moved aside,
// and when that fails the new (empty) folder is used.
func TestAdoptLegacyUntrusted(t *testing.T) {
	saveT, saveM, saveP := legacyTrustedFn, moveAsideFn, ProtectDir
	t.Cleanup(func() { legacyTrustedFn, moveAsideFn, ProtectDir = saveT, saveM, saveP })
	ProtectDir = func(string) error { return nil }

	for _, tc := range []struct {
		name    string
		trusted []bool // answers of legacyTrustedFn, in turn
		moveErr bool
		adopted bool // the key ends up in the new folder
	}{
		{"trusted", []bool{true, true}, false, true},
		{"untrusted, move fails", []bool{false}, true, false},
		{"untrusted, moved aside", []bool{false}, false, false},
		{"swapped before the move", []bool{true, false}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			dir, old := filepath.Join(root, "RMMZit Agent"), filepath.Join(root, "ControlZit Agent")
			if err := os.MkdirAll(old, 0o700); err != nil {
				t.Fatal(err)
			}
			// Only the key: agent.json would mark the enrollment in the registry.
			if err := os.WriteFile(filepath.Join(old, keyFile), []byte("planted"), 0o600); err != nil {
				t.Fatal(err)
			}
			calls := 0
			legacyTrustedFn = func(string) bool {
				v := tc.trusted[min(calls, len(tc.trusted)-1)]
				calls++
				return v
			}
			moveAsideFn = func(p string) error {
				if tc.moveErr {
					return os.ErrPermission
				}
				return os.Rename(p, p+".untrusted")
			}
			if got := adoptLegacy(dir, old); got != dir {
				t.Errorf("adoptLegacy = %s, want %s", got, dir)
			}
			if got := exists(filepath.Join(dir, keyFile)); got != tc.adopted {
				t.Errorf("key in the new folder: %v, want %v", got, tc.adopted)
			}
		})
	}
}

// currentDir never points at an untrusted old folder.
func TestCurrentDirUntrusted(t *testing.T) {
	save := legacyTrustedFn
	t.Cleanup(func() { legacyTrustedFn = save })
	root := t.TempDir()
	dir, old := filepath.Join(root, "new"), filepath.Join(root, "old")
	if err := os.MkdirAll(old, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(old, configFile), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	legacyTrustedFn = func(string) bool { return true }
	if got := currentDir(dir, old); got != old {
		t.Errorf("trusted: %s, want %s", got, old)
	}
	legacyTrustedFn = func(string) bool { return false }
	if got := currentDir(dir, old); got != dir {
		t.Errorf("untrusted: %s, want %s", got, dir)
	}
}
