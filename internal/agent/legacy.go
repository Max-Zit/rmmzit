package agent

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// Agents of version 0.12 and earlier ran under an older name. An agent
// installed then keeps its enrollment: when the new version starts as the
// service, the old data directory is moved to the new place
// (AdoptLegacyDir). Other commands only find it (DefaultDir): an agent of
// the old version runs the new program ("version") before it installs it,
// while it still uses the old directory itself.

// legacyDir is the data directory of agents from before the rename.
func legacyDir() string {
	if runtime.GOOS == "windows" {
		if p := os.Getenv("ProgramData"); p != "" {
			return filepath.Join(p, "ControlZit Agent")
		}
		return `C:\ProgramData\ControlZit Agent`
	}
	return "/var/lib/controlzit-agent"
}

func exists(p string) bool { _, err := os.Stat(p); return err == nil } // #nosec G703 -- the agent's own fixed folders

// currentDir is the directory that holds the enrollment: dir, or the old
// one when only that one has it.
func currentDir(dir, old string) string {
	switch {
	case exists(filepath.Join(dir, configFile)):
		return dir
	case exists(filepath.Join(old, configFile)) && legacyTrustedFn(old):
		return old
	case !exists(dir) && exists(old) && legacyTrustedFn(old):
		return old
	}
	return dir
}

// AdoptLegacyDir is DefaultDir for the service: it moves the old data
// directory to the new place when that does not exist yet, and removes an
// old directory that holds no enrollment any more.
func AdoptLegacyDir() string {
	if runtime.GOOS == "windows" {
		// The status folder of the old tray.
		if d := os.Getenv("ProgramData"); filepath.IsAbs(d) {
			_ = os.RemoveAll(filepath.Join(d, "ControlZit")) // #nosec G703 -- a fixed folder under ProgramData
		}
	}
	return adoptLegacy(newDir(), legacyDir())
}

// Hooks for the tests: whether the old folder may be taken over, and how
// an untrusted one is moved out of the way.
var (
	legacyTrustedFn = legacyTrusted
	moveAsideFn     = moveAside
	cleanLegacyFn   = cleanLegacy
)

// legacyTrusted reports whether the old folder and the enrollment in it
// may be taken over: a folder of SYSTEM or Administrators, and agent.json
// and agent.key real files of SYSTEM or Administrators too (a user may be
// able to add files to a folder an administrator made).
func legacyTrusted(old string) bool {
	return dirTrusted(old) && fileTrusted(filepath.Join(old, configFile)) && fileTrusted(filepath.Join(old, keyFile))
}

func adoptLegacy(dir, old string) string {
	if exists(old) && !legacyTrustedFn(old) {
		// Made by another user: never adopted, moved out of the way. When
		// it cannot be moved (a file held open), it is left alone and the
		// new folder is used; the next start tries again.
		if err := moveAsideFn(old); err != nil || exists(old) {
			return dir
		}
	}
	oldEnrolled := exists(filepath.Join(old, configFile)) || exists(filepath.Join(old, keyFile))
	switch {
	case !exists(old):
		return dir
	case !exists(dir):
		// Checked again right before it is taken over: the folder could
		// have been swapped since the first check.
		if !legacyTrustedFn(old) {
			return dir
		}
		// What others could put into an open folder does not come along.
		// Until that is done it is used where it is (EnsureDir guards it).
		if cleanLegacyFn(old) != nil {
			return old
		}
		// Right after an upgrade the installer still writes its log into
		// the old folder (Windows), so it cannot be moved: copy it, and take
		// the enrollment out of the old folder; the next start removes what
		// is left of it.
		if os.Rename(old, dir) != nil {
			// Made new and closed; one that somebody made meanwhile is not used.
			if createProtectedDir(dir) != nil {
				return old
			}
			if err := copyDir(old, dir); err != nil {
				_ = os.RemoveAll(dir)
				return old // used where it is; the next start tries again
			}
			_ = ProtectDir(dir)
			_ = os.Remove(filepath.Join(old, configFile))
			_ = os.Remove(filepath.Join(old, keyFile))
			_ = os.RemoveAll(old)
		}
		if exists(filepath.Join(dir, configFile)) {
			markEnrolled(true) // under the new name, for the next installer
		}
		return dir
	case !oldEnrolled && exists(filepath.Join(dir, configFile)):
		_ = os.RemoveAll(old) // left-overs (downloaded updates, logs) of the old version
		return dir
	}
	return currentDir(dir, old)
}

// copyDir copies a directory tree. Files that cannot be read (in use) are
// skipped, except the enrollment itself.
func copyDir(src, dst string) error {
	err := filepath.WalkDir(src, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o700)
		}
		if !d.Type().IsRegular() || strings.HasPrefix(rel, "folder-") { // the marks: the copy is looked through itself
			return nil
		}
		if rel == configFile {
			return nil // last, see below
		}
		b, err := os.ReadFile(p) // #nosec G304 G122 -- the agent's own folder, writable only by SYSTEM and administrators
		if err == nil {
			err = os.WriteFile(target, b, 0o600) // #nosec G703 -- inside the agent's own folder
		}
		if err != nil && rel == keyFile {
			return err
		}
		return nil
	})
	if err != nil {
		return err
	}
	// The configuration last: with it the new folder counts as enrolled, so
	// a copy that was cut off is not taken for the whole.
	b, err := os.ReadFile(filepath.Join(src, configFile)) // #nosec G304 -- the agent's own folder
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dst, configFile), b, 0o600) // #nosec G703 -- inside the agent's own folder
}
