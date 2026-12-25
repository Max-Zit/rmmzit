//go:build !windows

package agent

// dirTrusted: on Linux the data directory lives under /var/lib, where only
// root creates folders.
func dirTrusted(string) bool { return true }

func trustDataDir(string) error { return nil }

func cleanLegacy(string) error { return nil }

func takeDirNotes() []string { return nil }

func removeDirMarks(string) {}

func fileTrusted(string) bool { return true }

func moveAside(string) error { return nil }
