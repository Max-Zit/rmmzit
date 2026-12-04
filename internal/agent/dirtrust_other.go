//go:build !windows

package agent

// dirTrusted: on Linux the data directory lives under /var/lib, where only
// root creates folders.
func dirTrusted(string) bool { return true }

func trustDir(string) error { return nil }
