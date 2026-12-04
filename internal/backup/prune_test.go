package backup

import "testing"

// Pruning on a shared SFTP folder touches only our own backup names.
func TestOurBackupName(t *testing.T) {
	for n, want := range map[string]bool{
		"rmmzit-backup-20261204-101010.rzb":         true,
		"rmmzit-backup-20261204-101010.czb":         true,
		"rmmzit-backup-20261204-101010.rzb.part":    false,
		"rmmzit-backup-keep-me.rzb":                 false,
		"rmmzit-backup-20261204-101010.zip":         false,
		"rmmzit-backup-2026120-101010.rzb":          false,
		"rmmzit-backup-20261204x101010.rzb":         false,
		"other-backup-20261204-101010.rzb":          false,
		"rmmzit-backup-server2-20261204-101010.rzb": false,
	} {
		if got := ourBackupName(n, "rmmzit-backup-"); got != want {
			t.Errorf("%s: %v, want %v", n, got, want)
		}
	}
}
