package agent

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDpkgLocked(t *testing.T) {
	for out, want := range map[string]bool{
		"dpkg: error: dpkg frontend lock was locked by another process with pid 812\nNote: removing the lock file is always wrong": true,
		"dpkg: error: dpkg database lock was locked by another process with pid 7":                                                 true,
		"dpkg: error: dpkg frontend lock is locked by another process":                                                             true,
		"E: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend)":                                                true,
		"grub-install: warning: Embedding is not possible. GRUB can only use blocklists.\ndpkg: error processing package grub-pc":  false,
		"cannot open block device /dev/sdb\ndpkg: error processing package x":                                                      false,
	} {
		if got := dpkgLocked.MatchString(out); got != want {
			t.Errorf("%v: %q", got, out)
		}
	}
}

// The exception is written only where needrestart is installed.
func TestKeepFromNeedrestart(t *testing.T) {
	old := needrestartDir
	defer func() { needrestartDir = old }()
	needrestartDir = filepath.Join(t.TempDir(), "conf.d")
	p := filepath.Join(needrestartDir, needrestartFile)
	if err := keepFromNeedrestart(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); err == nil {
		t.Fatal("written without needrestart")
	}
	_ = os.Mkdir(needrestartDir, 0o755)
	for range 2 {
		if err := keepFromNeedrestart(); err != nil {
			t.Fatal(err)
		}
	}
	if b, err := os.ReadFile(p); err != nil || string(b) != needrestartConf {
		t.Fatal(string(b), err)
	}
	ForgetNeedrestart()
	if _, err := os.Stat(p); err == nil {
		t.Fatal("still there after the removal")
	}
}
