package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNeedsRestartingVerdict(t *testing.T) {
	const reboot = "Core libraries or services have been updated since boot-up:\n  * kernel\n\nReboot is required to fully utilize these updates.\nMore information: https://access.redhat.com/solutions/27943\n"
	const fine = "No core libraries or services have been updated since boot-up.\nReboot should not be necessary.\n"
	const crash = "Traceback (most recent call last):\n  File \"/usr/bin/needs-restarting\", line 5, in <module>\nModuleNotFoundError: No module named 'dnf'\n"
	const dnfErr = "Error: Failed to download metadata for repo 'baseos'\n"
	for _, c := range []struct {
		code          int
		out           string
		err           error
		reboot, known bool
	}{
		{0, fine, nil, false, true},
		{1, reboot, nil, true, true},
		{1, crash, nil, false, false},  // Python crash ends with code 1 too
		{1, dnfErr, nil, false, false}, // dnf error ends with code 1 too
		{1, "", nil, false, false},
		{2, reboot, nil, false, false},                // unknown exit code
		{-1, "", errors.New("timeout"), false, false}, // killed after the time limit
		{1, reboot, errors.New("exec failed"), false, false},
	} {
		if r, k := needsRestartingVerdict(c.code, c.out, c.err); r != c.reboot || k != c.known {
			t.Errorf("code %d out %q err %v: reboot=%v known=%v", c.code, c.out, c.err, r, k)
		}
	}
}

func TestStatfsBytes(t *testing.T) {
	for _, c := range []struct {
		blocks, avail, frsize, bsize, size, free uint64
	}{
		{100, 40, 4096, 4096, 409600, 163840},
		{100, 40, 1024, 1048576, 102400, 40960}, // large Bsize (e.g. XFS/NFS): blocks are in Frsize units
		{100, 40, 0, 4096, 409600, 163840},      // old kernels without f_frsize
	} {
		if s, f := statfsBytes(c.blocks, c.avail, c.frsize, c.bsize); s != c.size || f != c.free {
			t.Errorf("%+v: size=%d free=%d", c, s, f)
		}
	}
}

func TestParseDnfCheckUpdate(t *testing.T) {
	alma, err := os.ReadFile(filepath.Join("testdata", "dnf-check-update-alma9.txt"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name  string
		out   string
		count int
		want  []dnfUpdate // checked by position: first ones, then the last
	}{
		// Real output of dnf 4.14 on AlmaLinux 9 (non-tty): 149 updates; the
		// Obsoleting Packages section repeats rsyslog and names the installed
		// rsyslog-logrotate, which are not counted again.
		{"alma9", string(alma), 149, []dnfUpdate{
			{"NetworkManager", "x86_64", "1:1.54.4-3.el9", "baseos"},
			{"yum", "noarch", "4.14.0-37.el9.alma.1", "baseos"},
		}},
		{"wrapped", "\n" +
			"bash.x86_64                    5.1.8-9.el9             baseos\n" +
			"python3-some-really-long-package-name-for-wrapping.noarch\n" +
			"                               1.2.3-4.el9             appstream\n" +
			"zlib.x86_64                    1.2.11-40.el9           baseos\n", 3, []dnfUpdate{
			{"bash", "x86_64", "5.1.8-9.el9", "baseos"},
			{"python3-some-really-long-package-name-for-wrapping", "noarch", "1.2.3-4.el9", "appstream"},
			{"zlib", "x86_64", "1.2.11-40.el9", "baseos"},
		}},
		{"crlf and duplicates", "bash.x86_64  5.1.8-9.el9  baseos\r\nbash.x86_64  5.1.8-9.el9  baseos\r\nbash.i686  5.1.8-9.el9  baseos\r\n", 2, []dnfUpdate{
			{"bash", "x86_64", "5.1.8-9.el9", "baseos"},
			{"bash", "i686", "5.1.8-9.el9", "baseos"},
		}},
		{"unknown lines ignored", "Last metadata expiration check: 0:01:02 ago\n" +
			"lonely-name.x86_64\n" + // never followed by its version: dropped
			"curl.x86_64  7.76.1-44.el9  baseos\n" +
			"    orphan.x86_64  1.0-1.el9  @anaconda\n" + // indented, installed
			"noarch  1.0  baseos\n" + // no arch
			"kernel.x86_64  5.14.0-1.el9  @baseos\n" + // installed package
			"Security: kernel-core-5.14.0-1.el9.x86_64 is an installed security update\n", 1, []dnfUpdate{
			{"curl", "x86_64", "7.76.1-44.el9", "baseos"},
		}},
		{"lowercase obsoleting header", "a.x86_64 1-1 baseos\nObsoleting packages\nb.x86_64 1-1 baseos\n", 1, nil},
		{"empty", "", 0, nil},
	} {
		got := parseDnfCheckUpdate(c.out)
		if len(got) != c.count {
			t.Errorf("%s: %d updates, want %d: %+v", c.name, len(got), c.count, got)
			continue
		}
		for i, w := range c.want {
			j := i
			if c.name == "alma9" && i == len(c.want)-1 {
				j = len(got) - 1
			}
			if got[j] != w {
				t.Errorf("%s: [%d] = %+v, want %+v", c.name, j, got[j], w)
			}
		}
		for _, u := range got {
			if u.Name == "rsyslog-logrotate" || strings.HasPrefix(u.Repo, "@") {
				t.Errorf("%s: obsoleted/installed package listed: %+v", c.name, u)
			}
		}
	}
}
