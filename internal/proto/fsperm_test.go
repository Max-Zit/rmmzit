package proto

import "testing"

func TestParseFSMode(t *testing.T) {
	for in, want := range map[string]uint32{"0644": 0o644, "644": 0o644, "0600": 0o600, "755": 0o755, "0000": 0, "777": 0o777} {
		if got, err := ParseFSMode(in); err != nil || got != want {
			t.Errorf("%q → %o %v", in, got, err)
		}
	}
	for _, bad := range []string{"", "64", "06440", "4755", "2755", "1777", "0o644", "0648", "rw-", " 644", "-644", "+644"} {
		if _, err := ParseFSMode(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestSplitFSOwner(t *testing.T) {
	for in, want := range map[string][2]string{
		"www-data:www-data": {"www-data", "www-data"}, "root": {"root", ""}, ":adm": {"", "adm"},
		"1000:1000": {"1000", "1000"}, "2147483647": {"2147483647", ""}, "_apt": {"_apt", ""}, "user.name:grp": {"user.name", "grp"},
		"Admin": {"Admin", ""}, "jdoe@corp.example": {"jdoe@corp.example", ""}, "host$:grp": {"host$", "grp"},
	} {
		u, g, err := SplitFSOwner(in)
		if err != nil || u != want[0] || g != want[1] {
			t.Errorf("%q → %q %q %v", in, u, g, err)
		}
	}
	for _, bad := range []string{"", ":", "root:", "a b", "../x", "x:y:z", "-x", "a;b", "99999999999", "4294967296", "2147483648", "4294967294",
		"abcdefghijklmnopqrstuvwxyz0123456789abcdefghijklmnopqrstuvwxyz0123456789", "user\n", "1abc", "a$b", "$x"} {
		if _, _, err := SplitFSOwner(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
