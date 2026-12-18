package web

import (
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
)

func TestFileModeOctal(t *testing.T) {
	d := &filesData{}
	for in, want := range map[string]string{
		"-rw-r--r--": "0644", "drwxr-xr-x": "0755", "-rw-------": "0600", "lrwxrwxrwx": "0777",
		"-rwsr-xr-x": "4755", "drwxrwxrwt": "1777", "-rw-r-S---": "2640", "drwxrwx--T": "1770",
		"": "", "rwxr-xr-x": "", "-rwxr-xr-q": "", "-rws------x": "",
	} {
		if got := d.Octal(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
	if o := d.Owner(proto.FSEntry{Owner: "www-data", Group: "adm"}); o != "www-data:adm" {
		t.Error(o)
	}
	if o := d.Owner(proto.FSEntry{Owner: `BUILTIN\Administrators`}); o != `BUILTIN\Administrators` {
		t.Error(o)
	}
}

// Only the changed part of the owner is sent: names from a directory such
// as "domain users" or CORP\x stay out of an unchanged part.
func TestChangedOwner(t *testing.T) {
	for _, c := range []struct{ owner, was, want string }{
		{"root:root", "root:root", ""},
		{" root:root ", "root:root", ""},
		{"root:adm", "root:root", ":adm"},
		{"www-data:root", "root:root", "www-data"},
		{"www-data:adm", "root:root", "www-data:adm"},
		{`CORP\anna:web`, `CORP\anna:domain users`, ":web"},
		{"bob:domain users", `CORP\anna:domain users`, "bob"},
		{`CORP\anna:domain users`, `CORP\anna:domain users`, ""},
		{"bob", "root:root", "bob"},
		{"root", "root:root", ""},
		{":root", "root:root", ""},
		{":adm", "root:root", ":adm"},
		{"", "root:root", ""},
		{"x:", "root:root", "x:"}, // invalid: refused as typed
		{"a:b:c", "root:root", "a:b:c"},
		{"root:adm", "", "root:adm"}, // no current owner known
	} {
		if got := changedOwner(c.owner, c.was); got != c.want {
			t.Errorf("changedOwner(%q, %q) = %q, want %q", c.owner, c.was, got, c.want)
		}
	}
}
