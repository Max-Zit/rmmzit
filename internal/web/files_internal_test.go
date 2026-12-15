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
