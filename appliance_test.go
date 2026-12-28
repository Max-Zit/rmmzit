package rmmzit

import (
	"os"
	"strings"
	"testing"
)

// The console of a new appliance starts only when its database has a
// password: the package's enabled unit is switched off while the image is
// made, and the first start enables it at the end. A normal package
// installation and an updated appliance do not run these files.
func TestApplianceFirstStartOrder(t *testing.T) {
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	inst := read("packaging/appliance/install.sh")
	pkg, off := strings.Index(inst, "dpkg -i rmmzit-server_"), strings.Index(inst, "systemctl disable rmmzit-server.service")
	if pkg < 0 || off < pkg {
		t.Error("install.sh does not switch the console off after installing the package")
	}
	first := read("packaging/appliance/rmmzit-firstboot")
	db, on := strings.Index(first, "RMMZIT_DB="), strings.Index(first, "systemctl enable rmmzit-server")
	if db < 0 || on < db || !strings.Contains(first[on:], "systemctl restart rmmzit-server") {
		t.Error("rmmzit-firstboot does not start the console after the database is set up")
	}
	if strings.Contains(read("packaging/linux/rmmzit-server.service"), "firstboot") {
		t.Error("the unit of the package depends on the appliance")
	}
}
