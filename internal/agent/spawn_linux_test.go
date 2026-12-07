//go:build linux

package agent

import "testing"

func TestParseXServer(t *testing.T) {
	cases := []struct {
		argv          []string
		ok            bool
		display, auth string
	}{
		{[]string{"/usr/lib/xorg/Xorg", ":0", "-seat", "seat0", "-auth", "/var/run/lightdm/root/:0", "-nolisten", "tcp", "vt7"}, true, ":0", "/var/run/lightdm/root/:0"},
		{[]string{"/usr/lib/xorg/Xorg", "vt2", "-displayfd", "3", "-auth", "/run/user/1000/gdm/Xauthority"}, true, ":0", "/run/user/1000/gdm/Xauthority"},
		{[]string{"Xvfb", ":5", "-screen", "0", "1280x800x24"}, true, ":5", ""},
		{[]string{"/usr/bin/Xwayland", ":0", "-rootless"}, false, "", ""},
		{[]string{"/bin/bash"}, false, "", ""},
	}
	for _, c := range cases {
		s, ok := parseXServer(c.argv)
		if ok != c.ok || (ok && (s.display != c.display || s.auth != c.auth)) {
			t.Errorf("%v: got %+v %v", c.argv, s, ok)
		}
	}
	p := parseProps("Type=wayland\nActive=yes\nRemote=no\nDisplay=\n")
	if p["Type"] != "wayland" || p["Active"] != "yes" || p["Display"] != "" {
		t.Errorf("props %v", p)
	}
}

// The X server of the session is the one on its display run by root or the
// session user; with several and no session, nothing is guessed.
func TestPickX(t *testing.T) {
	root := xServer{display: ":0", uid: 0}
	user := xServer{display: ":1", uid: 1000}
	fake := xServer{display: ":1", uid: 1001} // another user's server on the same display
	if s, err := pickX([]xServer{fake, user}, ":1", 1000); err != nil || s != user {
		t.Fatalf("session server not picked: %v %v", s, err)
	}
	if _, err := pickX([]xServer{fake}, ":1", 1000); err == nil {
		t.Fatal("another user's X server was picked")
	}
	if s, err := pickX([]xServer{root}, ":0", 1000); err != nil || s != root {
		t.Fatal("root's X server of the session refused")
	}
	if s, err := pickX([]xServer{user}, "", -1); err != nil || s != user {
		t.Fatal("the only X server (no desktop session) refused")
	}
	if _, err := pickX([]xServer{root, user}, "", -1); err == nil {
		t.Fatal("guessed among several X servers")
	}
}

// A program a user copied or named Xorg is not an X server: the test
// binary itself runs from a temporary folder and is owned by the user.
func TestRealXBinaryRefusesOthers(t *testing.T) {
	if realXBinary("/proc/self") {
		t.Fatal("the test binary counted as an X server")
	}
	if realXBinary("/proc/does-not-exist") {
		t.Fatal("a missing process counted as an X server")
	}
}
