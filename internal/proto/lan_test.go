package proto

import "testing"

func TestCheckLanTarget(t *testing.T) {
	for a, want := range map[string]bool{
		"192.168.88.1": true, "10.0.0.1": true, "172.16.5.4": true, "172.31.255.1": true, "fd00:1::1": true,
		"172.32.0.1": false, "8.8.8.8": false, "127.0.0.1": false, "169.254.169.254": false, "0.0.0.0": false, "224.0.0.1": false,
		"::1": false, "::": false, "fe80::1": false, "fe80::1%eth0": false, "2001:db8::1": false, "::ffff:192.168.1.1": false,
		"router.local": false, "": false, "192.168.1": false, "192.168.1.1:22": false, "0xC0A80101": false, "192.168.001.001": false,
	} {
		if _, err := CheckLanTarget(a, 22); (err == nil) != want {
			t.Errorf("%q: %v, want %v", a, err, want)
		}
	}
	for _, p := range []int{0, -1, 65536} {
		if _, err := CheckLanTarget("10.0.0.1", p); err == nil {
			t.Errorf("port %d", p)
		}
	}
}
