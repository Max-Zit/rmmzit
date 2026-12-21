//go:build windows

package agent

import (
	"net"
	"strconv"
	"strings"
	"testing"
)

// The IP helper tables of this computer list a port the test opens, with
// this test program as its owner; the stopped services read too.
func TestListeningPortsLive(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	port := uint16(l.Addr().(*net.TCPAddr).Port) // #nosec G115 -- a port
	u, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	uport := uint16(u.LocalAddr().(*net.UDPAddr).Port) // #nosec G115 -- a port

	list, err := listeningPorts()
	if err != nil {
		t.Fatal(err)
	}
	var tcp, udp bool
	for _, p := range list {
		if p.Address == "127.0.0.1" && p.Port == port && p.Proto == "tcp" {
			tcp = true
			if !strings.HasSuffix(strings.ToLower(p.Process), ".exe") {
				t.Errorf("owner of the test port: %q", p.Process)
			}
		}
		if p.Address == "127.0.0.1" && p.Port == uport && p.Proto == "udp" {
			udp = true
		}
	}
	if !tcp || !udp {
		t.Fatalf("test ports %d/tcp (%v) and %d/udp (%v) not listed among %d", port, tcp, uport, udp, len(list))
	}
	t.Logf("%d listening ports; test port tcp %s", len(list), strconv.Itoa(int(port)))

	stopped := stoppedAutoInventory()
	if stopped == nil {
		t.Fatal("the service list could not be read")
	}
	for _, s := range stopped {
		if strings.EqualFold(s, "EventLog") {
			t.Error("a running service listed as stopped")
		}
	}
	t.Logf("stopped automatic services: %v", stopped)
}
