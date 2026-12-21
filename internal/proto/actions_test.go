package proto

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestServiceRefusal(t *testing.T) {
	for _, c := range []struct {
		name, action string
		isolated     bool
		want         string
	}{
		{"RMMZitAgent", "stop", false, SvcRefusedAgent},
		{"rmmzit-agent", "restart", true, SvcRefusedAgent},
		{"ControlZitAgent", "stop", false, SvcRefusedAgent},
		{"mpssvc", "stop", false, SvcRefusedProtected},
		{"BFE", "restart", false, SvcRefusedProtected},
		{"eventlog", "stop", false, SvcRefusedProtected},
		{"WINDEFEND", "stop", false, SvcRefusedProtected},
		{"Sense", "stop", true, SvcRefusedProtected},
		{"WdNisSvc", "stop", false, SvcRefusedProtected},
		{"rmmzit-helper.service", "stop", false, SvcRefusedProtected},
		{"rmmzit-helper.path", "stop", false, SvcRefusedProtected},
		{"nftables", "stop", false, SvcRefusedProtected},
		{"firewalld", "restart", false, SvcRefusedProtected},
		{"auditd", "stop", false, SvcRefusedProtected},
		{"systemd-journald.service", "stop", false, SvcRefusedProtected},
		{"systemd-journald.socket", "stop", false, SvcRefusedProtected},
		{"Spooler", "stop", true, SvcRefusedIsolated},
		{"Spooler", "restart", true, SvcRefusedIsolated},
		{"Spooler", "stop", false, ""},
		{"Spooler", "start", true, ""},
		{"mpssvc", "start", false, ""},
		{"RMMZitAgent", "start", true, ""},
		{"anything", "list", true, ""},
		{"rmmzit-server", "stop", false, SvcRefusedProtected},
		{"controlzit-helper.path", "restart", false, SvcRefusedProtected},
		{"postgresql", "stop", false, ""},
		// Isolated: firewall services do not start (they could load other rules).
		{"nftables", "start", true, SvcRefusedIsolatedFW},
		{"firewalld.service", "start", true, SvcRefusedIsolatedFW},
		{"UFW", "start", true, SvcRefusedIsolatedFW},
		{"iptables", "start", true, SvcRefusedIsolatedFW},
		{"netfilter-persistent", "start", true, SvcRefusedIsolatedFW},
		{"shorewall", "start", true, SvcRefusedIsolatedFW},
		{"nftables", "start", false, ""},
		{"ufw", "restart", true, SvcRefusedIsolated},
		{"nftables", "list", true, ""},
	} {
		if got := ServiceRefusal(c.name, c.action, c.isolated); got != c.want {
			t.Errorf("%s %s (isolated %v): %q, want %q", c.action, c.name, c.isolated, got, c.want)
		}
	}
}

func TestValidServiceName(t *testing.T) {
	for _, ok := range []string{"Spooler", "MSSQL$SQLEXPRESS", "Bonjour Service", "getty@tty1", "systemd-journald.service", "user@1000.service",
		"a", strings.Repeat("x", MaxServiceName), "foo:bar", "WpnUserService_1a2b3", "svc(x86)", "{guid}", "a~b#c+d", `\x2d`, `systemd-fsck@dev-disk-by\x2duuid-1234.service`} {
		if !ValidServiceName(ok) {
			t.Errorf("%q refused", ok)
		}
	}
	for _, bad := range []string{"", " Spooler", "Spooler ", "-help", "a/b", "a\"b", "a'b", "a;b", "a|b", "a\x00b", "a\nb", "a\tb", "a<b", "a*b", "a?b",
		"a%b", "a,b", "a=b",
		// Patterns of systemctl, a backslash that is no \xHH escape, other than ASCII.
		"ssh*", "*", "a[b]", "[", "]", "nginx?", `a\b`, `a\x2`, `a\xZZ`, `a\`, `\X2d`, "Dienst_ä", "сервис", "\ufb01rewalld", "\u212a", strings.Repeat("x", MaxServiceName+1), string([]byte{0xff, 0xfe})} {
		if ValidServiceName(bad) {
			t.Errorf("%q accepted", bad)
		}
	}
}

// The new inventory lists: absent from older agents, present (also empty)
// from new ones.
func TestInventoryNewLists(t *testing.T) {
	b, _ := json.Marshal(Inventory{})
	if strings.Contains(string(b), "listening_ports") || strings.Contains(string(b), "stopped_auto") {
		t.Fatalf("empty lists sent by an old agent: %s", b)
	}
	b, _ = json.Marshal(Inventory{ListeningPorts: []ListenPort{}, StoppedAuto: []string{}})
	if !strings.Contains(string(b), `"listening_ports":[]`) || !strings.Contains(string(b), `"stopped_auto":[]`) {
		t.Fatalf("empty lists of a new agent: %s", b)
	}
	b, _ = json.Marshal(ListenPort{Proto: "tcp", Port: 443, Address: "::", Process: "nginx"})
	if string(b) != `{"proto":"tcp","port":443,"address":"::","process":"nginx"}` {
		t.Fatal(string(b))
	}
}
