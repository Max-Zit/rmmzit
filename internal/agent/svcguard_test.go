package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
)

func TestServiceRefused(t *testing.T) {
	isolated := false
	old := IsolatedNow
	IsolatedNow = func() bool { return isolated }
	t.Cleanup(func() { IsolatedNow = old })

	cases := []struct {
		action string
		names  []string
		want   string
	}{
		{"stop", []string{"RMMZitAgent"}, proto.SvcRefusedAgent},
		{"restart", []string{"controlzit-agent.service"}, proto.SvcRefusedAgent},
		{"start", []string{"RMMZitAgent"}, ""},
		{"stop", []string{"MpsSvc"}, proto.SvcRefusedProtected},
		{"stop", []string{"bfe"}, proto.SvcRefusedProtected},
		{"restart", []string{"EventLog"}, proto.SvcRefusedProtected},
		{"stop", []string{"WinDefend"}, proto.SvcRefusedProtected},
		{"stop", []string{"Sense"}, proto.SvcRefusedProtected},
		{"stop", []string{"WdNisSvc"}, proto.SvcRefusedProtected},
		{"stop", []string{"rmmzit-helper.path"}, proto.SvcRefusedProtected},
		{"stop", []string{"rmmzit-helper"}, proto.SvcRefusedProtected},
		{"stop", []string{"nftables"}, proto.SvcRefusedProtected},
		{"stop", []string{"dbus-org.fedoraproject.FirewallD1", "firewalld.service"}, proto.SvcRefusedProtected}, // an alias
		{"stop", []string{"auditd.service"}, proto.SvcRefusedProtected},
		{"restart", []string{"systemd-journald"}, proto.SvcRefusedProtected},
		{"start", []string{"nftables"}, ""},
		{"stop", []string{"Spooler"}, ""},
		{"restart", []string{"nginx", ""}, ""},
	}
	for _, c := range cases {
		got := ""
		if err := serviceRefused(c.action, c.names...); err != nil {
			got = err.Error()
		}
		if got != c.want {
			t.Errorf("%s %v: %q, want %q", c.action, c.names, got, c.want)
		}
	}

	// Isolated: only start.
	isolated = true
	for _, a := range []string{"stop", "restart"} {
		if err := serviceRefused(a, "Spooler"); err == nil || err.Error() != proto.SvcRefusedIsolated {
			t.Errorf("%s while isolated: %v", a, err)
		}
	}
	if err := serviceRefused("stop", "MpsSvc"); err == nil || err.Error() != proto.SvcRefusedProtected {
		t.Errorf("protected while isolated: %v", err)
	}
	if err := serviceRefused("start", "Spooler"); err != nil {
		t.Errorf("start while isolated: %v", err)
	}
	// A firewall service would load its own rules (nftables: flush ruleset),
	// also when asked for by an alias that resolves to it.
	for _, names := range [][]string{{"nftables"}, {"nftables.service", "nftables.service"}, {"dbus-org.fedoraproject.FirewallD1", "firewalld.service"}, {"ufw"}, {"netfilter-persistent"}} {
		if err := serviceRefused("start", names...); err == nil || err.Error() != proto.SvcRefusedIsolatedFW {
			t.Errorf("start %v while isolated: %v", names, err)
		}
	}
	isolated = false
	if err := serviceRefused("start", "nftables"); err != nil {
		t.Errorf("start nftables, not isolated: %v", err)
	}
}

// Only one service unit from systemctl show is acted on: an error, an
// empty answer or the several units of a pattern are refused.
func TestParseUnitID(t *testing.T) {
	if id, err := parseUnitID("firewalld.service\n"); err != nil || id != "firewalld.service" {
		t.Fatal(id, err)
	}
	if id, err := parseUnitID(`systemd-fsck@dev-disk-by\x2duuid-1.service` + "\n"); err != nil || id != `systemd-fsck@dev-disk-by\x2duuid-1.service` {
		t.Fatal(id, err)
	}
	for _, out := range []string{"", "\n", "  \n", "ssh.service\nsshd.service\n", "a.service\n\nb.service", "nftables.socket\n", "foo.path", "a*.service", "a b.service", "x[1].service", "\u212a.service"} {
		if id, err := parseUnitID(out); err == nil || err.Error() != proto.SvcRefusedName {
			t.Errorf("%q: %q, %v", out, id, err)
		}
	}
}

// IsolatedNow reads the agent's isolation record.
func TestIsolatedNow(t *testing.T) {
	old := self
	t.Cleanup(func() { self = old })
	self = nil
	if IsolatedNow() {
		t.Fatal("isolated without an agent")
	}
	dir := t.TempDir()
	self = &Agent{Dir: dir}
	if IsolatedNow() {
		t.Fatal("isolated without a record")
	}
	if err := saveIsolation(dir, &isolationState{Isolated: true}); err != nil {
		t.Fatal(err)
	}
	if !IsolatedNow() {
		t.Fatal("record of an isolation not seen")
	}
	if err := saveIsolation(dir, &isolationState{Isolated: false}); err != nil {
		t.Fatal(err)
	}
	if IsolatedNow() {
		t.Fatal("released record read as isolated")
	}
	if err := os.WriteFile(filepath.Join(dir, isolationFile), []byte("{broken"), 0o600); err != nil {
		t.Fatal(err)
	}
	if !IsolatedNow() {
		t.Fatal("an unreadable record must count as isolated")
	}
}
