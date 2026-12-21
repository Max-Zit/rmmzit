package agent

import (
	"errors"
	"strings"

	"github.com/max-zit/rmmzit/internal/proto"
)

// The agent refuses on its own what the server refuses too, so an older
// server or a forged-but-signed mistake cannot stop the agent, the
// computer's protection or a network isolation: stopping or restarting its
// own services and the protected ones (see proto.ServiceRefusal), and
// anything but starting while the computer is isolated.

// IsolatedNow reports whether the computer is isolated by the agent (the
// state file says so, also when its rules are not in force). A state file
// that cannot be read counts as isolated. A variable for tests.
var IsolatedNow = func() bool {
	if self == nil {
		return false
	}
	st, err := loadIsolation(self.Dir)
	if err != nil {
		return true
	}
	return st != nil && st.Isolated
}

// serviceRefused is the refusal of action on the service names (the name
// asked for and, on Linux, the unit it resolves to), or nil.
func serviceRefused(action string, names ...string) error {
	for _, n := range names {
		if msg := proto.ServiceRefusal(n, action, false); msg != "" {
			return errors.New(msg)
		}
	}
	if action == "list" || !IsolatedNow() {
		return nil
	}
	// Isolated: no stop or restart, and no start of a firewall service.
	for _, n := range names {
		if msg := proto.ServiceRefusal(n, action, true); msg != "" {
			return errors.New(msg)
		}
	}
	return nil
}

// parseUnitID reads the answer of "systemctl show -p Id --value": exactly
// one service unit with a valid name, else the service is refused (an
// empty answer, several units of a pattern, or something unexpected).
func parseUnitID(out string) (string, error) {
	id := strings.TrimSpace(out)
	if id == "" || strings.ContainsAny(id, "\r\n") || !strings.HasSuffix(id, ".service") || !proto.ValidServiceName(id) || strings.Contains(id, " ") {
		return "", errors.New(proto.SvcRefusedName)
	}
	return id, nil
}
