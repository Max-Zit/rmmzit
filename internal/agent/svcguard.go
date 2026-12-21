package agent

import (
	"errors"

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
	if msg := proto.ServiceRefusal("", action, action != "start" && IsolatedNow()); msg != "" {
		return errors.New(msg)
	}
	return nil
}
