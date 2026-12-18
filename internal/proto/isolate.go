package proto

import "time"

// Network isolation: on net.isolate the agent blocks all network traffic
// of the computer except its own channel to the RMMZit server (and the DNS,
// DHCP and NTP it needs for it); net.release removes exactly those rules.
// The isolation survives a restart of the agent and of the computer.
const (
	KindIsolate = "net.isolate"
	KindRelease = "net.release"
)

// IsolateVersion is the first agent version that knows net.isolate and
// net.release and reports its isolation state.
const IsolateVersion = "0.24.0"

// MaxIsolateMessage limits the message shown to the signed-in user
// (characters, not bytes).
const MaxIsolateMessage = 500

// Isolate is the argument of net.isolate.
type Isolate struct {
	// Message is shown to the signed-in user (optional).
	Message string `json:"message,omitempty"`
}

// Isolation is the isolation state of a computer: the answer of
// net.isolate and net.release, and part of hello and heartbeats (agents of
// IsolateVersion and newer; older ones send none).
type Isolation struct {
	Isolated bool      `json:"isolated"`
	Since    time.Time `json:"since,omitzero"`
	// Allowed lists what stays reachable (answer of net.isolate only), for
	// the audit log, such as "tcp 192.0.2.10:8443 (agent)" or "udp/tcp 53 to 192.0.2.1".
	Allowed []string `json:"allowed,omitempty"`
	// Error: the isolation is recorded on the computer, but its rules are
	// not in force (they could not be set, or were removed outside
	// RMMZit); Isolated is false then. The server keeps the device isolated
	// and shows the text.
	Error string `json:"error,omitempty"`
}
