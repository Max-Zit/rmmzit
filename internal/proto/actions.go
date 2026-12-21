package proto

import (
	"strings"
	"time"
)

// Remote actions: services, processes, power and scripts.
const (
	KindSvcList   = "svc.list"
	KindSvcCtl    = "svc.control"
	KindProcList  = "proc.list"
	KindProcKill  = "proc.kill"
	KindPower     = "power"
	KindScriptRun = "script.run"
)

// Service is a Windows service.
type Service struct {
	Name      string `json:"name"`
	Display   string `json:"display"`
	State     string `json:"state"` // running, stopped, starting, stopping, paused
	StartType string `json:"start"` // automatic, manual, disabled, boot, system
	PID       uint32 `json:"pid,omitempty"`
}

// SvcControl starts, stops or restarts a service.
type SvcControl struct {
	Name   string `json:"name"`
	Action string `json:"action"` // start, stop, restart
}

// Refusals of svc.control: the agent answers with these texts, and the
// server refuses with the same ones before it sends the command (agents
// before 0.26 refuse only stopping themselves).
const (
	SvcRefusedAgent      = "the RMMZit agent cannot stop itself from the console"
	SvcRefusedProtected  = "this service protects the computer or RMMZit and cannot be stopped from the console"
	SvcRefusedIsolated   = "while the computer is isolated, services can only be started"
	SvcRefusedIsolatedFW = "while the computer is isolated, firewall services cannot be started: they could remove the isolation"
	SvcRefusedName       = "no such service"
)

// agentServices are the agent's own services (Windows and Linux names).
var agentServices = map[string]bool{"rmmzitagent": true, "controlzitagent": true, "rmmzit-agent": true, "controlzit-agent": true}

// protectedServices may not be stopped or restarted from the console:
// stopping them would undo a network isolation, switch off the
// computer's protection or logging, or cut off RMMZit itself. Windows:
// firewall (mpssvc, BFE), event log, Microsoft Defender (WinDefend, its
// network inspection WdNisSvc, Defender for Endpoint Sense). Linux: the
// RMMZit server and its update helper (also by its old name), nftables
// and firewalld, auditd and the systemd journal.
var protectedServices = map[string]bool{
	"mpssvc": true, "bfe": true, "eventlog": true, "windefend": true, "sense": true, "wdnissvc": true,
	"rmmzit-server": true, "rmmzit-helper": true, "controlzit-helper": true,
	"nftables": true, "firewalld": true, "auditd": true, "systemd-journald": true, "journald": true,
}

// firewallServices load firewall rules of their own when they start (on
// Debian, nftables.service runs "flush ruleset"): starting one while the
// computer is isolated could remove the isolation rules.
var firewallServices = map[string]bool{
	"nftables": true, "firewalld": true, "ufw": true, "iptables": true, "ip6tables": true,
	"netfilter-persistent": true, "shorewall": true, "shorewall6": true,
}

// ServiceKey is the name a service is checked by: lower case, without a
// systemd unit suffix (.service, .path, .socket).
func ServiceKey(name string) string {
	n := strings.ToLower(strings.TrimSpace(name))
	for _, suf := range []string{".service", ".path", ".socket"} {
		n = strings.TrimSuffix(n, suf)
	}
	return n
}

// ServiceRefusal is why action on the service name is refused ("" when it
// is allowed); isolated tells whether the computer is isolated. Listing is
// always allowed, starting unless it is a firewall service on an isolated
// computer.
func ServiceRefusal(name, action string, isolated bool) string {
	if action == "list" {
		return ""
	}
	k := ServiceKey(name)
	if action == "start" {
		if isolated && firewallServices[k] {
			return SvcRefusedIsolatedFW
		}
		return ""
	}
	switch {
	case agentServices[k]:
		return SvcRefusedAgent
	case protectedServices[k]:
		return SvcRefusedProtected
	case isolated:
		return SvcRefusedIsolated
	}
	return ""
}

// MaxServiceName is the longest service name a task accepts (Windows
// allows 256 characters).
const MaxServiceName = 256

// ValidServiceName reports whether name can be a Windows service or a
// systemd unit name: 1–256 ASCII characters, letters, digits, spaces and
// _ - . @ $ + : # ~ ( ) { }, and a backslash only as a systemd escape
// (\x2d); no leading dash or space, no slash, quote, control character or
// pattern character (* ? [ ]: systemctl would take the name as a pattern
// and act on every unit it matches). ASCII only: lower-casing other
// characters need not match how Windows compares service names.
func ValidServiceName(name string) bool {
	if name == "" || len(name) > MaxServiceName || name != strings.TrimSpace(name) || strings.HasPrefix(name, "-") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		case strings.IndexByte(" _-.@$+:#~(){}", c) >= 0:
		case c == '\\':
			// \xHH only
			if i+3 >= len(name) || name[i+1] != 'x' || !isHex(name[i+2]) || !isHex(name[i+3]) {
				return false
			}
			i += 3
		default:
			return false
		}
	}
	return true
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

// Process is a running process.
type Process struct {
	PID     uint32 `json:"pid"`
	PPID    uint32 `json:"ppid"`
	Name    string `json:"name"`
	Session uint32 `json:"session"`
	Memory  uint64 `json:"mem"` // working set, bytes
	Threads uint32 `json:"threads"`
}

// ProcKill ends a process.
type ProcKill struct {
	PID  uint32 `json:"pid"`
	Name string `json:"name"` // must still match, so a reused PID is not hit
}

// Power restarts or shuts down the machine.
type Power struct {
	Action  string `json:"action"` // restart, shutdown, cancel
	Delay   int    `json:"delay"`  // seconds, 0–3600
	Message string `json:"message,omitempty"`
}

// ScriptRun runs a script as SYSTEM (root on Linux) and returns its output;
// with RunAs RunAsUser as the user signed in on a Windows device instead.
type ScriptRun struct {
	Shell   string `json:"shell"` // powershell, cmd
	Script  string `json:"script"`
	Timeout int    `json:"timeout"` // seconds, 5–3600
	// RunAs is empty for SYSTEM / root (left out, so agents before 0.26
	// still take the command), or RunAsUser. Agents before 0.26 refuse a
	// command that carries it (unknown field), so it never runs as SYSTEM.
	RunAs string `json:"run_as,omitempty"`
	// User names the signed-in user to run as ("name" or "DOMAIN\name",
	// case-insensitive) when several are signed in; RunAsUser only.
	User string `json:"user,omitempty"`
}

// Values of ScriptRun.RunAs.
const (
	RunAsSystem = "system" // the API's name for the default; never sent to agents
	RunAsUser   = "user"
)

// ScriptResult is the outcome of a script.
type ScriptResult struct {
	ExitCode  int           `json:"exit_code"`
	Output    string        `json:"output"` // stdout and stderr, capped
	Truncated bool          `json:"truncated,omitempty"`
	TimedOut  bool          `json:"timed_out,omitempty"`
	Duration  time.Duration `json:"duration"`
	// User is the account a RunAsUser script ran as (DOMAIN\name).
	User string `json:"user,omitempty"`
}

// MaxScriptOutput caps the output kept from a script.
const MaxScriptOutput = 1 << 20

// MaxScriptSize caps the script text.
const MaxScriptSize = 256 << 10
