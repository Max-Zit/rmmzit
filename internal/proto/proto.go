// Package proto defines the messages between the RMMZit agent and
// server.
//
// Enrollment: the agent creates an ed25519 key and a self-signed client
// certificate for it, then POSTs EnrollRequest to /agent/v1/enroll over
// TLS, presenting that certificate and pinning the server's agent
// certificate (SHA-256 fingerprint given at install). The server consumes
// the enrollment token and remembers the key; from then on the TLS client
// certificate is the agent's identity.
//
// Channel: the agent opens a WebSocket at /agent/v1/connect (same TLS
// identity) and keeps it open; both sides send Envelope messages.
package proto

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"
)

// Version of the protocol; the server refuses agents it does not know.
const Version = 1

// Paths on the agent endpoint.
const (
	PathEnroll  = "/agent/v1/enroll"
	PathConnect = "/agent/v1/connect"
	PathHealth  = "/agent/v1/health"
)

// Message types.
const (
	TypeHello            = "hello"             // agent → server, first message
	TypeWelcome          = "welcome"           // server → agent, answer to hello
	TypeHeartbeat        = "heartbeat"         // agent → server
	TypeInventory        = "inventory"         // agent → server
	TypeInventoryRequest = "inventory.request" // server → agent
	TypeCommand          = "cmd"               // server → agent, a signed Command
	TypeResult           = "result"            // agent → server, answer to a command
)

// Limits.
const (
	MaxEnrollBody  = 64 << 10
	MaxMessageSize = 8 << 20
)

// EnrollRequest is the body of the enrollment.
type EnrollRequest struct {
	Protocol     int    `json:"protocol"`
	Token        string `json:"token"`
	Hostname     string `json:"hostname"`
	Name         string `json:"name,omitempty"` // display name given at installation (0.15+)
	OS           string `json:"os"`
	AgentVersion string `json:"agent_version"`
}

// EnrollResponse confirms the enrollment.
type EnrollResponse struct {
	AgentID  string `json:"agent_id"`
	DeviceID int64  `json:"device_id"`
	Customer string `json:"customer"`
	Site     string `json:"site"`
	// CommandKey is the server's ed25519 public key; the agent accepts only
	// commands signed with it.
	CommandKey []byte `json:"command_key"`
}

// Error is the JSON body of a failed agent request.
type Error struct {
	Error string `json:"error"`
}

// Envelope wraps every channel message.
type Envelope struct {
	Type string          `json:"t"`
	Data json.RawMessage `json:"d,omitempty"`
}

// Hello introduces a connecting agent.
type Hello struct {
	Protocol     int       `json:"protocol"`
	AgentVersion string    `json:"agent_version"`
	Hostname     string    `json:"hostname"`
	OS           string    `json:"os"`
	OSVersion    string    `json:"os_version"`
	OSBuild      string    `json:"os_build"`
	BootTime     time.Time `json:"boot_time"`
	LoggedOnUser string    `json:"logged_on_user"`
	// Isolation: agents of IsolateVersion and newer (nil: unknown).
	Isolation *Isolation `json:"isolation,omitempty"`
	// Resume lists the commands that outlived the agent's previous
	// connection (see KeepsResult): still running, or finished with their
	// result kept (agents 0.25+).
	Resume []string `json:"resume,omitempty"`
	// DomainController: the computer is an Active Directory domain
	// controller (agents 0.28+; nil: not known).
	DomainController *bool `json:"domain_controller,omitempty"`
	// UpdateFailed: the last update of the agent was undone (agents 0.31+).
	UpdateFailed *UpdateFailed `json:"update_failed,omitempty"`
}

// Welcome tells the agent how often to report.
type Welcome struct {
	DeviceID         int64 `json:"device_id"`
	HeartbeatSeconds int   `json:"heartbeat_seconds"`
	InventoryHours   int   `json:"inventory_hours"`
	// CommandKey is sent to agents enrolled before command signing existed.
	CommandKey []byte `json:"command_key,omitempty"`
	// Want lists the commands of Hello.Resume whose result the server still
	// waits for; the agent sends their kept results (servers 0.25+).
	Want []string `json:"want,omitempty"`
}

// MaxResume is the most command IDs Hello.Resume and Welcome.Want carry.
const MaxResume = 32

// KeepsResult reports whether a command (kind and arguments) outlives a
// lost connection: installs, uninstalls and scripts are not stopped when
// the channel drops (an installer killed halfway can break a program), and
// their result is sent after the agent reconnects. Other commands end with
// the connection, among them the winget and Chocolatey lists and searches
// (nothing to break; a page waits for them).
func KeepsResult(kind string, args json.RawMessage) bool {
	switch kind {
	case KindScriptRun, KindPackageInstall, KindUninstall:
		return true
	case KindWinget, KindChoco:
		var a struct {
			Action string `json:"action"`
		}
		if json.Unmarshal(args, &a) != nil {
			return false
		}
		if kind == KindChoco {
			return a.Action == ChocoInstall || a.Action == ChocoUpgrade
		}
		return a.Action == WingetInstall || a.Action == WingetUpgrade || a.Action == WingetUninstall
	case KindAD:
		// A change that was cut off could leave half an account, or a new
		// password nobody knows.
		var a struct {
			Action string `json:"action"`
		}
		return json.Unmarshal(args, &a) == nil && a.Action != ADFind && a.Action != ADGet && a.Action != ADOUs
	}
	return false
}

// Heartbeat is the periodic sign of life.
type Heartbeat struct {
	BootTime     time.Time `json:"boot_time"`
	LoggedOnUser string    `json:"logged_on_user"`
	Metrics      *Metrics  `json:"metrics,omitempty"`
	// Isolation: agents of IsolateVersion and newer (nil: unknown).
	Isolation *Isolation `json:"isolation,omitempty"`
}

// Inventory describes a machine.
type Inventory struct {
	CollectedAt   time.Time    `json:"collected_at"`
	Hostname      string       `json:"hostname"`
	Domain        string       `json:"domain"`
	PartOfDomain  bool         `json:"part_of_domain"`
	OS            OSInfo       `json:"os"`
	Hardware      Hardware     `json:"hardware"`
	Disks         []Disk       `json:"disks"`
	Network       []NetAdapter `json:"network"`
	Software      []Software   `json:"software"`
	LoggedOnUser  string       `json:"logged_on_user"`
	BitLocker     []BitLocker  `json:"bitlocker"`
	Defender      *Defender    `json:"defender,omitempty"`
	Firewall      []Firewall   `json:"firewall"`
	PendingReboot bool         `json:"pending_reboot"`
	// ListeningPorts are the TCP ports in the listening state and the bound
	// UDP ports (agents 0.26+), sorted, at most MaxListeningPorts; absent
	// from older agents, empty when there are none.
	ListeningPorts []ListenPort `json:"listening_ports,omitzero"`
	// StoppedAuto names the services that should run but do not (agents
	// 0.26+): on Windows services of start type Automatic that are not
	// trigger-started and not running, on Linux failed systemd units;
	// sorted, at most MaxInventoryStopped; absent from older agents, empty
	// when all run.
	StoppedAuto []string `json:"stopped_auto,omitzero"`
	// Errors are the parts that could not be collected.
	Errors []string `json:"errors,omitempty"`
}

// OSInfo is the operating system.
type OSInfo struct {
	Name        string    `json:"name"`
	Version     string    `json:"version"`
	Build       string    `json:"build"`
	DisplayVer  string    `json:"display_version"` // e.g. 24H2
	Arch        string    `json:"arch"`
	InstallDate time.Time `json:"install_date"`
	BootTime    time.Time `json:"boot_time"`
}

// Hardware is the computer itself.
type Hardware struct {
	Manufacturer string `json:"manufacturer"`
	Model        string `json:"model"`
	Serial       string `json:"serial"`
	BIOS         string `json:"bios"`
	CPU          string `json:"cpu"`
	Cores        int    `json:"cores"`
	Threads      int    `json:"threads"`
	MemoryBytes  uint64 `json:"memory_bytes"`
	Virtual      bool   `json:"virtual"`
}

// Disk is a fixed volume.
type Disk struct {
	Drive string `json:"drive"`
	Label string `json:"label"`
	FS    string `json:"fs"`
	Size  uint64 `json:"size"`
	Free  uint64 `json:"free"`
}

// NetAdapter is an enabled network adapter.
type NetAdapter struct {
	Name     string   `json:"name"`
	MAC      string   `json:"mac"`
	IPs      []string `json:"ips"`
	Gateways []string `json:"gateways"`
	DNS      []string `json:"dns"`
	DHCP     bool     `json:"dhcp"`
}

// Software is an installed program.
type Software struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	Publisher   string `json:"publisher"`
	InstallDate string `json:"install_date"`
	// Debian and Ubuntu: the source package and its version (vulnerability
	// databases list source packages).
	Source        string `json:"source,omitempty"`
	SourceVersion string `json:"source_version,omitempty"`
}

// BitLocker is the encryption state of a volume.
type BitLocker struct {
	Drive      string `json:"drive"`
	Protection string `json:"protection"` // on, off, unknown
	Status     string `json:"status"`     // fully encrypted, decrypted, encrypting …
}

// Defender is the Microsoft Defender state.
type Defender struct {
	Antivirus        bool      `json:"antivirus"`
	RealTime         bool      `json:"real_time"`
	Tamper           bool      `json:"tamper"`
	SignatureVersion string    `json:"signature_version"`
	SignatureUpdated time.Time `json:"signature_updated"`
}

// ListenPort is a port the computer accepts connections or datagrams on.
type ListenPort struct {
	Proto   string `json:"proto"`   // tcp, udp
	Port    uint16 `json:"port"`    // local port
	Address string `json:"address"` // local address: 0.0.0.0 and :: are all addresses
	Process string `json:"process"` // program name; empty when it could not be read
}

// Limits of the inventory lists of listening ports and stopped services.
const (
	MaxListeningPorts   = 500
	MaxInventoryStopped = 100
)

// Firewall is a Windows Firewall profile.
type Firewall struct {
	Profile string `json:"profile"`
	Enabled bool   `json:"enabled"`
}

// KeyID is the stored identity of an agent key: SHA-256 of the raw public key.
func KeyID(pub []byte) string {
	h := sha256.Sum256(pub)
	return hex.EncodeToString(h[:])
}

// NormalizeFingerprint accepts "AB:CD…" or "abcd…" forms.
func NormalizeFingerprint(s string) string {
	return strings.ToLower(strings.NewReplacer(":", "", " ", "", "-", "").Replace(strings.TrimSpace(s)))
}

// EnrollCodePrefix marks an enrollment code: everything an installer needs
// (server address, certificate fingerprint, token) in one string.
const EnrollCodePrefix = "RZ1-"

// LegacyEnrollCodePrefix marks the codes of consoles from before RMMZit;
// agents still accept them.
const LegacyEnrollCodePrefix = "CZ1-"

// EnrollData is what an enrollment code carries.
type EnrollData struct {
	Server      string `json:"u"`
	Fingerprint string `json:"f"`
	Token       string `json:"t"`
	Name        string `json:"n,omitempty"` // display name (enroll --name); never part of a console code
}

// MakeEnrollCode encodes the data as RZ1-<base64url JSON>.
func MakeEnrollCode(d EnrollData) string {
	b, _ := json.Marshal(d)
	return EnrollCodePrefix + base64.RawURLEncoding.EncodeToString(b)
}

// Metrics are sent with heartbeats (every minute; the slower parts less often).
type Metrics struct {
	CPU      float64 `json:"cpu"` // percent, average since the last sample
	MemTotal uint64  `json:"mem_total"`
	MemUsed  uint64  `json:"mem_used"`
	Disks    []Disk  `json:"disks"`
	// NetRx and NetTx are the bytes per second received and sent by all
	// network adapters (not loopback) since the last sample (agents 0.11+).
	NetRx float64 `json:"net_rx,omitempty"`
	NetTx float64 `json:"net_tx,omitempty"`
	// StoppedAuto lists automatic services that are not running; nil when
	// not collected in this heartbeat (every 5 minutes). Empty means
	// none and is sent (agents before 0.28 left it out, so the server kept
	// the last service that was stopped).
	StoppedAuto []string `json:"stopped_auto,omitzero"`
	// StoppedServices are the automatic services that should run and do not
	// (agents from 0.28; every 5 minutes, nil otherwise). Windows: without
	// the services a trigger starts; Linux: the failed units.
	StoppedServices []string `json:"stopped_services,omitzero"`
	// Security is collected every 15 minutes; nil otherwise.
	Security *SecurityState `json:"security,omitempty"`
}

// SecurityState is the quick security check.
type SecurityState struct {
	DefenderPresent  bool       `json:"defender_present"`
	DefenderAV       bool       `json:"defender_av"`
	DefenderRealTime bool       `json:"defender_rt"`
	Firewall         []Firewall `json:"firewall"`
	PendingReboot    bool       `json:"pending_reboot"`
	CheckedAt        time.Time  `json:"checked_at"`
}

// BitLocker on Windows: reading the volumes with their recovery keys, and
// switching it on for the system drive in two steps (the server stores the
// recovery key before the encryption starts).
const KindBitLocker = "bitlocker"

// BitLocker actions.
const (
	BitLockerKeys    = "keys"    // volumes and recovery keys
	BitLockerPrepare = "prepare" // check the system drive can be encrypted, add a recovery key
	BitLockerEnable  = "enable"  // start encrypting the system drive (TPM)
)

// BitLockerArgs is the argument of bitlocker.
type BitLockerArgs struct {
	Action string `json:"action"`
}

// BitLockerReport is the answer of bitlocker.
type BitLockerReport struct {
	TPMPresent bool              `json:"tpm_present"`
	TPMReady   bool              `json:"tpm_ready"`
	Volumes    []BitLockerVolume `json:"volumes"`
	Started    bool              `json:"started,omitempty"` // enable: the encryption started
}

// BitLockerVolume is one volume.
type BitLockerVolume struct {
	Mount      string        `json:"mount"`
	Type       string        `json:"type"`       // OperatingSystem, Data
	Protection string        `json:"protection"` // On, Off
	Status     string        `json:"status"`     // FullyEncrypted, FullyDecrypted, EncryptionInProgress …
	Percent    float64       `json:"percent"`
	Keys       []RecoveryKey `json:"keys,omitempty"`
}

// RecoveryKey is a recovery password protector of a volume.
type RecoveryKey struct {
	ID       string `json:"id"`
	Password string `json:"password"`
}
