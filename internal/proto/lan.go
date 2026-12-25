package proto

import (
	"errors"
	"net/netip"
	"time"
)

// A passage to one device in the customer's network: the server asks the
// agent to open one TCP connection to one address and port and to carry its
// bytes over a stream (PathStream), like a remote desktop session. The
// agent looks at the target itself, whatever the server says.
const (
	KindLanOpen = "lan.open"
	// LanPassageVersion is the first agent that knows it.
	LanPassageVersion = "0.30.0"
	// MaxLanMinutes is the longest passage.
	MaxLanMinutes = 120
	// MaxLanConns is how many connections of a passage are open at once.
	MaxLanConns = 4
	// LanChunk is the largest message of a passage stream.
	LanChunk = 64 << 10
)

// LanOpen is the argument of lan.open.
type LanOpen struct {
	Session string    `json:"session"`
	Token   string    `json:"token"`
	Address string    `json:"address"`
	Port    int       `json:"port"`
	Until   time.Time `json:"until"`
	// Approved: an administrator allowed this very address. Without it only
	// the default gateway is a valid target.
	Approved bool `json:"approved,omitempty"`
}

// ErrLanTarget refuses a target.
var ErrLanTarget = errors.New("the address must be a private IP address of a device in the network of the computer (10.x, 172.16–31.x, 192.168.x or fd…), not a name")

// CheckLanTarget reports whether an address may be the target of a passage:
// one private address (RFC 1918, ULA), written as an address. Loopback,
// link-local (cloud machines have their metadata service there), multicast
// and public addresses are refused.
func CheckLanTarget(address string, port int) (netip.Addr, error) {
	a, err := netip.ParseAddr(address)
	if err != nil || a.Zone() != "" || a.Is4In6() || !a.IsPrivate() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.IsLinkLocalUnicast() {
		return netip.Addr{}, ErrLanTarget
	}
	if port < 1 || port > 65535 {
		return netip.Addr{}, errors.New("the port must be 1 to 65535")
	}
	return a, nil
}
