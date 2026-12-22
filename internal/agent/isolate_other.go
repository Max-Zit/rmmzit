//go:build !windows && !linux

package agent

import (
	"context"
	"errors"
	"net/netip"
	"os"
)

var errNoIsolation = errors.New("network isolation is not available on this system")

func applyIsolation(NetPolicy) error                 { return errNoIsolation }
func removeIsolation() error                         { return nil }
func isolationActive() (bool, error)                 { return false, nil }
func dnsServers() []netip.Addr                       { return nil }
func timeServers(context.Context) []netip.Addr       { return nil }
func dhcpServers() []netip.Addr                      { return nil }
func connInterface(netip.Addr) (string, bool, error) { return "", false, nil }
func showUserMessage(string)                         {}

// IsAdmin: the local isolation commands need root.
func IsAdmin() bool { return os.Geteuid() == 0 }

// isolationAtBoot: nothing to do here (see FirewallOps.AtBoot).
func isolationAtBoot(bool) error { return nil }

// syncDir: a folder cannot be synced here.
func syncDir(string) {}
