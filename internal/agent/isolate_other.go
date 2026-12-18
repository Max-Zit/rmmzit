//go:build !windows && !linux

package agent

import (
	"errors"
	"net/netip"
)

var errNoIsolation = errors.New("network isolation is not available on this system")

func applyIsolation(NetPolicy) error { return errNoIsolation }
func removeIsolation() error         { return nil }
func isolationActive() (bool, error) { return false, nil }
func dnsServers() []netip.Addr       { return nil }
func showUserMessage(string)         {}
