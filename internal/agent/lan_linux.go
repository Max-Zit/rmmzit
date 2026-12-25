//go:build linux

package agent

import "net/netip"

// lanGateways are the default gateways.
func lanGateways() []netip.Addr {
	var out []string
	for _, l := range defaultGateways() {
		out = append(out, l...)
	}
	return parseGateways(out)
}
