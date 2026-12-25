//go:build !windows && !linux

package agent

import "net/netip"

func lanGateways() []netip.Addr { return nil }
