package agent

import (
	"bufio"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// The rule sets of the network isolation, built from a NetPolicy. They are
// plain data here (tested on every platform); isolate_linux.go and
// isolate_windows.go hand them to the operating system.

// ---- Linux: one nftables table

// nftTable is the agent's own nftables table; nothing else is touched.
const nftTable = "inet rmmzit_isolate"

// nftRuleset is the input of "nft -f -" for p: it replaces the table in
// one atomic transaction (the first two lines make the delete work when
// the table does not exist yet). Input, forward and output drop everything
// that is not allowed; containers and virtual machines of the computer are
// cut off too (forward).
func nftRuleset(p NetPolicy) string {
	var in, out strings.Builder
	rule := func(b *strings.Builder, format string, args ...any) {
		fmt.Fprintf(b, "\t\t"+format+"\n", args...)
	}
	fam := func(a netip.Addr) string {
		if a.Is4() {
			return "ip"
		}
		return "ip6"
	}
	rule(&in, `iif "lo" accept`)
	rule(&out, `oif "lo" accept`)
	// The agent's channel: out to the server, only the answers back in.
	// Only root's sockets may use it: the agent and its helpers (remote
	// desktop, terminal) run as root; other users' programs may not.
	for _, s := range p.Servers {
		rule(&out, "meta skuid 0 %s daddr %s tcp dport %d accept", fam(s.Addr()), s.Addr(), s.Port())
		rule(&in, "%s saddr %s tcp sport %d ct state established accept", fam(s.Addr()), s.Addr(), s.Port())
	}
	// DNS to the computer's DNS servers (any program: resolvers and
	// forwarders run as their own users). DNS itself can carry data; that
	// channel is inherent to an isolation that keeps name resolution.
	for _, d := range p.DNS {
		for _, proto := range []string{"udp", "tcp"} {
			rule(&out, "%s daddr %s %s dport 53 accept", fam(d), d, proto)
			rule(&in, "%s saddr %s %s sport 53 ct state established accept", fam(d), d, proto)
		}
	}
	// NTP only to the configured time servers (timesyncd, chrony and ntpd
	// run as their own users).
	for _, n := range p.NTP {
		rule(&out, "%s daddr %s udp dport 123 accept", fam(n), n)
		rule(&in, "%s saddr %s udp sport 123 ct state established accept", fam(n), n)
	}
	// DHCP (v4 and v6): the client ports 68 and 546 are privileged, so only
	// root's DHCP clients (or networkd with its capability) can use them.
	rule(&out, "udp sport 68 udp dport 67 accept")
	rule(&in, "udp sport 67 udp dport 68 accept")
	rule(&out, "udp sport 546 udp dport 547 accept")
	rule(&in, "udp sport 547 udp dport 546 accept")
	// IPv6 needs neighbour discovery; ICMP errors of allowed connections
	// come back, among them "fragmentation needed" (ICMP type 3 code 4) and
	// "packet too big" (ICMPv6 type 2), so path-MTU discovery keeps the
	// channel alive.
	rule(&out, "icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept")
	rule(&in, "icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } accept")
	rule(&in, "ct state related meta l4proto { icmp, ipv6-icmp } accept")

	var b strings.Builder
	b.WriteString("table " + nftTable + "\n")
	b.WriteString("delete table " + nftTable + "\n")
	b.WriteString("table " + nftTable + " {\n")
	b.WriteString("\tchain input {\n\t\ttype filter hook input priority 0; policy drop;\n" + in.String() + "\t}\n")
	b.WriteString("\tchain forward {\n\t\ttype filter hook forward priority 0; policy drop;\n\t}\n")
	b.WriteString("\tchain output {\n\t\ttype filter hook output priority 0; policy drop;\n" + out.String() + "\t}\n")
	b.WriteString("}\n")
	return b.String()
}

// nftRelease deletes the agent's table (no error when it does not exist).
const nftRelease = "table " + nftTable + "\ndelete table " + nftTable + "\n"

// parseResolvConf reads the nameserver lines of a resolv.conf.
func parseResolvConf(text string) []netip.Addr {
	var out []netip.Addr
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && f[0] == "nameserver" {
			if a, err := netip.ParseAddr(f[1]); err == nil {
				out = append(out, a)
			}
		}
	}
	return out
}

// ---- Windows: filters of the Windows Filtering Platform

// wfpGUID is a GUID in the Windows layout.
type wfpGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

// mustGUID parses "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx" (constants only).
func mustGUID(s string) wfpGUID {
	var g wfpGUID
	var d4a uint16
	var d4b uint64
	if n, err := fmt.Sscanf(s, "%08x-%04x-%04x-%04x-%012x", &g.Data1, &g.Data2, &g.Data3, &d4a, &d4b); err != nil || n != 5 || len(s) != 36 {
		panic("bad GUID " + s)
	}
	g.Data4[0], g.Data4[1] = byte(d4a>>8), byte(d4a)
	for i := 0; i < 6; i++ {
		g.Data4[2+i] = byte(d4b >> (8 * (5 - i))) // #nosec G115 -- one byte of it
	}
	return g
}

// The agent's own objects (fixed, so release finds exactly them).
var (
	// wfpFilterBase is the key of filter 0; filter i has i in the last two bytes.
	wfpFilterBase = mustGUID("a9239231-5e85-4edc-b47e-2c8a10310000")
)

// wfpMaxFilters bounds the filter keys release looks for.
const wfpMaxFilters = 256

func wfpFilterKey(i int) wfpGUID {
	g := wfpFilterBase
	g.Data4[6], g.Data4[7] = byte(i>>8), byte(i) // #nosec G115 -- i < wfpMaxFilters
	return g
}

// Layers and condition fields of Windows (fwpmu.h).
var (
	wfpLayerConnectV4 = mustGUID("c38d57d1-05a7-4c33-904f-7fbceee60e82") // FWPM_LAYER_ALE_AUTH_CONNECT_V4
	wfpLayerConnectV6 = mustGUID("4a72393b-319f-44bc-84c3-ba54dcb3b6b4") // FWPM_LAYER_ALE_AUTH_CONNECT_V6
	wfpLayerAcceptV4  = mustGUID("e1cd9fe7-f4b5-4273-96c0-592e487b8650") // FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4
	wfpLayerAcceptV6  = mustGUID("a3b42c97-9f04-4672-b87e-cee9c483257f") // FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6

	wfpCondRemoteAddr = mustGUID("b235ae9a-1d64-49b8-a44c-5ff3d9095045") // FWPM_CONDITION_IP_REMOTE_ADDRESS
	wfpCondRemotePort = mustGUID("c35a604d-d22b-4e1a-91b4-68f674ee674b") // FWPM_CONDITION_IP_REMOTE_PORT (= ICMP code)
	wfpCondLocalPort  = mustGUID("0c1ba1af-5765-453f-af22-a8f791ac775b") // FWPM_CONDITION_IP_LOCAL_PORT (= ICMP type)
	wfpCondProtocol   = mustGUID("3971ef2b-623e-4f9a-8cb1-6e79b806b9a7") // FWPM_CONDITION_IP_PROTOCOL
	wfpCondAppID      = mustGUID("d78e1e87-8644-4ea5-9437-d809ecefc971") // FWPM_CONDITION_ALE_APP_ID
	wfpCondFlags      = mustGUID("632ce23b-5167-435c-86d7-e903684aa80c") // FWPM_CONDITION_FLAGS
)

// Kinds of condition values.
const (
	wfpValAddr   = iota // the IP address in Addr (v4 or v6)
	wfpValUint8         // Num as UINT8 (protocol)
	wfpValUint16        // Num as UINT16 (port, ICMP type)
	wfpValFlags         // Num as UINT32 flags, all of them set
	wfpValAppID         // the agent's program (ALE application ID)
)

const (
	ipprotoICMP   = 1
	ipprotoTCP    = 6
	ipprotoUDP    = 17
	ipprotoICMPv6 = 58
	// fwpConditionFlagIsLoopback is FWP_CONDITION_FLAG_IS_LOOPBACK.
	fwpConditionFlagIsLoopback = 0x1
)

// wfpCond is one condition of a filter (all must match).
type wfpCond struct {
	Field wfpGUID
	Kind  int
	Num   uint32
	Addr  netip.Addr
}

// wfpRule is one filter.
type wfpRule struct {
	Name   string
	Layer  wfpGUID
	Permit bool // else block
	Conds  []wfpCond
}

// Weights inside the agent's sublayer: every permit outranks the
// block-all filters.
const (
	wfpPermitWeight = 15
	wfpBlockWeight  = 1
)

// wfpRules lists the filters for p. appID restricts the server channel to
// the agent's own program.
func wfpRules(p NetPolicy, appID bool) []wfpRule {
	var rules []wfpRule
	add := func(name string, layer wfpGUID, permit bool, conds ...wfpCond) {
		rules = append(rules, wfpRule{Name: name, Layer: layer, Permit: permit, Conds: conds})
	}
	addr := func(a netip.Addr) wfpCond { return wfpCond{Field: wfpCondRemoteAddr, Kind: wfpValAddr, Addr: a} }
	rport := func(n uint16) wfpCond { return wfpCond{Field: wfpCondRemotePort, Kind: wfpValUint16, Num: uint32(n)} }
	lport := func(n uint16) wfpCond { return wfpCond{Field: wfpCondLocalPort, Kind: wfpValUint16, Num: uint32(n)} }
	proto := func(n uint8) wfpCond { return wfpCond{Field: wfpCondProtocol, Kind: wfpValUint8, Num: uint32(n)} }
	loopback := wfpCond{Field: wfpCondFlags, Kind: wfpValFlags, Num: fwpConditionFlagIsLoopback}
	for _, v6 := range []bool{false, true} {
		connect, accept := wfpLayerConnectV4, wfpLayerAcceptV4
		if v6 {
			connect, accept = wfpLayerConnectV6, wfpLayerAcceptV6
		}
		add("loopback out", connect, true, loopback)
		add("loopback in", accept, true, loopback)
		for _, s := range p.Servers {
			if s.Addr().Is6() != v6 {
				continue
			}
			conds := []wfpCond{addr(s.Addr()), rport(s.Port()), proto(ipprotoTCP)}
			if appID {
				conds = append(conds, wfpCond{Field: wfpCondAppID, Kind: wfpValAppID})
			}
			add("RMMZit server "+s.String(), connect, true, conds...)
		}
		for _, d := range p.DNS {
			if d.Is6() != v6 {
				continue
			}
			add("DNS "+d.String(), connect, true, addr(d), rport(53)) // UDP and TCP
		}
		// NTP only to the configured time servers.
		for _, n := range p.NTP {
			if n.Is6() != v6 {
				continue
			}
			add("NTP "+n.String(), connect, true, addr(n), proto(ipprotoUDP), rport(123))
		}
		// DHCP: out only from the client port to the broadcast or multicast
		// address of DHCP and to the adapters' DHCP servers (renewals).
		dhcpTo := []netip.Addr{netip.AddrFrom4([4]byte{255, 255, 255, 255})}
		client, server, name := uint16(68), uint16(67), "DHCP"
		if v6 {
			dhcpTo = []netip.Addr{netip.MustParseAddr("ff02::1:2")}
			client, server, name = 546, 547, "DHCPv6"
		}
		for _, d := range p.DHCP {
			if d.Is6() == v6 {
				dhcpTo = append(dhcpTo, d)
			}
		}
		for _, d := range dhcpTo {
			add(name+" out "+d.String(), connect, true, addr(d), proto(ipprotoUDP), rport(server), lport(client))
		}
		add(name+" in", accept, true, proto(ipprotoUDP), lport(client), rport(server))
		// Path-MTU discovery: "fragmentation needed" (ICMP type 3 code 4)
		// and "packet too big" (ICMPv6 type 2) come in; for ICMP the local
		// port condition is the type and the remote port the code.
		if v6 {
			add("ICMPv6 packet too big in", accept, true, proto(ipprotoICMPv6), lport(2))
			// Neighbour discovery: router solicitation and advertisement,
			// neighbour solicitation and advertisement, redirect.
			for _, t := range []uint16{133, 134, 135, 136, 137} {
				add(fmt.Sprintf("ICMPv6 type %d out", t), connect, true, proto(ipprotoICMPv6), lport(t))
				add(fmt.Sprintf("ICMPv6 type %d in", t), accept, true, proto(ipprotoICMPv6), lport(t))
			}
		} else {
			add("ICMP fragmentation needed in", accept, true, proto(ipprotoICMP), lport(3), rport(4))
		}
		add("block all out", connect, false)
		add("block all in", accept, false)
	}
	// The blocks first, at fixed places (isolationActive looks for them);
	// what wins is decided by the weight, not by the order.
	slices.SortStableFunc(rules, func(a, b wfpRule) int {
		switch {
		case a.Permit == b.Permit:
			return 0
		case b.Permit:
			return -1
		}
		return 1
	})
	return rules
}

// wfpBlocks is the number of blocking rules: out and in, IPv4 and IPv6.
const wfpBlocks = 4

// ---- Reading the computer's configuration (plain text, tested everywhere)

// parseW32TimeServers reads the NtpServer value of the Windows Time
// service: "time.windows.com,0x9 pool.ntp.org,0x1".
func parseW32TimeServers(v string) []string {
	var out []string
	for _, f := range strings.Fields(v) {
		if name, _, _ := strings.Cut(f, ","); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// parseTimesyncd reads NTP= and FallbackNTP= of a timesyncd.conf (or a
// networkd link state file); defaults are the commented FallbackNTP= of the
// shipped file, which name the built-in servers.
func parseTimesyncd(text string) (servers, defaults []string) {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		commented := strings.HasPrefix(line, "#")
		k, v, ok := strings.Cut(strings.TrimLeft(line, "#"), "=")
		if !ok {
			continue
		}
		switch k = strings.TrimSpace(k); {
		case !commented && (k == "NTP" || k == "FallbackNTP"):
			servers = append(servers, strings.Fields(v)...)
		case commented && k == "FallbackNTP":
			defaults = append(defaults, strings.Fields(v)...)
		}
	}
	return servers, defaults
}

// parseNTPConf reads the server, pool and peer lines of a chrony or ntpd
// configuration (no reference clocks 127.127.x.x).
func parseNTPConf(text string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) >= 2 && (f[0] == "server" || f[0] == "pool" || f[0] == "peer") && !strings.HasPrefix(f[1], "127.127.") {
			out = append(out, f[1])
		}
	}
	return out
}

// parseDnsmasq reads the upstream servers of a dnsmasq configuration
// ("server=192.0.2.1", "server=/example.com/192.0.2.1", "server=192.0.2.1#53";
// other ports are left out) and its resolv-file= files.
func parseDnsmasq(text string) (servers []netip.Addr, resolvFiles []string) {
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "server", "rev-server":
			if i := strings.LastIndex(v, "/"); i >= 0 {
				v = v[i+1:]
			}
			v, _, _ = strings.Cut(v, "@") // source address or interface
			host, port, hasPort := strings.Cut(v, "#")
			if hasPort && port != "53" {
				continue
			}
			if a, err := netip.ParseAddr(host); err == nil {
				servers = append(servers, a)
			}
		case "resolv-file":
			if strings.HasPrefix(v, "/") {
				resolvFiles = append(resolvFiles, v)
			}
		}
	}
	return servers, resolvFiles
}

// parseUnboundForward reads the forward-addr lines of an unbound
// configuration ("forward-addr: 192.0.2.1", "...@53", "...#dns.example");
// other ports than 53 are left out.
func parseUnboundForward(text string) []netip.Addr {
	var out []netip.Addr
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		k, v, ok := strings.Cut(strings.TrimSpace(sc.Text()), ":")
		if !ok || strings.TrimSpace(k) != "forward-addr" {
			continue
		}
		v, _, _ = strings.Cut(strings.TrimSpace(v), "#")
		host, port, hasPort := strings.Cut(v, "@")
		if hasPort && port != "53" {
			continue
		}
		if a, err := netip.ParseAddr(strings.TrimSpace(host)); err == nil {
			out = append(out, a)
		}
	}
	return out
}

// isTunnelAdapter tells a VPN or tunnel adapter of Windows by its
// interface type (PPP 23, a virtual adapter 53 such as Wintun, a tunnel
// 131) or by the name of well-known VPN software.
func isTunnelAdapter(ifType uint32, description, friendlyName string) bool {
	switch ifType {
	case 23, 53, 131:
		return true
	}
	s := strings.ToLower(description + " " + friendlyName)
	for _, k := range []string{"wireguard", "wintun", "tap-windows", "tap-win32", "openvpn", "tailscale", "zerotier", "vpn",
		"anyconnect", "fortinet", "forticlient", "pangp", "globalprotect", "juniper", "pulse secure", "sonicwall", "netextender", "nordlynx"} {
		if strings.Contains(s, k) {
			return true
		}
	}
	return false
}

// isTunnelLink tells a VPN or tunnel interface of Linux: a tun/tap device
// (it has tun_flags), a link type without a hardware layer (none 65534:
// WireGuard, tun; PPP 512; IPIP 768, IP6IP6 769, SIT 776, GRE 778, IP6GRE
// 823) or a well-known name.
func isTunnelLink(name string, arphrd int, tunFlags bool) bool {
	if tunFlags {
		return true
	}
	switch arphrd {
	case 65534, 512, 768, 769, 776, 778, 823:
		return true
	}
	for _, p := range []string{"tun", "tap", "wg", "tailscale", "zt", "ppp", "ipsec", "vti", "nordlynx"} {
		if strings.HasPrefix(name, p) {
			return true
		}
	}
	return false
}
