package agent

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"sort"
	"strconv"
	"strings"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Listening ports for the inventory: TCP sockets in the listening state and
// bound UDP sockets, with the program that owns them. Windows reads the
// tables of the IP helper (GetExtendedTcpTable, GetExtendedUdpTable),
// Linux /proc/net/{tcp,tcp6,udp,udp6}. The parsers here are plain
// functions, so they are tested on every system.

// sockEntry is one socket as the system lists it.
type sockEntry struct {
	Proto string // tcp, udp
	Addr  netip.Addr
	Port  uint16
	PID   uint32 // Windows
	Inode uint64 // Linux
}

// listenList sorts the ports (protocol, port, address, program), drops
// repeats and keeps at most proto.MaxListeningPorts.
func listenList(in []proto.ListenPort) []proto.ListenPort {
	sort.Slice(in, func(i, j int) bool {
		a, b := in[i], in[j]
		if a.Proto != b.Proto {
			return a.Proto < b.Proto
		}
		if a.Port != b.Port {
			return a.Port < b.Port
		}
		if a.Address != b.Address {
			return a.Address < b.Address
		}
		return a.Process < b.Process
	})
	out := make([]proto.ListenPort, 0, min(len(in), proto.MaxListeningPorts))
	for i, p := range in {
		if i > 0 && p == in[i-1] {
			continue
		}
		if len(out) == proto.MaxListeningPorts {
			break
		}
		out = append(out, p)
	}
	return out
}

// stoppedList sorts the names of stopped services and keeps at most
// proto.MaxInventoryStopped; never nil (an empty list says "none").
func stoppedList(in []string) []string {
	out := append([]string{}, in...)
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i]) < strings.ToLower(out[j]) })
	if len(out) > proto.MaxInventoryStopped {
		out = out[:proto.MaxInventoryStopped]
	}
	return out
}

// addrText is the address as the inventory shows it.
func addrText(a netip.Addr) string {
	if !a.IsValid() {
		return ""
	}
	return a.WithZone("").String()
}

// ---- Linux: /proc/net

// procNetState: TCP_LISTEN for TCP; for UDP TCP_CLOSE, the state of a
// bound socket that is not connected to one peer.
const (
	procTCPListen = "0A"
	procUDPBound  = "07"
)

// parseProcNet reads /proc/net/tcp, tcp6, udp or udp6 (protocol tcp or
// udp): the listening TCP sockets or the bound UDP sockets with their
// inode. Addresses are words in the byte order of the machine.
func parseProcNet(data []byte, protocol string) []sockEntry {
	want := procTCPListen
	if protocol == "udp" {
		want = procUDPBound
	}
	var out []sockEntry
	for i, line := range bytes.Split(data, []byte("\n")) {
		f := strings.Fields(string(line))
		if i == 0 || len(f) < 10 || f[3] != want {
			continue // the header, or not listening
		}
		host, port, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		addr, ok := procNetAddr(host)
		p, err := strconv.ParseUint(port, 16, 16)
		inode, err2 := strconv.ParseUint(f[9], 10, 64)
		if !ok || err != nil || err2 != nil {
			continue
		}
		if protocol == "tcp" && p == 0 {
			continue
		}
		out = append(out, sockEntry{Proto: protocol, Addr: addr, Port: uint16(p), Inode: inode}) // #nosec G115 -- parsed with 16 bits
	}
	return out
}

// procNetAddr decodes an address of /proc/net: 8 (IPv4) or 32 (IPv6) hex
// digits, 32-bit words printed in the machine's byte order.
func procNetAddr(s string) (netip.Addr, bool) {
	b, err := hex.DecodeString(s)
	if err != nil || (len(b) != 4 && len(b) != 16) {
		return netip.Addr{}, false
	}
	raw := make([]byte, len(b))
	for i := 0; i < len(b); i += 4 {
		binary.NativeEndian.PutUint32(raw[i:], binary.BigEndian.Uint32(b[i:]))
	}
	if len(raw) == 4 {
		return netip.AddrFrom4([4]byte(raw)), true
	}
	return netip.AddrFrom16([16]byte(raw)).Unmap(), true
}

// socketInode reads the inode of a "socket:[12345]" link in /proc/PID/fd.
func socketInode(link string) (uint64, bool) {
	s, ok := strings.CutPrefix(link, "socket:[")
	if !ok || !strings.HasSuffix(s, "]") {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimSuffix(s, "]"), 10, 64)
	return n, err == nil
}

// ---- Windows: the IP helper tables

// Row sizes of MIB_TCPROW_OWNER_PID, MIB_TCP6ROW_OWNER_PID,
// MIB_UDPROW_OWNER_PID and MIB_UDP6ROW_OWNER_PID.
const (
	winTCP4Row = 24
	winTCP6Row = 56
	winUDP4Row = 12
	winUDP6Row = 28
)

// parseWinTable reads a MIB_*TABLE_OWNER_PID buffer: a 32-bit count, then
// the rows (the TCP tables asked for hold listening sockets only).
func parseWinTable(buf []byte, protocol string, v6 bool) []sockEntry {
	if len(buf) < 4 {
		return nil
	}
	row := map[bool]map[string]int{false: {"tcp": winTCP4Row, "udp": winUDP4Row}, true: {"tcp": winTCP6Row, "udp": winUDP6Row}}[v6][protocol]
	if row == 0 {
		return nil
	}
	n := int(binary.LittleEndian.Uint32(buf))
	if n < 0 || n > (len(buf)-4)/row {
		n = (len(buf) - 4) / row // never read past the buffer
	}
	port := func(b []byte) uint16 { return uint16(b[0])<<8 | uint16(b[1]) } // network byte order in the low word
	out := make([]sockEntry, 0, n)
	for i := 0; i < n; i++ {
		r := buf[4+i*row : 4+(i+1)*row]
		e := sockEntry{Proto: protocol}
		switch {
		case !v6 && protocol == "tcp": // state, local addr, local port, remote addr, remote port, pid
			e.Addr, e.Port, e.PID = netip.AddrFrom4([4]byte(r[4:8])), port(r[8:12]), binary.LittleEndian.Uint32(r[20:24])
		case v6 && protocol == "tcp": // local addr[16], scope, local port, remote addr[16], scope, remote port, state, pid
			e.Addr, e.Port, e.PID = netip.AddrFrom16([16]byte(r[0:16])), port(r[20:24]), binary.LittleEndian.Uint32(r[52:56])
		case !v6: // local addr, local port, pid
			e.Addr, e.Port, e.PID = netip.AddrFrom4([4]byte(r[0:4])), port(r[4:8]), binary.LittleEndian.Uint32(r[8:12])
		default: // local addr[16], scope, local port, pid
			e.Addr, e.Port, e.PID = netip.AddrFrom16([16]byte(r[0:16])), port(r[20:24]), binary.LittleEndian.Uint32(r[24:28])
		}
		out = append(out, e)
	}
	return out
}
