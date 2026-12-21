package agent

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
)

// hexWords prints an address the way /proc/net does: 32-bit words in the
// byte order of the machine.
func hexWords(a netip.Addr) string {
	b := a.AsSlice()
	var sb strings.Builder
	for i := 0; i < len(b); i += 4 {
		fmt.Fprintf(&sb, "%08X", binary.NativeEndian.Uint32(b[i:]))
	}
	return sb.String()
}

func TestParseProcNet(t *testing.T) {
	lo, any4 := netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("0.0.0.0")
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: " + hexWords(any4) + ":0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1001 1 0000000000000000 100 0 0 10 0\n" +
		"   1: " + hexWords(lo) + ":0277 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1002 1 0000000000000000 100 0 0 10 0\n" +
		"   2: " + hexWords(lo) + ":C350 " + hexWords(lo) + ":0016 01 00000000:00000000 00:00000000 00000000  1000        0 1003 1 0000000000000000 20 4 30 10 -1\n" +
		"   3: garbage\n"
	got := parseProcNet([]byte(tcp), "tcp")
	want := []sockEntry{{Proto: "tcp", Addr: any4, Port: 22, Inode: 1001}, {Proto: "tcp", Addr: lo, Port: 631, Inode: 1002}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tcp: %+v", got)
	}

	v6 := netip.MustParseAddr("2001:db8::1")
	udp6 := "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode ref pointer drops\n" +
		"  10: " + hexWords(netip.IPv6Unspecified()) + ":0222 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000     0        0 2001 2 0000000000000000 0\n" +
		"  11: " + hexWords(v6) + ":14E9 00000000000000000000000000000000:0000 07 00000000:00000000 00:00000000 00000000   108        0 2002 2 0000000000000000 0\n" +
		"  12: " + hexWords(v6) + ":D431 " + hexWords(v6) + ":0035 01 00000000:00000000 00:00000000 00000000   108        0 2003 2 0000000000000000 0\n"
	got = parseProcNet([]byte(udp6), "udp")
	want = []sockEntry{{Proto: "udp", Addr: netip.IPv6Unspecified(), Port: 546, Inode: 2001}, {Proto: "udp", Addr: v6, Port: 5353, Inode: 2002}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("udp6: %+v", got)
	}
	if addrText(got[0].Addr) != "::" || addrText(got[1].Addr) != "2001:db8::1" {
		t.Fatal(addrText(got[0].Addr), addrText(got[1].Addr))
	}
	if parseProcNet(nil, "tcp") != nil || parseProcNet([]byte("header\n 0: zz:0016 00:0 0A a b c d e 5\n"), "tcp") != nil {
		t.Fatal("garbage parsed")
	}
}

func TestSocketInode(t *testing.T) {
	if n, ok := socketInode("socket:[12345]"); !ok || n != 12345 {
		t.Fatal(n, ok)
	}
	for _, s := range []string{"pipe:[1]", "socket:[x]", "socket:[1", "/dev/null", ""} {
		if _, ok := socketInode(s); ok {
			t.Errorf("%q read as a socket", s)
		}
	}
}

func TestParseWinTable(t *testing.T) {
	le := binary.LittleEndian
	table := func(rows ...[]byte) []byte {
		b := le.AppendUint32(nil, uint32(len(rows)))
		for _, r := range rows {
			b = append(b, r...)
		}
		return b
	}
	port := func(p uint16) []byte { return []byte{byte(p >> 8), byte(p), 0, 0} }
	pid := func(p uint32) []byte { return le.AppendUint32(nil, p) }
	cat := func(parts ...[]byte) []byte {
		var b []byte
		for _, p := range parts {
			b = append(b, p...)
		}
		return b
	}
	zero := func(n int) []byte { return make([]byte, n) }

	// TCP IPv4: state, local, port, remote, remote port, pid.
	tcp4 := table(cat(pid(2), []byte{0, 0, 0, 0}, port(445), zero(4), zero(4), pid(4)),
		cat(pid(2), []byte{127, 0, 0, 1}, port(8443), zero(4), zero(4), pid(1234)))
	got := parseWinTable(tcp4, "tcp", false)
	want := []sockEntry{{Proto: "tcp", Addr: netip.MustParseAddr("0.0.0.0"), Port: 445, PID: 4}, {Proto: "tcp", Addr: netip.MustParseAddr("127.0.0.1"), Port: 8443, PID: 1234}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("tcp4: %+v", got)
	}
	// TCP IPv6: local[16], scope, port, remote[16], scope, port, state, pid.
	v6 := netip.MustParseAddr("fe80::1")
	tcp6 := table(cat(v6.AsSlice(), zero(4), port(3389), zero(16), zero(4), zero(4), pid(2), pid(900)))
	if got := parseWinTable(tcp6, "tcp", true); !reflect.DeepEqual(got, []sockEntry{{Proto: "tcp", Addr: v6, Port: 3389, PID: 900}}) {
		t.Fatalf("tcp6: %+v", got)
	}
	// UDP IPv4: local, port, pid; UDP IPv6: local[16], scope, port, pid.
	udp4 := table(cat([]byte{192, 0, 2, 5}, port(53), pid(77)))
	if got := parseWinTable(udp4, "udp", false); !reflect.DeepEqual(got, []sockEntry{{Proto: "udp", Addr: netip.MustParseAddr("192.0.2.5"), Port: 53, PID: 77}}) {
		t.Fatalf("udp4: %+v", got)
	}
	udp6 := table(cat(netip.IPv6Unspecified().AsSlice(), zero(4), port(5355), pid(1500)))
	if got := parseWinTable(udp6, "udp", true); !reflect.DeepEqual(got, []sockEntry{{Proto: "udp", Addr: netip.IPv6Unspecified(), Port: 5355, PID: 1500}}) {
		t.Fatalf("udp6: %+v", got)
	}
	// A count beyond the buffer reads only the rows that are there.
	short := append(le.AppendUint32(nil, 1000), cat([]byte{10, 0, 0, 1}, port(1), pid(1))...)
	if got := parseWinTable(short, "udp", false); len(got) != 1 {
		t.Fatalf("short table: %+v", got)
	}
	if parseWinTable(nil, "tcp", false) != nil || parseWinTable([]byte{1, 0, 0, 0}, "icmp", false) != nil {
		t.Fatal("bad input parsed")
	}
}

func TestListenList(t *testing.T) {
	in := []proto.ListenPort{
		{Proto: "udp", Port: 53, Address: "0.0.0.0", Process: "dns"},
		{Proto: "tcp", Port: 443, Address: "::", Process: "web"},
		{Proto: "tcp", Port: 22, Address: "0.0.0.0", Process: "sshd"},
		{Proto: "tcp", Port: 443, Address: "0.0.0.0", Process: "web"},
		{Proto: "tcp", Port: 22, Address: "0.0.0.0", Process: "sshd"},
	}
	got := listenList(in)
	want := []proto.ListenPort{
		{Proto: "tcp", Port: 22, Address: "0.0.0.0", Process: "sshd"},
		{Proto: "tcp", Port: 443, Address: "0.0.0.0", Process: "web"},
		{Proto: "tcp", Port: 443, Address: "::", Process: "web"},
		{Proto: "udp", Port: 53, Address: "0.0.0.0", Process: "dns"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	var many []proto.ListenPort
	for i := range 800 {
		many = append(many, proto.ListenPort{Proto: "udp", Port: uint16(60000 - i), Address: "0.0.0.0"})
	}
	if got := listenList(many); len(got) != proto.MaxListeningPorts || got[0].Port != 59201 {
		t.Fatalf("cap: %d, first %d", len(got), got[0].Port)
	}
	if got := listenList(nil); got == nil || len(got) != 0 {
		t.Fatal("no ports must be an empty list")
	}
}

func TestStoppedList(t *testing.T) {
	if got := stoppedList([]string{"b", "A", "c"}); !reflect.DeepEqual(got, []string{"A", "b", "c"}) {
		t.Fatal(got)
	}
	var many []string
	for i := range 150 {
		many = append(many, fmt.Sprintf("svc%03d", i))
	}
	if got := stoppedList(many); len(got) != proto.MaxInventoryStopped {
		t.Fatal(len(got))
	}
	if got := stoppedList(nil); got == nil {
		t.Fatal("none must be an empty list")
	}
}
