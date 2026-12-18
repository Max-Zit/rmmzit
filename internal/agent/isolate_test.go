package agent

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

var testPolicy = NetPolicy{
	Servers: []netip.AddrPort{netip.MustParseAddrPort("192.0.2.10:8443"), netip.MustParseAddrPort("[2001:db8::10]:8443")},
	DNS:     []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")},
	NTP:     []netip.Addr{netip.MustParseAddr("192.0.2.123")},
	DHCP:    []netip.Addr{netip.MustParseAddr("192.0.2.67")},
}

func TestNftRuleset(t *testing.T) {
	got := nftRuleset(testPolicy)
	want := `table inet rmmzit_isolate
delete table inet rmmzit_isolate
table inet rmmzit_isolate {
	chain input {
		type filter hook input priority 0; policy drop;
		iif "lo" accept
		ip saddr 192.0.2.10 tcp sport 8443 ct state established accept
		ip6 saddr 2001:db8::10 tcp sport 8443 ct state established accept
		ip saddr 192.0.2.1 udp sport 53 ct state established accept
		ip saddr 192.0.2.1 tcp sport 53 ct state established accept
		ip6 saddr 2001:db8::1 udp sport 53 ct state established accept
		ip6 saddr 2001:db8::1 tcp sport 53 ct state established accept
		ip saddr 192.0.2.123 udp sport 123 ct state established accept
		udp sport 67 udp dport 68 accept
		udp sport 547 udp dport 546 accept
		icmpv6 type { nd-router-advert, nd-neighbor-solicit, nd-neighbor-advert, nd-redirect } accept
		ct state related meta l4proto { icmp, ipv6-icmp } accept
	}
	chain forward {
		type filter hook forward priority 0; policy drop;
	}
	chain output {
		type filter hook output priority 0; policy drop;
		oif "lo" accept
		meta skuid 0 ip daddr 192.0.2.10 tcp dport 8443 accept
		meta skuid 0 ip6 daddr 2001:db8::10 tcp dport 8443 accept
		ip daddr 192.0.2.1 udp dport 53 accept
		ip daddr 192.0.2.1 tcp dport 53 accept
		ip6 daddr 2001:db8::1 udp dport 53 accept
		ip6 daddr 2001:db8::1 tcp dport 53 accept
		ip daddr 192.0.2.123 udp dport 123 accept
		udp sport 68 udp dport 67 accept
		udp sport 546 udp dport 547 accept
		icmpv6 type { nd-router-solicit, nd-neighbor-solicit, nd-neighbor-advert } accept
	}
}
`
	if got != want {
		t.Errorf("ruleset:\n%s", got)
	}
	// Without DNS servers: no DNS rule at all (only loopback, such as a
	// local resolver).
	if r := nftRuleset(NetPolicy{Servers: testPolicy.Servers[:1]}); strings.Contains(r, "dport 53") {
		t.Error("DNS allowed without DNS servers")
	}
	// Without time servers: no NTP at all.
	if r := nftRuleset(NetPolicy{Servers: testPolicy.Servers[:1]}); strings.Contains(r, "123") {
		t.Error("NTP allowed without time servers")
	}
	if nftRelease != "table inet rmmzit_isolate\ndelete table inet rmmzit_isolate\n" {
		t.Error("release script")
	}
}

func TestWFPRules(t *testing.T) {
	rules := wfpRules(testPolicy, true)
	type row struct {
		layer  wfpGUID
		permit bool
		conds  int
	}
	byName := map[string]row{}
	order := map[wfpGUID][]bool{} // permit flags per layer in order
	for _, r := range rules {
		key := r.Name
		if r.Layer == wfpLayerConnectV6 || r.Layer == wfpLayerAcceptV6 {
			key += " v6"
		}
		if _, dup := byName[key]; dup {
			t.Errorf("rule %q twice", key)
		}
		byName[key] = row{r.Layer, r.Permit, len(r.Conds)}
		order[r.Layer] = append(order[r.Layer], r.Permit)
	}
	// Each of the four layers ends with one block-all filter without
	// conditions; everything before it permits.
	for _, l := range []wfpGUID{wfpLayerConnectV4, wfpLayerConnectV6, wfpLayerAcceptV4, wfpLayerAcceptV6} {
		p := order[l]
		if len(p) < 2 || p[len(p)-1] {
			t.Fatalf("layer %+v: %v", l, p)
		}
		for _, x := range p[:len(p)-1] {
			if !x {
				t.Errorf("layer %+v: a block before the end", l)
			}
		}
	}
	for _, r := range rules {
		if !r.Permit && len(r.Conds) != 0 {
			t.Errorf("block %q has conditions", r.Name)
		}
	}
	if wfpPermitWeight <= wfpBlockWeight {
		t.Error("permits do not outrank the blocks")
	}
	for name, want := range map[string]row{
		"RMMZit server 192.0.2.10:8443":        {wfpLayerConnectV4, true, 4},
		"RMMZit server [2001:db8::10]:8443 v6": {wfpLayerConnectV6, true, 4},
		"DNS 192.0.2.1":                        {wfpLayerConnectV4, true, 2},
		"DNS 2001:db8::1 v6":                   {wfpLayerConnectV6, true, 2},
		"NTP 192.0.2.123":                      {wfpLayerConnectV4, true, 3},
		"DHCP out 255.255.255.255":             {wfpLayerConnectV4, true, 4},
		"DHCP out 192.0.2.67":                  {wfpLayerConnectV4, true, 4},
		"DHCP in":                              {wfpLayerAcceptV4, true, 3},
		"DHCPv6 out ff02::1:2 v6":              {wfpLayerConnectV6, true, 4},
		"DHCPv6 in v6":                         {wfpLayerAcceptV6, true, 3},
		"ICMP fragmentation needed in":         {wfpLayerAcceptV4, true, 3},
		"ICMPv6 packet too big in v6":          {wfpLayerAcceptV6, true, 2},
		"loopback in v6":                       {wfpLayerAcceptV6, true, 1},
		"ICMPv6 type 135 in v6":                {wfpLayerAcceptV6, true, 2},
	} {
		if byName[name] != want {
			t.Errorf("%s: %+v, want %+v", name, byName[name], want)
		}
	}
	// The server permit: address, port, TCP and the agent's program.
	for _, r := range rules {
		if r.Name != "RMMZit server 192.0.2.10:8443" {
			continue
		}
		c := r.Conds
		if c[0].Field != wfpCondRemoteAddr || c[0].Addr != netip.MustParseAddr("192.0.2.10") || c[1].Field != wfpCondRemotePort || c[1].Num != 8443 ||
			c[2].Field != wfpCondProtocol || c[2].Num != ipprotoTCP || c[3].Field != wfpCondAppID || c[3].Kind != wfpValAppID {
			t.Errorf("server conditions %+v", c)
		}
	}
	// Without the program ID the server permit has three conditions.
	for _, r := range wfpRules(testPolicy, false) {
		for _, c := range r.Conds {
			if c.Kind == wfpValAppID {
				t.Error("app id without appID")
			}
		}
	}
	// DHCP out: UDP from the client port to the server port; the ICMP
	// error filters: type in the local port, code in the remote port; no
	// rule lets UDP 123 or DHCP go anywhere.
	for _, r := range rules {
		c := r.Conds
		switch r.Name {
		case "DHCP out 255.255.255.255":
			if c[0].Addr != netip.MustParseAddr("255.255.255.255") || c[1].Num != ipprotoUDP || c[2].Field != wfpCondRemotePort || c[2].Num != 67 || c[3].Field != wfpCondLocalPort || c[3].Num != 68 {
				t.Errorf("DHCP out %+v", c)
			}
		case "ICMP fragmentation needed in":
			if c[0].Num != ipprotoICMP || c[1].Field != wfpCondLocalPort || c[1].Num != 3 || c[2].Field != wfpCondRemotePort || c[2].Num != 4 {
				t.Errorf("ICMP %+v", c)
			}
		}
		hasAddr, hasPort := false, false
		for _, x := range c {
			hasAddr = hasAddr || x.Field == wfpCondRemoteAddr
			hasPort = hasPort || (x.Field == wfpCondRemotePort && (x.Num == 123 || x.Num == 67 || x.Num == 547))
		}
		if r.Layer == wfpLayerConnectV4 || r.Layer == wfpLayerConnectV6 {
			if hasPort && !hasAddr {
				t.Errorf("%s: NTP or DHCP to any address", r.Name)
			}
		}
	}
	for _, r := range wfpRules(NetPolicy{Servers: testPolicy.Servers}, true) {
		if strings.HasPrefix(r.Name, "NTP") {
			t.Error("NTP without time servers")
		}
	}
	if n := len(wfpRules(NetPolicy{Servers: make([]netip.AddrPort, maxServerAddrs), DNS: make([]netip.Addr, maxDNSServers), NTP: make([]netip.Addr, maxNTPAddrs), DHCP: make([]netip.Addr, maxDHCPServers)}, true)); n > wfpMaxFilters {
		t.Errorf("%d filters at the limits", n)
	}
	if wfpFilterKey(1) == wfpFilterKey(2) || wfpFilterKey(0) != wfpFilterBase || wfpFilterKey(258).Data4[6] != 1 || wfpFilterKey(258).Data4[7] != 2 {
		t.Error("filter keys")
	}
	g := mustGUID("c38d57d1-05a7-4c33-904f-7fbceee60e82")
	if g.Data1 != 0xc38d57d1 || g.Data2 != 0x05a7 || g.Data3 != 0x4c33 || g.Data4 != [8]byte{0x90, 0x4f, 0x7f, 0xbc, 0xee, 0xe6, 0x0e, 0x82} {
		t.Errorf("GUID %+v", g)
	}
}

func TestParseResolvConf(t *testing.T) {
	got := parseResolvConf("# comment\nnameserver 127.0.0.53\nnameserver 192.0.2.1\nsearch example.com\nnameserver fe80::1%eth0\nnameserver bad\n  nameserver 2001:db8::1 \n")
	clean := cleanDNS(append(got, netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("::ffff:192.0.2.2"), netip.IPv4Unspecified()))
	var s []string
	for _, a := range clean {
		s = append(s, a.String())
	}
	if strings.Join(s, " ") != "192.0.2.1 fe80::1 2001:db8::1 192.0.2.2" {
		t.Errorf("DNS servers %v", s)
	}
}

func TestServerHostPort(t *testing.T) {
	for in, want := range map[string]string{"https://rmm.example.com:8444": "rmm.example.com 8444", "https://rmm.example.com": "rmm.example.com 443",
		"https://[fd00::5]:8444": "fd00::5 8444"} {
		h, p, err := serverHostPort(in)
		if err != nil || h+" "+strconv.Itoa(int(p)) != want {
			t.Errorf("%s: %s %d %v", in, h, p, err)
		}
	}
}

// fakeFirewall records the rules instead of applying them.
type fakeFirewall struct {
	mu        sync.Mutex
	active    bool
	applied   []NetPolicy
	removes   int
	fail      error // Apply fails
	removeErr error // Remove fails
	activeErr error // Active fails
	onRemove  func()
}

func (f *fakeFirewall) ops() FirewallOps {
	return FirewallOps{
		Apply: func(p NetPolicy) error {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.fail != nil {
				return f.fail
			}
			f.applied, f.active = append(f.applied, p), true
			return nil
		},
		Remove: func() error {
			f.mu.Lock()
			defer f.mu.Unlock()
			f.removes++
			if f.onRemove != nil {
				f.onRemove()
			}
			if f.removeErr != nil {
				return f.removeErr
			}
			f.active = false
			return nil
		},
		Active: func() (bool, error) {
			f.mu.Lock()
			defer f.mu.Unlock()
			if f.activeErr != nil {
				return false, f.activeErr
			}
			return f.active, nil
		},
	}
}

func (f *fakeFirewall) applies() int { f.mu.Lock(); defer f.mu.Unlock(); return len(f.applied) }

func (f *fakeFirewall) last() NetPolicy {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.applied[len(f.applied)-1]
}

// fakeNet is what the fakes of the computer's network answer.
type fakeNet struct {
	mu      sync.Mutex
	dns     []netip.Addr
	ntp     []netip.Addr
	dhcp    []netip.Addr
	hosts   map[string][]netip.Addr
	local   []netip.Addr
	iface   string
	tunnel  bool
	lookups int
}

func (n *fakeNet) set(fn func(n *fakeNet)) { n.mu.Lock(); defer n.mu.Unlock(); fn(n) }

func fakeIsolation(t *testing.T) (*fakeFirewall, func() int) {
	f, _, msgs := fakeIsolationNet(t)
	return f, msgs
}

func fakeIsolationNet(t *testing.T) (*fakeFirewall, *fakeNet, func() int) {
	f := &fakeFirewall{}
	n := &fakeNet{
		dns:   []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("127.0.0.53")},
		ntp:   []netip.Addr{netip.MustParseAddr("192.0.2.123")},
		hosts: map[string][]netip.Addr{},
		local: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("192.0.2.50")},
		iface: "Ethernet",
	}
	oldF, oldM, oldD, oldT, oldH, oldL, oldA, oldC := Firewall, ShowMessage, DNSServers, TimeServers, DHCPServers, LookupHost, LocalAddrs, ConnInterface
	var mu sync.Mutex
	var msgs []string
	Firewall = f.ops()
	ShowMessage = func(m string) { mu.Lock(); msgs = append(msgs, m); mu.Unlock() }
	DNSServers = func() []netip.Addr { n.mu.Lock(); defer n.mu.Unlock(); return append([]netip.Addr(nil), n.dns...) }
	TimeServers = func(context.Context) []netip.Addr {
		n.mu.Lock()
		defer n.mu.Unlock()
		return append([]netip.Addr(nil), n.ntp...)
	}
	DHCPServers = func() []netip.Addr { n.mu.Lock(); defer n.mu.Unlock(); return append([]netip.Addr(nil), n.dhcp...) }
	LookupHost = func(_ context.Context, host string) ([]netip.Addr, error) {
		n.mu.Lock()
		defer n.mu.Unlock()
		n.lookups++
		if ips, ok := n.hosts[host]; ok {
			return ips, nil
		}
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	LocalAddrs = func() ([]netip.Addr, error) { n.mu.Lock(); defer n.mu.Unlock(); return n.local, nil }
	ConnInterface = func(netip.Addr) (string, bool, error) {
		n.mu.Lock()
		defer n.mu.Unlock()
		return n.iface, n.tunnel, nil
	}
	t.Cleanup(func() {
		Firewall, ShowMessage, DNSServers, TimeServers, DHCPServers, LookupHost, LocalAddrs, ConnInterface = oldF, oldM, oldD, oldT, oldH, oldL, oldA, oldC
	})
	return f, n, func() int { mu.Lock(); defer mu.Unlock(); return len(msgs) }
}

func testAgent(t *testing.T) *Agent {
	a := &Agent{Dir: t.TempDir(), Cfg: &Config{ServerURL: "https://192.0.2.10:8443"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	return a
}

func TestIsolationStateFile(t *testing.T) {
	dir := t.TempDir()
	if st, err := loadIsolation(dir); st != nil || err != nil {
		t.Fatal("state without a file", st, err)
	}
	in := &isolationState{Isolated: true, Since: time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC), Message: "Ransomware suspected", Servers: []string{"192.0.2.10:8443"}}
	if err := saveIsolation(dir, in); err != nil {
		t.Fatal(err)
	}
	out, err := loadIsolation(dir)
	if err != nil || !out.Since.Equal(in.Since) || out.Message != in.Message || out.Servers[0] != in.Servers[0] || !out.Isolated {
		t.Fatal(out, err)
	}
	if err := removeIsolationFile(dir); err != nil {
		t.Fatal(err)
	}
	if err := removeIsolationFile(dir); err != nil {
		t.Fatal("second remove:", err)
	}
	_ = os.WriteFile(filepath.Join(dir, isolationFile), []byte("{"), 0o600)
	if _, err := loadIsolation(dir); err == nil {
		t.Fatal("broken file read")
	}
}

func TestIsolateRelease(t *testing.T) {
	f, msgs := fakeIsolation(t)
	a := testAgent(t)
	conn := netip.MustParseAddrPort("198.51.100.7:3128") // a proxy
	a.connAddr.Store(&conn)
	ctx := context.Background()

	if _, err := a.isolate(ctx, json.RawMessage(`{"message":"`+strings.Repeat("x", 501)+`"}`)); err == nil {
		t.Fatal("long message accepted")
	}
	if _, err := a.isolate(ctx, json.RawMessage(`{"other":1}`)); err == nil {
		t.Fatal("unknown field accepted")
	}
	out, err := a.isolate(ctx, json.RawMessage(`{"message":"Please call IT."}`))
	if err != nil {
		t.Fatal(err)
	}
	res := out.(proto.Isolation)
	if !res.Isolated || res.Since.IsZero() || len(res.Allowed) == 0 {
		t.Fatalf("%+v", res)
	}
	p := f.applied[0]
	if len(p.Servers) != 2 || p.Servers[0] != conn || p.Servers[1] != netip.MustParseAddrPort("192.0.2.10:8443") {
		t.Errorf("servers %v", p.Servers)
	}
	if len(p.DNS) != 1 || p.DNS[0] != netip.MustParseAddr("192.0.2.1") {
		t.Errorf("DNS %v", p.DNS)
	}
	st, _ := loadIsolation(a.Dir)
	if st == nil || !st.Isolated || st.Message != "Please call IT." || len(st.Servers) != 2 {
		t.Fatalf("state %+v", st)
	}
	if r := a.isolationReport(); r == nil || !r.Isolated || !r.Since.Equal(res.Since) || r.Allowed != nil {
		t.Errorf("report %+v", r)
	}
	waitUntil(t, func() bool { return msgs() == 1 })

	// Isolating again keeps the start time.
	out, _ = a.isolate(ctx, json.RawMessage(`{}`))
	if !out.(proto.Isolation).Since.Equal(res.Since) {
		t.Error("since changed")
	}

	// A manual removal shows in the report.
	f.mu.Lock()
	f.active = false
	f.mu.Unlock()
	a.refreshIsolation()
	if r := a.isolationReport(); r.Isolated {
		t.Error("missing rules reported as isolated")
	}
	f.mu.Lock()
	f.active = true
	f.mu.Unlock()

	if _, err := a.release(); err != nil {
		t.Fatal(err)
	}
	if f.active || f.removes != 1 {
		t.Error("rules not removed")
	}
	if st, _ := loadIsolation(a.Dir); st != nil {
		t.Error("state file left")
	}
	a.refreshIsolation()
	if r := a.isolationReport(); r == nil || r.Isolated {
		t.Errorf("report after release %+v", r)
	}
}

func TestIsolateFailsCleanly(t *testing.T) {
	f, _ := fakeIsolation(t)
	f.fail = errors.New("nft: not installed")
	a := testAgent(t)
	if _, err := a.isolate(context.Background(), json.RawMessage(`{}`)); err == nil || !strings.Contains(err.Error(), "not isolated") {
		t.Fatal(err)
	}
	if st, _ := loadIsolation(a.Dir); st != nil {
		t.Error("state written after a failure")
	}
	if a.isolationReport() != nil {
		t.Error("state reported after a failure")
	}
}

// The recorded isolation comes back at the start, before connecting, with
// the stored addresses.
func TestRestoreIsolation(t *testing.T) {
	f, _ := fakeIsolation(t)
	a := testAgent(t)
	a.Cfg.ServerURL = "https://rmm.invalid:8443"
	since := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	if err := saveIsolation(a.Dir, &isolationState{Isolated: true, Since: since, Servers: []string{"192.0.2.10:8443"}}); err != nil {
		t.Fatal(err)
	}
	if !a.restoreIsolation(context.Background()) {
		t.Fatal("not restored")
	}
	if len(f.applied) == 0 || f.applied[0].Servers[0] != netip.MustParseAddrPort("192.0.2.10:8443") {
		t.Fatalf("applied %+v", f.applied)
	}
	if r := a.isolationReport(); r == nil || !r.Isolated || !r.Since.Equal(since) {
		t.Errorf("report %+v", r)
	}

	// Nothing recorded: nothing applied.
	f2, _ := fakeIsolation(t)
	b := testAgent(t)
	if !b.restoreIsolation(context.Background()) || len(f2.applied) != 0 || b.isolationReport() != nil {
		t.Error("applied without a record")
	}

	// A failure is retried later.
	f2.fail = errors.New("busy")
	_ = saveIsolation(b.Dir, &isolationState{Isolated: true, Since: since, Servers: []string{"192.0.2.10:8443"}})
	if b.restoreIsolation(context.Background()) {
		t.Error("failure reported as done")
	}
}

// Uninstalling the agent (Forget) ends the isolation.
func TestForgetReleases(t *testing.T) {
	f, _ := fakeIsolation(t)
	dir := t.TempDir()
	f.active = true
	_ = saveIsolation(dir, &isolationState{Isolated: true})
	if err := Forget(dir); err != nil {
		t.Fatal(err)
	}
	if f.active || f.removes != 1 {
		t.Error("isolation left")
	}
	if st, _ := loadIsolation(dir); st != nil {
		t.Error("state file left")
	}
	// Not isolated: no removal.
	if err := Forget(t.TempDir()); err != nil || f.removes != 1 {
		t.Error("removal without isolation", err)
	}
}

func waitUntil(t *testing.T, ok func() bool) {
	t.Helper()
	for i := 0; i < 200 && !ok(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !ok() {
		t.Fatal("timed out")
	}
}
