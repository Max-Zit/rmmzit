package agent

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, x := range s {
		out = append(out, netip.MustParseAddr(x))
	}
	return out
}

func aps(s ...string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, x := range s {
		out = append(out, netip.MustParseAddrPort(x))
	}
	return out
}

// isolatedAgent is an agent with a server name and a recorded isolation.
func isolatedAgent(t *testing.T, st *isolationState) *Agent {
	t.Helper()
	a := testAgent(t)
	a.Cfg.ServerURL = "https://rmm.example.test:8443"
	st.Isolated = true
	if st.Since.IsZero() {
		st.Since = time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	}
	if err := saveIsolation(a.Dir, st); err != nil {
		t.Fatal(err)
	}
	return a
}

// A restart before DHCP: no DNS servers are known yet, but the ones in
// force stay allowed; later ones are added in one step, and a repeated
// check with the same addresses changes nothing (1b, 1c).
func TestRestoreKeepsDNSAndAdds(t *testing.T) {
	f, n, _ := fakeIsolationNet(t)
	n.set(func(n *fakeNet) { n.dns = nil })
	a := isolatedAgent(t, &isolationState{Servers: []string{"192.0.2.10:8443"}, DNS: []string{"192.0.2.1"}, NTP: []string{"192.0.2.123"}})
	if !a.restoreIsolation(context.Background()) {
		t.Fatal("not restored")
	}
	p := f.last()
	if !sameSet(p.DNS, addrs("192.0.2.1")) || !sameSet(p.Servers, aps("192.0.2.10:8443")) || !sameSet(p.NTP, addrs("192.0.2.123")) {
		t.Fatalf("restored %+v", p)
	}
	applied := f.applies()

	// DHCP brings a new DNS server and the name resolves: both are added,
	// the old ones stay.
	n.set(func(n *fakeNet) {
		n.dns = addrs("198.51.100.53")
		n.hosts["rmm.example.test"] = addrs("192.0.2.10")
	})
	a.keepIsolation(context.Background(), true, false)
	if f.applies() != applied+1 {
		t.Fatalf("applied %d times, want %d", f.applies(), applied+1)
	}
	p = f.last()
	if !sameSet(p.DNS, addrs("198.51.100.53", "192.0.2.1")) || !sameSet(p.NTP, addrs("192.0.2.123")) {
		t.Errorf("after DHCP %+v", p)
	}
	st, _ := loadIsolation(a.Dir)
	if !sameSet(st.policy().DNS, p.DNS) || !st.Since.Equal(time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)) {
		t.Errorf("state %+v", st)
	}
	// The same addresses in another order: nothing to do (sets, not lengths).
	n.set(func(n *fakeNet) { n.dns = addrs("192.0.2.1", "198.51.100.53") })
	a.keepIsolation(context.Background(), true, false)
	if f.applies() != applied+1 {
		t.Error("applied again without a new address")
	}
	// DNS servers going away do not shrink the rules.
	n.set(func(n *fakeNet) { n.dns = nil })
	a.keepIsolation(context.Background(), true, false)
	if f.applies() != applied+1 {
		t.Error("applied again after DNS servers went away")
	}
}

// A changed server address (or another one behind split-horizon DNS) is
// added and the old one kept; the same number of different addresses is a
// change too (2, 7).
func TestKeepIsolationServerAddressChanges(t *testing.T) {
	f, n, _ := fakeIsolationNet(t)
	a := isolatedAgent(t, &isolationState{Servers: []string{"192.0.2.10:8443"}})
	n.set(func(n *fakeNet) { n.hosts["rmm.example.test"] = addrs("192.0.2.10") })
	a.restoreIsolation(context.Background())
	applied := f.applies()

	n.set(func(n *fakeNet) { n.hosts["rmm.example.test"] = addrs("203.0.113.20") })
	a.keepIsolation(context.Background(), true, false)
	if f.applies() != applied+1 || !sameSet(f.last().Servers, aps("203.0.113.20:8443", "192.0.2.10:8443")) {
		t.Fatalf("after the change: %d %+v", f.applies(), f.last().Servers)
	}
	// Same length, other address: still a change (the old check compared
	// lengths only).
	if sameSet(aps("192.0.2.10:8443", "203.0.113.20:8443"), aps("192.0.2.10:8443", "203.0.113.21:8443")) {
		t.Error("different sets of the same length counted as equal")
	}
	// Beyond the limit the newest addresses win.
	var many []netip.Addr
	for i := range 20 {
		many = append(many, netip.AddrFrom4([4]byte{198, 51, 100, byte(i + 1)}))
	}
	n.set(func(n *fakeNet) { n.hosts["rmm.example.test"] = many })
	a.keepIsolation(context.Background(), true, false)
	if s := f.last().Servers; len(s) != maxServerAddrs || s[0] != netip.MustParseAddrPort("198.51.100.1:8443") {
		t.Errorf("at the limit: %v", s)
	}
}

// Rules removed outside RMMZit are not set again by the periodic check.
func TestKeepIsolationLeavesRemovedRules(t *testing.T) {
	f, n, _ := fakeIsolationNet(t)
	a := isolatedAgent(t, &isolationState{Servers: []string{"192.0.2.10:8443"}})
	a.restoreIsolation(context.Background())
	applied := f.applies()
	f.mu.Lock()
	f.active = false
	f.mu.Unlock()
	n.set(func(n *fakeNet) { n.dns = addrs("198.51.100.53") })
	a.keepIsolation(context.Background(), true, false)
	if f.applies() != applied {
		t.Error("rules removed outside RMMZit were set again")
	}
	a.refreshIsolation()
	if r := a.isolationReport(); r.Isolated || !strings.Contains(r.Error, "missing") || r.Since.IsZero() {
		t.Errorf("report %+v", r)
	}
}

// A failed re-apply at the start is reported as "requested but not in
// force" (not as released) and tried again until it works (9).
func TestRestoreFailureReported(t *testing.T) {
	f, _, _ := fakeIsolationNet(t)
	f.fail = errors.New("nft: not installed")
	a := isolatedAgent(t, &isolationState{Servers: []string{"192.0.2.10:8443"}})
	if a.restoreIsolation(context.Background()) {
		t.Fatal("failure reported as done")
	}
	r := a.isolationReport()
	if r == nil || r.Isolated || r.Since.IsZero() || !strings.Contains(r.Error, "not in force") || !strings.Contains(r.Error, "nft: not installed") {
		t.Fatalf("report %+v", r)
	}
	a.refreshIsolation()
	if r := a.isolationReport(); r.Isolated || !strings.Contains(r.Error, "nft: not installed") {
		t.Errorf("after refresh %+v", r)
	}
	// The next check (after a failed connection) tries again.
	f.mu.Lock()
	f.fail = nil
	f.mu.Unlock()
	a.keepIsolation(context.Background(), true, false)
	a.refreshIsolation()
	if r := a.isolationReport(); !r.Isolated || r.Error != "" {
		t.Errorf("after the retry %+v", r)
	}
}

// fakeDialer answers host names with a DNS error and dials IP addresses
// with real.
type fakeDialer struct {
	dialed []string
	real   dialFunc
}

func (d *fakeDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.dialed = append(d.dialed, addr)
	host, _, _ := net.SplitHostPort(addr)
	if _, err := netip.ParseAddr(host); err != nil {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	if d.real != nil {
		return d.real(ctx, network, addr)
	}
	return nil, errors.New("refused")
}

// While isolated, a server name that does not resolve is dialed at the
// recorded addresses; nothing else changes (1a).
func TestFallbackDial(t *testing.T) {
	dir := t.TempDir()
	url := "https://rmm.example.test:8443"
	d := &fakeDialer{}
	dial := fallbackDial(dir, url, d.dial)
	ctx := context.Background()

	// Not isolated: the DNS error stays.
	var dnsErr *net.DNSError
	if _, err := dial(ctx, "tcp", "rmm.example.test:8443"); !errors.As(err, &dnsErr) || len(d.dialed) != 1 {
		t.Fatalf("not isolated: %v %v", err, d.dialed)
	}
	_ = saveIsolation(dir, &isolationState{Isolated: true, Servers: []string{"198.51.100.7:3128", "192.0.2.10:8443", "192.0.2.11:8443"}})
	d.dialed = nil
	if _, err := dial(ctx, "tcp", "rmm.example.test:8443"); !errors.As(err, &dnsErr) {
		t.Fatalf("the name's error is not kept: %v", err)
	}
	if strings.Join(d.dialed, " ") != "rmm.example.test:8443 192.0.2.10:8443 192.0.2.11:8443" {
		t.Errorf("dialed %v (only the server port, not the proxy)", d.dialed)
	}
	// Another host (a proxy name) or port: no fallback.
	for _, addr := range []string{"proxy.example.test:8443", "rmm.example.test:443"} {
		d.dialed = nil
		_, _ = dial(ctx, "tcp", addr)
		if len(d.dialed) != 1 {
			t.Errorf("%s: fallback %v", addr, d.dialed)
		}
	}
	// Errors other than DNS: no fallback.
	d.dialed = nil
	other := fallbackDial(dir, url, func(context.Context, string, string) (net.Conn, error) {
		d.dialed = append(d.dialed, "x")
		return nil, errors.New("timeout")
	})
	if _, err := other(ctx, "tcp", "rmm.example.test:8443"); err == nil || len(d.dialed) != 1 {
		t.Error("fallback after a non-DNS error")
	}
}

// Over the fallback, TLS still names the server and the pin is checked:
// a wrong pin fails exactly as on a normal connection (1a).
func TestFallbackDialKeepsTLS(t *testing.T) {
	var sni, host string
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { host = r.Host }))
	srv.TLS = &tls.Config{GetConfigForClient: func(h *tls.ClientHelloInfo) (*tls.Config, error) { sni = h.ServerName; return nil, nil }}
	srv.StartTLS()
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port
	dir := t.TempDir()
	url := "https://rmm.example.test:" + strconv.Itoa(port)
	_ = saveIsolation(dir, &isolationState{Isolated: true, Servers: []string{"127.0.0.1:" + strconv.Itoa(port)}})
	sum := sha256.Sum256(srv.Certificate().Raw)
	client := func(pin string) *http.Client {
		hc := httpClient(pinnedTLS(pin, tls.Certificate{}))
		d := &fakeDialer{real: (&net.Dialer{Timeout: 5 * time.Second}).DialContext}
		hc.Transport.(*http.Transport).DialContext = fallbackDial(dir, url, d.dial)
		hc.Transport.(*http.Transport).Proxy = nil
		return hc
	}
	resp, err := client(hex.EncodeToString(sum[:])).Get(url + "/x")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if sni != "rmm.example.test" || host != "rmm.example.test:"+strconv.Itoa(port) {
		t.Errorf("SNI %q, Host %q", sni, host)
	}
	if _, err := client(strings.Repeat("00", 32)).Get(url + "/x"); !errors.Is(err, ErrPinMismatch) {
		t.Errorf("wrong pin: %v", err)
	}
}

// A device removed in the console: the pinned server answers "unknown
// agent", and the isolation ends (3b). Without an isolation nothing is
// touched.
func TestReleaseUnknown(t *testing.T) {
	f, _, _ := fakeIsolationNet(t)
	a := testAgent(t)
	a.releaseUnknown()
	if f.removes != 0 {
		t.Fatal("removed without an isolation")
	}
	if _, err := a.isolate(context.Background(), json.RawMessage(`{}`)); err != nil {
		t.Fatal(err)
	}
	a.releaseUnknown()
	if f.removes != 1 || f.active {
		t.Error("isolation not released")
	}
	if st, _ := loadIsolation(a.Dir); st != nil {
		t.Error("state file left")
	}
}

// Release: the state file goes before the rules; when the rules stay, it
// is written back (12).
func TestReleaseOrder(t *testing.T) {
	f, _, _ := fakeIsolationNet(t)
	a := testAgent(t)
	if _, err := a.isolate(context.Background(), json.RawMessage(`{"message":"m"}`)); err != nil {
		t.Fatal(err)
	}
	fileAtRemove := true
	f.onRemove = func() {
		_, err := os.Stat(filepath.Join(a.Dir, isolationFile))
		fileAtRemove = err == nil
	}
	f.removeErr = errors.New("busy")
	if _, err := a.release(); err == nil {
		t.Fatal("failed release reported as done")
	}
	if fileAtRemove {
		t.Error("the state file was still there while the rules were removed")
	}
	if st, _ := loadIsolation(a.Dir); st == nil || !st.Isolated || st.Message != "m" {
		t.Errorf("state not written back: %+v", st)
	}
	f.removeErr = nil
	if _, err := a.release(); err != nil {
		t.Fatal(err)
	}
	if st, _ := loadIsolation(a.Dir); st != nil {
		t.Error("state left after release")
	}
}

// The local command: release removes rules and state, also when the rules
// cannot be checked; status names both (4).
func TestReleaseIsolationLocal(t *testing.T) {
	f, _, _ := fakeIsolationNet(t)
	dir := t.TempDir()
	if msg, err := ReleaseIsolation(dir); err != nil || !strings.Contains(msg, "nothing to do") || f.removes != 0 {
		t.Fatalf("not isolated: %q %v %d", msg, err, f.removes)
	}
	if s := IsolationStatus(dir); !strings.Contains(s, "none (no isolation requested)") || !strings.Contains(s, "firewall rules: none") {
		t.Errorf("status %q", s)
	}
	_ = saveIsolation(dir, &isolationState{Isolated: true, Since: time.Now(), Servers: []string{"192.0.2.10:8443"}, DNS: []string{"192.0.2.1"}})
	f.active = true
	if s := IsolationStatus(dir); !strings.Contains(s, "isolated since") || !strings.Contains(s, "tcp 192.0.2.10:8443") || !strings.Contains(s, "in force") {
		t.Errorf("status %q", s)
	}
	f.activeErr = errors.New("engine not running")
	if s := IsolationStatus(dir); !strings.Contains(s, "cannot check (engine not running)") {
		t.Errorf("status %q", s)
	}
	if msg, err := ReleaseIsolation(dir); err != nil || !strings.Contains(msg, "released") || f.removes != 1 {
		t.Fatalf("release: %q %v %d", msg, err, f.removes)
	}
	if st, _ := loadIsolation(dir); st != nil {
		t.Error("state file left")
	}
	// Rules without a state file (and a failing check): removed too.
	f.activeErr = errors.New("engine not running")
	if _, err := ReleaseIsolation(t.TempDir()); err != nil || f.removes != 2 {
		t.Error("removal not tried when the check fails", err)
	}
	// Forget (uninstall) tries the removal even when the check fails.
	if err := Forget(t.TempDir()); err != nil || f.removes != 3 {
		t.Error("Forget did not try the removal", err)
	}
}

// Refused: the server runs on this computer, the agent uses a local proxy,
// or the connection goes through a VPN adapter; nothing changes (6, 10).
func TestIsolateRefusesCuttingItsRoute(t *testing.T) {
	cases := []struct {
		name  string
		setup func(a *Agent, n *fakeNet)
		want  string
	}{
		{"server on this computer", func(a *Agent, n *fakeNet) { a.Cfg.ServerURL = "https://192.0.2.50:8443" }, "runs the RMMZit server"},
		{"server on loopback", func(a *Agent, n *fakeNet) { a.Cfg.ServerURL = "https://127.0.0.1:8443" }, "runs the RMMZit server"},
		{"local proxy", func(a *Agent, n *fakeNet) {
			c := netip.MustParseAddrPort("127.0.0.1:3128")
			a.connAddr.Store(&c)
		}, "proxy on this computer"},
		{"VPN adapter", func(a *Agent, n *fakeNet) {
			l := netip.MustParseAddr("10.64.0.2")
			a.connLocal.Store(&l)
			n.set(func(n *fakeNet) { n.iface, n.tunnel = "WireGuard Tunnel", true })
		}, "goes through a VPN adapter (WireGuard Tunnel)"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f, n, _ := fakeIsolationNet(t)
			a := testAgent(t)
			c.setup(a, n)
			_, err := a.isolate(context.Background(), json.RawMessage(`{}`))
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "not isolated") {
				t.Fatalf("%v", err)
			}
			if f.applies() != 0 {
				t.Error("rules applied")
			}
			if st, _ := loadIsolation(a.Dir); st != nil {
				t.Error("state written")
			}
		})
	}
	// A normal adapter: isolated.
	f, _, _ := fakeIsolationNet(t)
	a := testAgent(t)
	l := netip.MustParseAddr("192.0.2.50")
	a.connLocal.Store(&l)
	if _, err := a.isolate(context.Background(), json.RawMessage(`{}`)); err != nil || f.applies() != 1 {
		t.Fatal(err)
	}
}

// The message limit counts characters, not bytes (11); the time servers
// go into the rules and the state, none found is said in the report (5).
func TestIsolateMessageAndTimeServers(t *testing.T) {
	f, n, _ := fakeIsolationNet(t)
	a := testAgent(t)
	ok, _ := json.Marshal(proto.Isolate{Message: strings.Repeat("ž", 500)})
	if _, err := a.isolate(context.Background(), ok); err != nil {
		t.Fatalf("500 characters refused: %v", err)
	}
	long, _ := json.Marshal(proto.Isolate{Message: strings.Repeat("ž", 501)})
	if _, err := a.isolate(context.Background(), long); err == nil {
		t.Fatal("501 characters accepted")
	}
	if p := f.last(); !sameSet(p.NTP, addrs("192.0.2.123")) {
		t.Errorf("NTP %v", p.NTP)
	}
	if st, _ := loadIsolation(a.Dir); len(st.NTP) != 1 {
		t.Errorf("state NTP %v", st.NTP)
	}
	_, _ = a.release()
	n.set(func(n *fakeNet) { n.ntp = nil })
	out, err := a.isolate(context.Background(), json.RawMessage(`{}`))
	if err != nil {
		t.Fatal(err)
	}
	if res := out.(proto.Isolation); !strings.Contains(strings.Join(res.Allowed, ", "), "no ntp (no time server found)") {
		t.Errorf("allowed %v", res.Allowed)
	}
}

// The local DNS forwarders' upstream servers, the time servers and the
// tunnel adapters are read from plain configuration (2, 5, 6).
func TestParseIsolationConfigs(t *testing.T) {
	dm, files := parseDnsmasq("# x\nserver=192.0.2.1\nserver=/corp.example/192.0.2.2\nserver=192.0.2.3#5353\nserver=192.0.2.4#53\nserver=192.0.2.5@eth0\nresolv-file=/run/dnsmasq/up.conf\nno-resolv\n")
	if !sameSet(dm, addrs("192.0.2.1", "192.0.2.2", "192.0.2.4", "192.0.2.5")) || len(files) != 1 || files[0] != "/run/dnsmasq/up.conf" {
		t.Errorf("dnsmasq %v %v", dm, files)
	}
	ub := parseUnboundForward("forward-zone:\n  name: \".\"\n  forward-addr: 192.0.2.8\n  forward-addr: 2001:db8::8@53\n  forward-addr: 192.0.2.9@853#dns.example\n")
	if !sameSet(ub, addrs("192.0.2.8", "2001:db8::8")) {
		t.Errorf("unbound %v", ub)
	}
	s, d := parseTimesyncd("[Time]\n#NTP=\n#FallbackNTP=0.debian.pool.ntp.org 1.debian.pool.ntp.org\n")
	if len(s) != 0 || strings.Join(d, " ") != "0.debian.pool.ntp.org 1.debian.pool.ntp.org" {
		t.Errorf("timesyncd defaults %v %v", s, d)
	}
	s, _ = parseTimesyncd("[Time]\nNTP=ntp.corp.example 192.0.2.123\nFallbackNTP=time.example\n")
	if strings.Join(s, " ") != "ntp.corp.example 192.0.2.123 time.example" {
		t.Errorf("timesyncd %v", s)
	}
	if got := parseNTPConf("pool 2.debian.pool.ntp.org iburst\nserver 192.0.2.123 iburst\nserver 127.127.1.0\n# server x\npeer p.example\n"); strings.Join(got, " ") != "2.debian.pool.ntp.org 192.0.2.123 p.example" {
		t.Errorf("chrony/ntp %v", got)
	}
	if got := parseW32TimeServers("time.windows.com,0x9 192.0.2.123,0x1  dc1.corp.example"); strings.Join(got, " ") != "time.windows.com 192.0.2.123 dc1.corp.example" {
		t.Errorf("w32time %v", got)
	}
	for _, c := range []struct {
		ifType       uint32
		desc, friend string
		want         bool
	}{
		{6, "Intel(R) Ethernet Connection I219-V", "Ethernet", false},
		{71, "Intel(R) Wi-Fi 6 AX201", "Wi-Fi", false},
		{6, "Hyper-V Virtual Ethernet Adapter", "vEthernet (Default Switch)", false},
		{53, "WireGuard Tunnel", "wg0", true},
		{6, "TAP-Windows Adapter V9", "OpenVPN TAP", true},
		{6, "ZeroTier Virtual Port", "ZeroTier One", true},
		{23, "WAN Miniport (IKEv2)", "Corp", true},
		{131, "Microsoft IP-HTTPS Platform Adapter", "iphttpsinterface", true},
		{6, "PANGP Virtual Ethernet Adapter", "Ethernet 3", true},
	} {
		if got := isTunnelAdapter(c.ifType, c.desc, c.friend); got != c.want {
			t.Errorf("%s: %v", c.desc, got)
		}
	}
	for _, c := range []struct {
		name string
		typ  int
		tun  bool
		want bool
	}{
		{"eth0", 1, false, false}, {"wlp2s0", 1, false, false}, {"br0", 1, false, false},
		{"wg0", 65534, false, true}, {"tun0", 65534, true, true}, {"tap0", 1, true, true},
		{"tailscale0", 65534, true, true}, {"ztabcdef", 1, false, true}, {"ppp0", 512, false, true}, {"gre1", 778, false, true},
	} {
		if got := isTunnelLink(c.name, c.typ, c.tun); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
