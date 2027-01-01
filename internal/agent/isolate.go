package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Network isolation (net.isolate, net.release): the computer can reach
// only its RMMZit server, over the agent's own channel, plus DNS to its
// own DNS servers, DHCP and NTP to its time servers. Windows uses
// persistent filters of the Windows Filtering Platform, Linux one nftables
// table. A state file in the data directory remembers the isolation and
// every address allowed so far; at the start of the service it is applied
// again before the agent connects. While isolated, the agent re-reads its
// DNS servers and re-resolves the server name every two minutes and after
// every failed connection, and adds what is new (nothing allowed is taken
// away), so a restart before DHCP, a changed server address or another
// network do not cut the computer off.

const isolationFile = "isolation.json"

// Limits of the addresses in the rules.
const (
	maxServerAddrs = 16
	maxDNSServers  = 16
	maxNTPAddrs    = 8
	maxDHCPServers = 8
)

// IsolationKeepEvery: while isolated, the agent checks this often for new
// server and DNS addresses (a variable for tests).
var IsolationKeepEvery = 2 * time.Minute

// isolationState is the content of isolation.json.
type isolationState struct {
	Isolated bool      `json:"isolated"`
	Since    time.Time `json:"since"`
	Message  string    `json:"message,omitempty"`
	// Servers are the server addresses ("ip:port") allowed so far; a
	// restart allows them again even before DNS answers.
	Servers []string `json:"servers"`
	// DNS, NTP and DHCP are the other addresses allowed so far; a restart
	// before the network is up (no DHCP yet) allows them again, and newly
	// read ones only add to them.
	DNS  []string `json:"dns,omitempty"`
	NTP  []string `json:"ntp,omitempty"`
	DHCP []string `json:"dhcp,omitempty"`
}

// policy is what the state allows.
func (st *isolationState) policy() NetPolicy {
	var servers []netip.AddrPort
	for _, s := range st.Servers {
		if ap, err := netip.ParseAddrPort(s); err == nil && ap.Addr().IsValid() && ap.Port() != 0 {
			servers = append(servers, netip.AddrPortFrom(cleanAddr(ap.Addr()), ap.Port()))
		}
	}
	return NetPolicy{Servers: servers, DNS: parseAddrs(st.DNS), NTP: parseAddrs(st.NTP), DHCP: parseAddrs(st.DHCP)}
}

// with is a copy of the state that records p.
func (st isolationState) with(p NetPolicy) *isolationState {
	st.Servers, st.DNS, st.NTP, st.DHCP = addrStrings(p.Servers), ipStrings(p.DNS), ipStrings(p.NTP), ipStrings(p.DHCP)
	return &st
}

// errBrokenState: the state file is there but holds no valid state.
var errBrokenState = errors.New("broken state file")

func loadIsolation(dir string) (*isolationState, error) {
	b, err := os.ReadFile(filepath.Join(dir, isolationFile)) // #nosec G304 -- fixed name in the data directory
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	st := &isolationState{}
	if err := json.Unmarshal(b, st); err != nil {
		return nil, fmt.Errorf("%s: %w: %w", isolationFile, errBrokenState, err)
	}
	return st, nil
}

func saveIsolation(dir string, st *isolationState) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeIsolationFile(dir, b)
}

func writeIsolationFile(dir string, b []byte) error {
	tmp := filepath.Join(dir, isolationFile+".tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- fixed name in the data directory
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		// On the disk before the rename: a power cut must not leave an
		// empty file, which would end the isolation at the next start.
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, isolationFile)); err != nil {
		return err
	}
	syncDir(dir)
	return nil
}

func removeIsolationFile(dir string) error {
	err := os.Remove(filepath.Join(dir, isolationFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err == nil {
		syncDir(dir) // a power cut must not bring it back
	}
	return err
}

// NetPolicy is what stays reachable while the computer is isolated.
type NetPolicy struct {
	// Servers: the agent's channel to the RMMZit server (TCP).
	Servers []netip.AddrPort
	// DNS: the DNS servers of the computer (UDP and TCP port 53).
	DNS []netip.Addr
	// NTP: the computer's time servers (UDP port 123); none found: no NTP.
	NTP []netip.Addr
	// DHCP: the DHCP servers of the network adapters (Windows; besides the
	// broadcast and multicast addresses of DHCP).
	DHCP []netip.Addr
}

// Allowed describes the policy for the audit log.
func (p NetPolicy) Allowed() []string {
	var out []string
	for _, s := range p.Servers {
		out = append(out, "tcp "+s.String()+" (RMMZit agent)")
	}
	for _, d := range p.DNS {
		out = append(out, "dns "+d.String()+" port 53")
	}
	for _, n := range p.NTP {
		out = append(out, "ntp "+n.String()+" udp 123")
	}
	if len(p.NTP) == 0 {
		out = append(out, "no ntp (no time server found)")
	}
	dhcp := "dhcp"
	if len(p.DHCP) > 0 {
		dhcp += " (broadcast and " + strings.Join(ipStrings(p.DHCP), ", ") + ")"
	}
	return append(out, "loopback", dhcp, "icmp fragmentation needed / packet too big")
}

// FirewallOps applies, removes and checks the isolation rules of the
// operating system.
type FirewallOps struct {
	// Apply sets the rules for p, replacing earlier ones of the agent, all
	// at once: on an error nothing changed.
	Apply func(p NetPolicy) error
	// Remove deletes the agent's isolation rules (nothing else); no rules
	// is no error.
	Remove func() error
	// Active reports whether the agent's isolation rules are in place.
	Active func() (bool, error)
	// AtBoot makes the recorded isolation apply early in the start of the
	// computer, before the network is up (on), or takes that back. Windows
	// needs nothing: its filters are persistent.
	AtBoot func(on bool) error
}

// Firewall is the operating system's firewall (tests replace it).
var Firewall = FirewallOps{Apply: applyIsolation, Remove: removeIsolation, Active: isolationActive, AtBoot: isolationAtBoot}

// atBoot calls Firewall.AtBoot; a failure is only logged (the agent sets the
// rules at its own start anyway).
func atBoot(on bool, log *slog.Logger) {
	if Firewall.AtBoot == nil {
		return
	}
	if err := Firewall.AtBoot(on); err != nil && log != nil {
		log.Warn("isolation: cannot prepare the start of the computer; the rules come back when the agent starts", "err", err)
	}
}

// The parts of the computer the isolation reads (tests replace them).
var (
	// ShowMessage shows a message to the signed-in users.
	ShowMessage = showUserMessage
	// DNSServers lists the DNS servers of the computer (on Linux also the
	// upstream servers of a local DNS forwarder).
	DNSServers = dnsServers
	// TimeServers lists the addresses of the configured time servers.
	TimeServers = timeServers
	// DHCPServers lists the DHCP servers of the network adapters.
	DHCPServers = dhcpServers
	// LookupHost resolves a host name.
	LookupHost = func(ctx context.Context, host string) ([]netip.Addr, error) {
		return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	}
	// LocalAddrs lists the addresses of the computer's network interfaces.
	LocalAddrs = localAddrs
	// ConnInterface names the network interface with the local address and
	// tells whether it is a VPN or tunnel adapter ("" when none has it).
	ConnInterface = connInterface
)

// isoMu orders isolate, release, the checks and the state reports.
var isoMu sync.Mutex

func init() {
	register(proto.KindIsolate, func(ctx context.Context, raw json.RawMessage) (any, error) {
		if self == nil {
			return nil, errors.New("the agent is not running")
		}
		return self.isolate(ctx, raw)
	})
	register(proto.KindRelease, func(ctx context.Context, raw json.RawMessage) (any, error) {
		if self == nil {
			return nil, errors.New("the agent is not running")
		}
		return self.release()
	})
}

// cleanAddr drops IPv6 zones and IPv4-mapped forms.
func cleanAddr(a netip.Addr) netip.Addr { return a.Unmap().WithZone("") }

// addrSet collects unique addresses in order.
type addrSet[T comparable] struct {
	seen map[T]bool
	list []T
}

func (s *addrSet[T]) add(v T) {
	if s.seen == nil {
		s.seen = map[T]bool{}
	}
	if !s.seen[v] {
		s.seen[v] = true
		s.list = append(s.list, v)
	}
}

// sameSet: both lists hold the same values (order and repeats aside).
func sameSet[T comparable](a, b []T) bool {
	in := func(x []T) map[T]bool {
		m := make(map[T]bool, len(x))
		for _, v := range x {
			m[v] = true
		}
		return m
	}
	ma, mb := in(a), in(b)
	if len(ma) != len(mb) {
		return false
	}
	for v := range ma {
		if !mb[v] {
			return false
		}
	}
	return true
}

// samePolicy: both allow the same addresses.
func samePolicy(a, b NetPolicy) bool {
	return sameSet(a.Servers, b.Servers) && sameSet(a.DNS, b.DNS) && sameSet(a.NTP, b.NTP) && sameSet(a.DHCP, b.DHCP)
}

// serverTargets lists the addresses of the server channel: the connection
// the agent uses now (also when it goes through a proxy), the addresses of
// the server URL (an IP address needs no DNS; a name is resolved when
// resolve is set) and the ones allowed so far. Beyond the limit the oldest
// ones go.
func (a *Agent) serverTargets(ctx context.Context, stored []netip.AddrPort, resolve bool) []netip.AddrPort {
	var set addrSet[netip.AddrPort]
	if c := a.connAddr.Load(); c != nil && c.IsValid() {
		set.add(netip.AddrPortFrom(cleanAddr(c.Addr()), c.Port()))
	}
	host, port, err := serverHostPort(a.Cfg.ServerURL)
	if err == nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			set.add(netip.AddrPortFrom(cleanAddr(ip), port))
		} else if resolve {
			rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			ips, err := LookupHost(rctx, host)
			cancel()
			if err != nil {
				a.Log.Warn("isolation: cannot resolve the server name; using the known addresses", "server", host, "err", err)
			}
			for _, ip := range ips {
				set.add(netip.AddrPortFrom(cleanAddr(ip), port))
			}
		}
	}
	for _, s := range stored {
		set.add(s)
	}
	if len(set.list) > maxServerAddrs {
		return set.list[:maxServerAddrs]
	}
	return set.list
}

// serverHostPort reads host and port of the server URL (443 by default).
func serverHostPort(serverURL string) (string, uint16, error) {
	u, err := url.Parse(serverURL)
	if err != nil {
		return "", 0, err
	}
	port := uint16(443)
	if p := u.Port(); p != "" {
		n, err := strconv.ParseUint(p, 10, 16)
		if err != nil || n == 0 {
			return "", 0, fmt.Errorf("bad server port %q", p)
		}
		port = uint16(n)
	}
	if u.Hostname() == "" {
		return "", 0, errors.New("the server address has no host")
	}
	return u.Hostname(), port, nil
}

// mergeAddrs joins address lists in order (the first ones win at the
// limit): no loopback (always allowed), no unspecified or multicast
// address, no duplicates.
func mergeAddrs(limit int, lists ...[]netip.Addr) []netip.Addr {
	var set addrSet[netip.Addr]
	for _, l := range lists {
		for _, a := range l {
			a = cleanAddr(a)
			if a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() && !a.IsMulticast() && a != netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
				set.add(a)
			}
		}
	}
	if len(set.list) > limit {
		return set.list[:limit]
	}
	return set.list
}

// cleanDNS keeps the usable DNS servers (see mergeAddrs).
func cleanDNS(in []netip.Addr) []netip.Addr { return mergeAddrs(maxDNSServers, in) }

func parseAddrs(in []string) []netip.Addr {
	var out []netip.Addr
	for _, s := range in {
		if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func addrStrings(list []netip.AddrPort) []string {
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = a.String()
	}
	return out
}

func ipStrings(list []netip.Addr) []string {
	if len(list) == 0 {
		return nil
	}
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = a.String()
	}
	return out
}

// resolveNames resolves host names (IP addresses stay as they are), at
// most limit addresses; names that do not resolve are left out.
func resolveNames(ctx context.Context, names []string, limit int) []netip.Addr {
	var set addrSet[netip.Addr]
	for _, n := range names {
		if len(set.list) >= limit {
			break
		}
		if ip, err := netip.ParseAddr(n); err == nil {
			set.add(cleanAddr(ip))
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ips, _ := LookupHost(rctx, n)
		cancel()
		for _, ip := range ips {
			set.add(cleanAddr(ip))
		}
	}
	return mergeAddrs(limit, set.list)
}

// ntpEvery is how often an isolated computer looks up its time servers again.
const ntpEvery = 6 * time.Hour

// policyFor is what the isolation allows now: everything of st, plus the
// server addresses (resolved again when resolve is set), DNS and DHCP
// servers read now and, when timeServers is set, the time servers.
func (a *Agent) policyFor(ctx context.Context, st *isolationState, resolve, timeServers bool) NetPolicy {
	old := st.policy()
	p := NetPolicy{
		Servers: a.serverTargets(ctx, old.Servers, resolve),
		DNS:     mergeAddrs(maxDNSServers, DNSServers(), old.DNS),
		DHCP:    mergeAddrs(maxDHCPServers, DHCPServers(), old.DHCP),
		NTP:     old.NTP,
	}
	if timeServers {
		p.NTP = mergeAddrs(maxNTPAddrs, TimeServers(ctx), old.NTP)
	}
	return p
}

// localAddrs lists the addresses of the network interfaces.
func localAddrs() ([]netip.Addr, error) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, x := range addrs {
		if n, ok := x.(*net.IPNet); ok {
			if ip, ok := netip.AddrFromSlice(n.IP); ok {
				out = append(out, cleanAddr(ip))
			}
		}
	}
	return out, nil
}

// checkRoute refuses an isolation that would cut the agent's own channel:
// the connection goes to this computer itself (it runs the RMMZit server,
// or a proxy the agent uses), or it goes through a VPN or tunnel adapter
// (the block would cut the tunnel and the channel inside it).
func (a *Agent) checkRoute(p NetPolicy) error {
	local, err := LocalAddrs()
	if err != nil {
		a.Log.Warn("isolation: cannot list the computer's addresses", "err", err)
	}
	// Loopback counts as this computer when the list has a loopback
	// address (every real computer does).
	loop := false
	for _, l := range local {
		loop = loop || l.IsLoopback()
	}
	isLocal := func(x netip.Addr) bool {
		x = cleanAddr(x)
		if loop && x.IsLoopback() {
			return true
		}
		for _, l := range local {
			if l == x {
				return true
			}
		}
		return false
	}
	_, port, _ := serverHostPort(a.Cfg.ServerURL)
	conn := a.connAddr.Load()
	for _, s := range p.Servers {
		if !isLocal(s.Addr()) {
			continue
		}
		if conn != nil && netip.AddrPortFrom(cleanAddr(conn.Addr()), conn.Port()) == s && s.Port() != port {
			return errors.New("the agent connects through a proxy on this computer; isolating it would cut the connection to RMMZit")
		}
		return errors.New("this computer runs the RMMZit server; isolating it would cut off its agents")
	}
	if l := a.connLocal.Load(); l != nil && l.IsValid() {
		name, tunnel, err := ConnInterface(cleanAddr(*l))
		if err != nil {
			a.Log.Warn("isolation: cannot find the network adapter of the connection", "err", err)
		} else if tunnel {
			return fmt.Errorf("the connection to RMMZit goes through a VPN adapter (%s); isolating would cut it", name)
		}
	}
	return nil
}

// isolate handles net.isolate.
func (a *Agent) isolate(ctx context.Context, raw json.RawMessage) (any, error) {
	var in proto.Isolate
	if err := args(raw, &in); err != nil {
		return nil, err
	}
	if utf8.RuneCountInString(in.Message) > proto.MaxIsolateMessage {
		return nil, errors.New("the message is longer than 500 characters")
	}
	isoMu.Lock()
	defer isoMu.Unlock()
	old, err := loadIsolation(a.Dir)
	if err != nil {
		a.Log.Warn("isolation: unreadable state file; writing a new one", "err", err)
		old = nil
	}
	since := time.Now().UTC().Truncate(time.Second)
	base := &isolationState{}
	wasIsolated := old != nil && old.Isolated
	if wasIsolated {
		since, base = old.Since, old
	}
	p := a.policyFor(ctx, base, true, true)
	if len(p.Servers) == 0 {
		return nil, errors.New("the computer was not isolated: the address of the RMMZit server is unknown")
	}
	if err := a.checkRoute(p); err != nil {
		return nil, fmt.Errorf("the computer was not isolated: %w", err)
	}
	if err := Firewall.Apply(p); err != nil {
		return nil, fmt.Errorf("the computer was not isolated: %w", err)
	}
	st := base.with(p)
	st.Isolated, st.Since, st.Message = true, since, in.Message
	if err := saveIsolation(a.Dir, st); err != nil {
		// Without the state file the isolation would not come back after a
		// restart (Linux): undo it, unless an earlier isolation stays.
		if !wasIsolated {
			if rerr := Firewall.Remove(); rerr != nil {
				a.Log.Error("isolation: cannot undo the rules", "err", rerr)
			}
		}
		return nil, fmt.Errorf("the computer was not isolated: cannot save the state: %w", err)
	}
	a.iso.Store(st)
	a.isoPending.Store(false)
	a.isoErr.Store(nil)
	atBoot(true, a.Log)
	a.lastIso.Store(&proto.Isolation{Isolated: true, Since: since})
	a.Log.Warn("the computer is isolated from the network; only the channel to the server stays open", "allowed", p.Allowed())
	if len(p.NTP) == 0 {
		a.Log.Warn("isolation: no time server found; NTP is blocked")
	}
	if in.Message != "" {
		go ShowMessage(in.Message)
	}
	return proto.Isolation{Isolated: true, Since: since, Allowed: p.Allowed()}, nil
}

// release handles net.release.
func (a *Agent) release() (any, error) {
	isoMu.Lock()
	defer isoMu.Unlock()
	if err := releaseRules(a.Dir); err != nil {
		return nil, err
	}
	a.iso.Store(nil)
	a.isoPending.Store(false)
	a.isoErr.Store(nil)
	a.lastIso.Store(&proto.Isolation{})
	a.Log.Warn("the network isolation is released")
	return proto.Isolation{}, nil
}

// releaseRules ends the isolation: the state file goes first (a restart
// cannot bring the isolation back), then the rules; when the rules cannot
// be removed, the state file is written back. The caller holds isoMu.
func releaseRules(dir string) error {
	saved, rerr := os.ReadFile(filepath.Join(dir, isolationFile)) // #nosec G304 -- fixed name in the data directory
	if rerr != nil {
		saved = nil
	}
	if err := removeIsolationFile(dir); err != nil {
		return fmt.Errorf("the isolation could not be removed: cannot delete its state file: %w", err)
	}
	if err := Firewall.Remove(); err != nil {
		if saved != nil {
			if werr := writeIsolationFile(dir, saved); werr != nil {
				return fmt.Errorf("the isolation could not be removed: %w (and its state file could not be written back: %v)", err, werr)
			}
		}
		return fmt.Errorf("the isolation could not be removed: %w", err)
	}
	atBoot(false, slog.Default())
	return nil
}

// restoreIsolation applies a recorded isolation again (service start,
// before the agent connects): first at once with the known addresses (no
// DNS wait), then with what the server name resolves to now. It reports
// false when that failed; the agent tries again after every failed
// connection and every two minutes.
func (a *Agent) restoreIsolation(ctx context.Context) bool {
	if !a.keepIsolation(ctx, false, true) {
		return false
	}
	a.keepIsolation(ctx, true, false)
	return true
}

// keepIsolationLoop checks the isolation every IsolationKeepEvery.
func (a *Agent) keepIsolationLoop(ctx context.Context) {
	t := time.NewTicker(IsolationKeepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.keepIsolation(ctx, true, false)
		}
	}
}

// keepIsolation applies the recorded isolation when force is set (the
// start) or an earlier try failed, and otherwise when the server name, the
// DNS or the DHCP servers gave new addresses: they are added in one
// transaction, nothing allowed so far is dropped. Rules removed outside
// RMMZit are not set again (the report shows it). It reports false when
// the rules could not be set although they had to be.
func (a *Agent) keepIsolation(ctx context.Context, resolve, force bool) bool {
	isoMu.Lock()
	defer isoMu.Unlock()
	st, err := loadIsolation(a.Dir)
	if err != nil && !errors.Is(err, errBrokenState) {
		// Not readable now (too many open files, a disk error): that says
		// nothing about an isolation; the state stays as it is.
		a.Log.Error("isolation: cannot read the state file", "err", err)
		return true
	}
	if err != nil {
		// The file is there only while an isolation is wanted, so a broken one
		// (a power cut) means: isolated. The addresses are read again.
		a.Log.Error("isolation: cannot read the state file; the isolation is set again with the addresses known now", "err", err)
		st, force = &isolationState{Isolated: true, Since: time.Now().UTC().Truncate(time.Second)}, true
	}
	if st == nil || !st.Isolated {
		a.iso.Store(nil)
		a.isoPending.Store(false)
		return true
	}
	a.iso.Store(st)
	force = force || a.isoPending.Load()
	cur := st.policy()
	// The addresses of time servers change too: with a clock that is wrong
	// after a restart, and no time server in reach, the computer would refuse
	// every command, also the one that ends the isolation.
	times := resolve && time.Since(a.ntpAt).Abs() > ntpEvery
	p := a.policyFor(ctx, st, resolve, times)
	if times && !slices.Equal(p.NTP, st.policy().NTP) {
		a.ntpAt = time.Now()
	}
	if !force {
		if samePolicy(cur, p) {
			return true
		}
		if active, err := Firewall.Active(); err == nil && !active {
			return true
		}
	}
	fail := func(msg string) bool {
		a.isoPending.Store(true)
		a.isoErr.Store(&msg)
		a.lastIso.Store(&proto.Isolation{Since: st.Since, Error: notInForce(msg)})
		a.Log.Error("isolation: cannot apply the network isolation", "err", msg)
		return false
	}
	if len(p.Servers) == 0 {
		if force {
			return fail("no address of the RMMZit server is known")
		}
		return true
	}
	if err := Firewall.Apply(p); err != nil {
		if force {
			return fail(err.Error())
		}
		a.Log.Error("isolation: cannot add the new addresses", "err", err)
		return true
	}
	if force {
		a.Log.Warn("the computer is isolated from the network; only the channel to the server is open", "since", st.Since)
		atBoot(true, a.Log)
	}
	a.isoPending.Store(false)
	a.isoErr.Store(nil)
	a.lastIso.Store(&proto.Isolation{Isolated: true, Since: st.Since})
	if !samePolicy(cur, p) {
		nst := st.with(p)
		if err := saveIsolation(a.Dir, nst); err != nil {
			a.Log.Warn("isolation: cannot save the state", "err", err)
		}
		a.iso.Store(nst)
		a.Log.Info("isolation: the allowed addresses changed", "allowed", p.Allowed())
	}
	return true
}

// notInForce is the report of an isolation that is recorded but whose
// rules are not in place.
func notInForce(why string) string {
	return "isolation requested but not in force: " + why
}

// refreshIsolation checks the rules and keeps the state for hello and
// heartbeats: the server stays right after manual changes too.
func (a *Agent) refreshIsolation() {
	isoMu.Lock()
	defer isoMu.Unlock()
	// The state file decides whether an isolation is wanted (the local
	// command "isolation release" deletes it).
	if f, err := loadIsolation(a.Dir); err == nil && (f == nil || !f.Isolated) {
		a.iso.Store(nil)
		a.isoPending.Store(false)
	}
	st := a.iso.Load()
	active, err := Firewall.Active()
	if err != nil {
		a.Log.Warn("isolation: cannot check the rules", "err", err)
		active = st != nil && !a.isoPending.Load()
	}
	r := &proto.Isolation{Isolated: active}
	if st != nil {
		r.Since = st.Since
		if !active {
			why := "the firewall rules are missing (removed outside RMMZit?)"
			if e := a.isoErr.Load(); e != nil && a.isoPending.Load() {
				why = "the firewall rules could not be set: " + *e
			}
			r.Error = notInForce(why)
			a.Log.Warn("isolation: " + r.Error)
		}
	}
	a.lastIso.Store(r)
}

// isolationReport is the state for hello and heartbeats.
func (a *Agent) isolationReport() *proto.Isolation {
	if r := a.lastIso.Load(); r != nil {
		c := *r
		c.Allowed = nil
		return &c
	}
	return nil
}

// releaseUnknown ends an isolation when the server (its certificate is
// pinned) answers that it does not know this agent: the device was removed
// in the console, so nobody could release it any more.
func (a *Agent) releaseUnknown() {
	if a.iso.Load() == nil {
		if active, err := Firewall.Active(); err != nil || !active {
			return
		}
	}
	if _, err := a.release(); err != nil {
		a.Log.Error("isolation: the server does not know this agent any more, but the isolation could not be released", "err", err)
		return
	}
	a.Log.Warn("isolation: the server does not know this agent any more (device removed); the network isolation is released")
}

// RestoreIsolation sets the rules of a recorded isolation with the addresses
// allowed so far (the start of the computer, before the network and the
// agent; see FirewallOps.AtBoot). Without one it does nothing.
func RestoreIsolation(dir string) error {
	st, err := loadIsolation(dir)
	if err != nil || st == nil || !st.Isolated {
		return err
	}
	p := st.policy()
	if len(p.Servers) == 0 {
		return errors.New("no address of the RMMZit server is recorded")
	}
	return Firewall.Apply(p)
}

// ReleaseIsolation removes the agent's isolation rules and its state file
// (uninstall and the local command "isolation release"); the removal is
// tried even when the rules cannot be checked. It says what it did.
func ReleaseIsolation(dir string) (string, error) {
	isoMu.Lock()
	defer isoMu.Unlock()
	_, statErr := os.Stat(filepath.Join(dir, isolationFile))
	active, aErr := Firewall.Active()
	if errors.Is(statErr, os.ErrNotExist) && aErr == nil && !active {
		atBoot(false, slog.Default())
		return "The computer is not isolated by RMMZit; nothing to do.", nil
	}
	if err := releaseRules(dir); err != nil {
		return "", err
	}
	if self != nil {
		self.iso.Store(nil)
		self.isoPending.Store(false)
	}
	return "The network isolation is released: the RMMZit firewall rules and the isolation state file are removed.", nil
}

// IsolationStatus describes the isolation of this computer (the local
// command "isolation status").
func IsolationStatus(dir string) string {
	var b strings.Builder
	st, err := loadIsolation(dir)
	switch {
	case err != nil:
		fmt.Fprintf(&b, "state file:     unreadable (%v)\n", err)
	case st == nil || !st.Isolated:
		b.WriteString("state file:     none (no isolation requested)\n")
	default:
		fmt.Fprintf(&b, "state file:     isolated since %s\n", st.Since.Local().Format(time.DateTime))
		for _, x := range st.policy().Allowed() {
			fmt.Fprintf(&b, "  allowed:      %s\n", x)
		}
	}
	switch active, err := Firewall.Active(); {
	case err != nil:
		fmt.Fprintf(&b, "firewall rules: cannot check (%v)\n", err)
	case active:
		b.WriteString("firewall rules: in force\n")
	default:
		b.WriteString("firewall rules: none\n")
	}
	return b.String()
}

// releaseOnForget removes the isolation when the agent is uninstalled, so
// a removed agent never leaves a computer cut off.
func releaseOnForget(dir string) error {
	_, statErr := os.Stat(filepath.Join(dir, isolationFile))
	if _, err := ReleaseIsolation(dir); err != nil && !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("cannot remove the network isolation: %w", err)
	}
	// Without a state file the computer was not isolated by this agent: a
	// firewall that cannot be checked (no rights, no service) must not make
	// the uninstall fail.
	return nil
}

// dialFunc dials like net.Dialer.DialContext.
type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// fallbackDial dials with dial; when the computer is isolated and the
// server name cannot be resolved (no DNS yet, a forwarder cut off), it
// dials the server addresses the isolation allows. Only the TCP connection
// changes: TLS still names the server (SNI), the request its host, and the
// pinned certificate is checked as always.
func fallbackDial(dir, serverURL string, dial dialFunc) dialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := dial(ctx, network, addr)
		var dnsErr *net.DNSError
		if err == nil || !errors.As(err, &dnsErr) {
			return c, err
		}
		host, port, serr := serverHostPort(serverURL)
		h, p, perr := net.SplitHostPort(addr)
		if serr != nil || perr != nil || !strings.EqualFold(h, host) || p != strconv.Itoa(int(port)) {
			return nil, err
		}
		st, lerr := loadIsolation(dir)
		if lerr != nil || st == nil || !st.Isolated {
			return nil, err
		}
		for _, ap := range st.policy().Servers {
			if ap.Port() != port {
				continue
			}
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			c, derr := dial(dctx, network, ap.String())
			cancel()
			if derr == nil {
				return c, nil
			}
			if ctx.Err() != nil {
				break
			}
		}
		return nil, err
	}
}
