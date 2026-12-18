package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Network isolation (net.isolate, net.release): the computer can reach
// only its RMMZit server, over the agent's own channel, plus DNS to its
// own DNS servers, DHCP and NTP. Windows uses persistent filters of the
// Windows Filtering Platform, Linux one nftables table. A state file in
// the data directory remembers the isolation; at the start of the service
// it is applied again before the agent connects.

const isolationFile = "isolation.json"

// Limits of the addresses in the rules.
const (
	maxServerAddrs = 16
	maxDNSServers  = 16
)

// isolationState is the content of isolation.json.
type isolationState struct {
	Isolated bool      `json:"isolated"`
	Since    time.Time `json:"since"`
	Message  string    `json:"message,omitempty"`
	// Servers are the server addresses ("ip:port") allowed so far; a
	// restart allows them again even before DNS answers.
	Servers []string `json:"servers"`
}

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
		return nil, fmt.Errorf("%s: %w", isolationFile, err)
	}
	return st, nil
}

func saveIsolation(dir string, st *isolationState) error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, isolationFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, isolationFile))
}

func removeIsolationFile(dir string) error {
	err := os.Remove(filepath.Join(dir, isolationFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// NetPolicy is what stays reachable while the computer is isolated.
type NetPolicy struct {
	// Servers: the agent's channel to the RMMZit server (TCP).
	Servers []netip.AddrPort
	// DNS: the DNS servers of the computer (UDP and TCP port 53).
	DNS []netip.Addr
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
	return append(out, "loopback", "dhcp", "ntp udp 123")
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
}

// Firewall is the operating system's firewall (tests replace it).
var Firewall = FirewallOps{Apply: applyIsolation, Remove: removeIsolation, Active: isolationActive}

// ShowMessage shows a message to the signed-in users (tests replace it).
var ShowMessage = showUserMessage

// DNSServers lists the DNS servers of the computer (tests replace it).
var DNSServers = dnsServers

// isoMu orders isolate, release and the state reports.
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

// serverTargets lists the addresses of the server channel: the ones stored
// earlier, the connection the agent uses now (also when it goes through a
// proxy) and, when resolve is set, all addresses the server name resolves
// to now (an IP address in the URL needs no DNS).
func (a *Agent) serverTargets(ctx context.Context, stored []string, resolve bool) []netip.AddrPort {
	var set addrSet[netip.AddrPort]
	for _, s := range stored {
		if ap, err := netip.ParseAddrPort(s); err == nil && ap.Addr().IsValid() && ap.Port() != 0 {
			set.add(netip.AddrPortFrom(cleanAddr(ap.Addr()), ap.Port()))
		}
	}
	if c := a.connAddr.Load(); c != nil && c.IsValid() {
		set.add(netip.AddrPortFrom(cleanAddr(c.Addr()), c.Port()))
	}
	host, port, err := serverHostPort(a.Cfg.ServerURL)
	if err == nil {
		if ip, err := netip.ParseAddr(host); err == nil {
			set.add(netip.AddrPortFrom(cleanAddr(ip), port))
		} else if resolve {
			rctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			ips, err := net.DefaultResolver.LookupNetIP(rctx, "ip", host)
			cancel()
			if err != nil {
				a.Log.Warn("isolation: cannot resolve the server name; using the known addresses", "server", host, "err", err)
			}
			for _, ip := range ips {
				set.add(netip.AddrPortFrom(cleanAddr(ip), port))
			}
		}
	}
	list := set.list
	if len(list) > maxServerAddrs {
		list = list[len(list)-maxServerAddrs:] // the newest ones
	}
	return list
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

// cleanDNS keeps the usable DNS servers: no loopback (always allowed), no
// unspecified address, no duplicates, at most maxDNSServers.
func cleanDNS(in []netip.Addr) []netip.Addr {
	var set addrSet[netip.Addr]
	for _, a := range in {
		a = cleanAddr(a)
		if a.IsValid() && !a.IsLoopback() && !a.IsUnspecified() && !a.IsMulticast() {
			set.add(a)
		}
	}
	if len(set.list) > maxDNSServers {
		return set.list[:maxDNSServers]
	}
	return set.list
}

func addrStrings(list []netip.AddrPort) []string {
	out := make([]string, len(list))
	for i, a := range list {
		out[i] = a.String()
	}
	return out
}

// isolate handles net.isolate.
func (a *Agent) isolate(ctx context.Context, raw json.RawMessage) (any, error) {
	var in proto.Isolate
	if err := args(raw, &in); err != nil {
		return nil, err
	}
	if len(in.Message) > proto.MaxIsolateMessage {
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
	var stored []string
	wasIsolated := old != nil && old.Isolated
	if wasIsolated {
		since, stored = old.Since, old.Servers
	}
	p := NetPolicy{Servers: a.serverTargets(ctx, stored, true), DNS: cleanDNS(DNSServers())}
	if len(p.Servers) == 0 {
		return nil, errors.New("the computer was not isolated: the address of the RMMZit server is unknown")
	}
	if err := Firewall.Apply(p); err != nil {
		return nil, fmt.Errorf("the computer was not isolated: %w", err)
	}
	st := &isolationState{Isolated: true, Since: since, Message: in.Message, Servers: addrStrings(p.Servers)}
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
	a.lastIso.Store(&proto.Isolation{Isolated: true, Since: since})
	a.Log.Warn("the computer is isolated from the network; only the channel to the server stays open", "allowed", p.Allowed())
	if in.Message != "" {
		go ShowMessage(in.Message)
	}
	return proto.Isolation{Isolated: true, Since: since, Allowed: p.Allowed()}, nil
}

// release handles net.release.
func (a *Agent) release() (any, error) {
	isoMu.Lock()
	defer isoMu.Unlock()
	if err := Firewall.Remove(); err != nil {
		return nil, fmt.Errorf("the isolation could not be removed: %w", err)
	}
	a.iso.Store(nil)
	a.lastIso.Store(&proto.Isolation{})
	if err := removeIsolationFile(a.Dir); err != nil {
		// The rules are gone now, but the next start would set them again.
		return nil, fmt.Errorf("the isolation rules were removed, but its state file could not be deleted (the isolation returns at the next start): %w", err)
	}
	a.Log.Warn("the network isolation is released")
	return proto.Isolation{}, nil
}

// restoreIsolation applies a recorded isolation again (service start,
// before the agent connects). It reports false when that failed, so the
// agent tries again before its next connection.
func (a *Agent) restoreIsolation(ctx context.Context) bool {
	isoMu.Lock()
	defer isoMu.Unlock()
	st, err := loadIsolation(a.Dir)
	if err != nil {
		a.Log.Error("isolation: cannot read the state file", "err", err)
		return true
	}
	if st == nil || !st.Isolated {
		return true
	}
	// First at once with the known addresses (no DNS wait), then with what
	// the server name resolves to now.
	p := NetPolicy{Servers: a.serverTargets(ctx, st.Servers, false), DNS: cleanDNS(DNSServers())}
	if len(p.Servers) == 0 {
		a.Log.Error("isolation: no server address is known; the isolation cannot be applied")
		return false
	}
	if err := Firewall.Apply(p); err != nil {
		a.Log.Error("isolation: cannot apply the network isolation again", "err", err)
		return false
	}
	a.iso.Store(st)
	a.lastIso.Store(&proto.Isolation{Isolated: true, Since: st.Since})
	a.Log.Warn("the computer is isolated from the network; only the channel to the server is open", "since", st.Since)
	if now := a.serverTargets(ctx, st.Servers, true); len(now) != len(p.Servers) {
		p.Servers = now
		if err := Firewall.Apply(p); err != nil {
			a.Log.Error("isolation: cannot add the server's current addresses", "err", err)
			return true
		}
		st.Servers = addrStrings(now)
		if err := saveIsolation(a.Dir, st); err != nil {
			a.Log.Warn("isolation: cannot save the state", "err", err)
		}
	}
	return true
}

// refreshIsolation checks the rules and keeps the state for hello and
// heartbeats: the server stays right after manual changes too.
func (a *Agent) refreshIsolation() {
	isoMu.Lock()
	defer isoMu.Unlock()
	st := a.iso.Load()
	active, err := Firewall.Active()
	if err != nil {
		a.Log.Warn("isolation: cannot check the rules", "err", err)
		active = st != nil
	}
	r := &proto.Isolation{Isolated: active}
	switch {
	case active && st != nil:
		r.Since = st.Since
	case !active && st != nil:
		a.Log.Warn("isolation: the rules are missing although the computer should be isolated (removed outside RMMZit?)")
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

// releaseOnForget removes the isolation when the agent is uninstalled, so
// a removed agent never leaves a computer cut off.
func releaseOnForget(dir string) error {
	isoMu.Lock()
	defer isoMu.Unlock()
	st, _ := loadIsolation(dir)
	active, _ := Firewall.Active()
	if st == nil && !active {
		return nil
	}
	if err := Firewall.Remove(); err != nil {
		return fmt.Errorf("cannot remove the network isolation: %w", err)
	}
	return removeIsolationFile(dir)
}
