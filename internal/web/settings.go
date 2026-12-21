package web

import (
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/helper"
	"github.com/max-zit/rmmzit/internal/netacl"
	"github.com/max-zit/rmmzit/internal/store"
)

type networkData struct {
	N            NetworkSettings
	TimeZone     string
	Zones        []string
	HelperOK     bool
	Server       serverNetwork
	Last         *helper.Result
	MgmtText     string
	AgentText    string
	ProxyText    string
	RunningMgmt  string
	RunningAgent string
	Restart      bool
	Override     bool
	ClientIP     string
	Fingerprint  string
}

func (s *Server) handleNetwork(w http.ResponseWriter, r *http.Request) {
	n, err := s.Network(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.showNetwork(w, r, http.StatusOK, n, "")
}

func (s *Server) showNetwork(w http.ResponseWriter, r *http.Request, status int, n NetworkSettings, errMsg string) {
	d := &networkData{N: n, MgmtText: strings.Join(n.MgmtAllowed, "\n"), AgentText: strings.Join(n.AgentAllowed, "\n"),
		ProxyText: strings.Join(n.TrustedProxies, "\n"), RunningMgmt: s.RunningMgmt, RunningAgent: s.RunningAgent, ClientIP: clientIP(r), Fingerprint: s.AgentFingerprint}
	d.Override = s.ListenOverride
	d.TimeZone, d.Zones, d.HelperOK, d.Server = helper.SystemTimeZone(""), timeZones(), s.helperOK(), readServerNetwork()
	if res := s.lastHelperResult(); res != nil && res.Action != helper.ActionUpdate && s.now().Sub(res.Started) < time.Hour {
		d.Last = res
	}
	d.Restart = s.RunningMgmt != "" && !s.ListenOverride && (n.MgmtListen != s.RunningMgmt || n.AgentListen != s.RunningAgent)
	p := &Page{Title: "Network and access", Nav: "settings", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "network", p)
}

func (s *Server) handleNetworkSave(w http.ResponseWriter, r *http.Request) {
	n := NetworkSettings{
		MgmtListen: strings.TrimSpace(r.FormValue("mgmt_listen")), AgentListen: strings.TrimSpace(r.FormValue("agent_listen")),
		MgmtAllowed: netacl.Split(r.FormValue("mgmt_allowed")), AgentAllowed: netacl.Split(r.FormValue("agent_allowed")), TrustedProxies: netacl.Split(r.FormValue("trusted_proxies")),
		PublicAgentURL: strings.TrimRight(strings.TrimSpace(r.FormValue("public_agent_url")), "/"), PreferRealIP: r.FormValue("prefer_real_ip") == "1",
	}
	if err := n.Validate(); err != nil {
		s.showNetwork(w, r, http.StatusBadRequest, n, err.Error())
		return
	}
	// Normalize, and refuse a list that would lock out the administrator
	// who is saving it (loopback always works anyway).
	mg, _ := netacl.Parse(n.MgmtAllowed)
	ag, _ := netacl.Parse(n.AgentAllowed)
	tp, _ := netacl.Parse(n.TrustedProxies)
	n.MgmtAllowed, n.AgentAllowed, n.TrustedProxies = netacl.Strings(mg), netacl.Strings(ag), netacl.Strings(tp)
	// Through a trusted proxy that this list drops, the request would then
	// come from the proxy itself: it must be allowed.
	if p, ok := r.Context().Value(proxyPeerKey{}).(netip.Addr); ok && !netacl.Contains(tp, p) && !p.IsLoopback() && !netacl.Contains(mg, p) {
		s.showNetwork(w, r, http.StatusBadRequest, n, translate(s.lang(r, userFrom(r)),
			"You reach the console through the proxy %s; without it in the trusted proxies, the proxy must be in the allowed networks, otherwise saving would lock you out.", p.String()))
		return
	}
	// X-Real-IP first may name another address for this very request.
	if p, ok := r.Context().Value(proxyPeerKey{}).(netip.Addr); ok && n.PreferRealIP && netacl.Contains(tp, p) {
		t := netacl.NewTrusted(tp)
		t.SetPreferRealIP(true)
		if a, ok, err := netacl.ForwardedFor(t, r.Header.Values("X-Forwarded-For"), r.Header.Get("X-Real-IP")); err == nil && ok && !netacl.Contains(mg, a) {
			s.showNetwork(w, r, http.StatusBadRequest, n, translate(s.lang(r, userFrom(r)),
				"Your address %s is not in the list of networks allowed to reach the console; saving it would lock you out. Add it first.", a.String()))
			return
		}
	}
	if a, ok := netacl.AddrOf(r.RemoteAddr); ok && !a.IsLoopback() && !netacl.Contains(mg, a) {
		s.showNetwork(w, r, http.StatusBadRequest, n, translate(s.lang(r, userFrom(r)),
			"Your address %s is not in the list of networks allowed to reach the console; saving it would lock you out. Add it first.", a.String()))
		return
	}
	old, _ := s.Network(r.Context())
	if err := s.SaveNetwork(r.Context(), n); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.network", "settings", "console %s allowed %v; agents %s allowed %v; public agent URL %q; trusted proxies %v, X-Real-IP first %v (was: console %s allowed %v; agents %s allowed %v; trusted proxies %v, X-Real-IP first %v)",
		n.MgmtListen, n.MgmtAllowed, n.AgentListen, n.AgentAllowed, n.PublicAgentURL, n.TrustedProxies, n.PreferRealIP, old.MgmtListen, old.MgmtAllowed, old.AgentListen, old.AgentAllowed, old.TrustedProxies, old.PreferRealIP)
	msg := "Saved. The allowed networks apply immediately."
	if s.RunningMgmt != "" && !s.ListenOverride && (n.MgmtListen != s.RunningMgmt || n.AgentListen != s.RunningAgent) {
		msg = "Saved. The allowed networks apply immediately; restart the RMMZit service to use the new ports."
	}
	s.redirect(w, r, "/settings/network", msg)
}

type securityData struct {
	X      SecuritySettings
	Blocks []store.Block
	Users  []string // throttled usernames
	// TwoFA is the two-factor form: the saved mode, or what was entered.
	TwoFA *twoFAChange
	// APIClients is the trusted API clients form: the saved list, or what
	// was entered.
	APIClients *string
}

func (s *Server) handleSecurity(w http.ResponseWriter, r *http.Request) {
	s.showSecurity(w, r, http.StatusOK, s.security(r.Context()), "")
}

func (s *Server) showSecurity(w http.ResponseWriter, r *http.Request, status int, x SecuritySettings, errMsg string) {
	s.showSecurityForm(w, r, status, x, nil, errMsg)
}

func (s *Server) showSecurityForm(w http.ResponseWriter, r *http.Request, status int, x SecuritySettings, tf *twoFAChange, errMsg string) {
	s.showSecurityData(w, r, status, x, &securityData{TwoFA: tf}, errMsg)
}

// showSecurityData shows the page with the forms of d that were entered
// (TwoFA, APIClients); the others show x.
func (s *Server) showSecurityData(w http.ResponseWriter, r *http.Request, status int, x SecuritySettings, d *securityData, errMsg string) {
	blocks, err := s.store.Blocks(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if d.TwoFA == nil {
		d.TwoFA = &twoFAChange{Mode: x.twoFAMode(), Nets: strings.Join(x.TwoFactorNets, "\n")}
	}
	if d.APIClients == nil {
		t := strings.Join(x.TrustedAPIClients, "\n")
		d.APIClients = &t
	}
	d.X, d.Blocks, d.Users = x, blocks, s.guard.throttledUsers(r.Context())
	p := &Page{Title: "Sign-in and security", Nav: "settings", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "security", p)
}

func (s *Server) handleSecuritySave(w http.ResponseWriter, r *http.Request) {
	num := func(k string) int { n, _ := strconv.Atoi(strings.TrimSpace(r.FormValue(k))); return n }
	// The two-factor setting has its own form (handleSecurity2FA) and stays.
	s.securityMu.Lock()
	defer s.securityMu.Unlock()
	x, err := s.securityForSave(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	x.SessionHours, x.IdleMinutes, x.MaxAttempts = num("session_hours"), num("idle_minutes"), num("max_attempts")
	x.WindowMinutes, x.BlockMinutes = num("window_minutes"), num("block_minutes")
	if err := x.Validate(); err != nil {
		s.showSecurity(w, r, http.StatusBadRequest, x, s.errText(r, err))
		return
	}
	if err := s.store.SetSetting(r.Context(), settingSecurity, x); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.security", "settings", "sessions %dh, idle %dmin; block after %d failures in %dmin for %dmin",
		x.SessionHours, x.IdleMinutes, x.MaxAttempts, x.WindowMinutes, x.BlockMinutes)
	s.redirect(w, r, "/settings/security", "Saved.")
}

func (s *Server) handleUnblock(w http.ResponseWriter, r *http.Request) {
	ip := strings.TrimSpace(r.FormValue("ip"))
	if !validBlockKey(ip) {
		s.showSecurity(w, r, http.StatusBadRequest, s.security(r.Context()), "Not an IP address.")
		return
	}
	if _, err := s.store.Unblock(r.Context(), ip); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "login.unblock", "ip:"+ip, "sign-in block lifted")
	s.redirect(w, r, "/settings/security", "Block lifted.")
}

// handleUnthrottle lifts the username throttle of a user.
func (s *Server) handleUnthrottle(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.FormValue("username"))
	if name == "" || len(name) > 256 {
		s.showSecurity(w, r, http.StatusBadRequest, s.security(r.Context()), "Enter a username.")
		return
	}
	s.guard.clearUser(name)
	s.audit(r, "login.unthrottle", "user:"+name, "username throttle lifted")
	s.redirect(w, r, "/settings/security", "Throttle lifted.")
}

type auditData struct {
	Entries []store.AuditEntry
	Targets map[string]auditTarget
	Check   store.AuditCheck
	Q       string
	Next    int64
}

func (s *Server) handleAudit(w http.ResponseWriter, r *http.Request) {
	before, _ := strconv.ParseInt(r.FormValue("before"), 10, 64)
	q := strings.TrimSpace(r.FormValue("q"))
	if len(q) > 200 {
		q = q[:200]
	}
	list, err := s.store.AuditEntries(r.Context(), store.AuditFilter{Query: q, Before: before, Limit: 100})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	check, err := s.store.VerifyAudit(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := &auditData{Entries: list, Check: check, Q: q}
	raw := make([]string, 0, len(list))
	for _, e := range list {
		raw = append(raw, e.Target)
	}
	d.Targets = s.auditTargets(r.Context(), raw)
	if len(list) == 100 {
		d.Next = list[len(list)-1].ID
	}
	s.render(w, r, http.StatusOK, "audit", &Page{Title: "Audit log", Nav: "audit", Data: d})
}

// validBlockKey: "all", an address or an IPv6 /64, optionally of the agent
// port ("agent:" in front).
func validBlockKey(k string) bool {
	if k == "all" {
		return true
	}
	k = strings.TrimPrefix(k, store.AgentScope)
	if _, ok := netacl.AddrOf(k); ok {
		return true
	}
	p, err := netip.ParsePrefix(k)
	return err == nil && p.Addr().Is6() && p.Bits() == 64
}
