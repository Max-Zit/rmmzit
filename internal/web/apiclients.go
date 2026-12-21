package web

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/netacl"
)

// Trusted API clients (Settings → Security): single addresses of central
// consoles (FullZit) that poll the API. A wrong, expired or revoked API
// token from such an address answers 401 with a WWW-Authenticate reason
// and is NOT counted toward the block of the address, so a stale token in
// the central console cannot lock the administrators behind that address
// out. Instead such an address may get only trustedAPIFailsPerMinute
// tokens wrong a minute (then 429). Nothing else changes for them: console
// sign-ins and step-up answers count exactly as for everybody else, an
// existing block still applies, and the allow-list and the token's role
// hold as always.
const (
	maxTrustedAPIClients     = 20
	trustedAPIFailsPerMinute = 30
)

// validateAPIClients: at most maxTrustedAPIClients single addresses, not
// the server itself. Trusted proxies are checked on save (checkAPIClients),
// as they are a setting of their own.
func (x SecuritySettings) validateAPIClients() error {
	if len(x.TrustedAPIClients) > maxTrustedAPIClients {
		return uiErrf("At most %d trusted API clients.", maxTrustedAPIClients)
	}
	for _, a := range x.TrustedAPIClients {
		p, err := netacl.ParsePrefix(a)
		if err != nil {
			return uiErrf("%q is not an IP address.", a)
		}
		if !p.IsSingleIP() {
			// A whole network whose wrong tokens never count is not what
			// this is for: name the machines themselves.
			return uiErrf("%s is a network. Enter single addresses of the central consoles (a /32 or /128 at most).", a)
		}
		if p.Addr().IsLoopback() || p.Addr().IsUnspecified() {
			return uiErrf("%s is the server itself. Calls from there are never blocked anyway, and calls through a proxy on the server come from there.", a)
		}
	}
	return nil
}

// checkAPIClients refuses a trusted proxy as a trusted API client: every
// call through the proxy that names no client comes from its address.
func (s *Server) checkAPIClients(r *http.Request, list []netip.Prefix) error {
	n, err := s.Network(r.Context())
	if err != nil {
		return err
	}
	proxies, _ := netacl.Parse(n.TrustedProxies)
	for _, p := range list {
		for _, q := range proxies {
			if q.Contains(p.Addr()) {
				return uiErrf("%s is the trusted proxy %s (Settings → Network). Calls through the proxy count by the client address; the proxy itself cannot be a trusted API client.", p.Addr().String(), q.String())
			}
		}
	}
	return nil
}

// trustedAPIClient: the request comes from a trusted API client.
// r.RemoteAddr is the real client address (Server.forwarded); a request
// from a trusted proxy that named no client is never trusted, whatever
// the list says.
func (s *Server) trustedAPIClient(r *http.Request) bool {
	list := s.security(r.Context()).TrustedAPIClients
	if len(list) == 0 {
		return false
	}
	a, ok := netacl.AddrOf(r.RemoteAddr)
	if !ok || a.IsLoopback() {
		return false
	}
	if _, via := r.Context().Value(proxyPeerKey{}).(netip.Addr); !via && s.Trusted.Has(a) {
		return false
	}
	nets, err := netacl.Parse(list)
	return err == nil && netacl.Contains(nets, a)
}

// apiClientFail counts a wrong token of a trusted API client and reports
// whether it is still within trustedAPIFailsPerMinute; if not, how long
// until the oldest failure of the minute drops out.
func (g *loginGuard) apiClientFail(ip string) (bool, time.Duration) {
	now := g.now()
	since := now.Add(-time.Minute)
	g.mu.Lock()
	defer g.mu.Unlock()
	l := prune(g.apiFails[ip], since)
	if len(l) >= trustedAPIFailsPerMinute {
		g.apiFails[ip] = l
		return false, max(l[0].Sub(since), time.Second)
	}
	g.apiFails[ip] = append(l, now)
	return true, 0
}

// handleSecurityAPIClients changes the trusted API clients.
// Administrators only (the route), confirmed with the administrator's own
// code (or the password when the account has no second factor), audited
// with old and new.
func (s *Server) handleSecurityAPIClients(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	old := s.security(r.Context())
	entered := r.FormValue("trusted_api_clients")
	x := old
	x.TrustedAPIClients = netacl.Split(entered)
	fail := func(err error) {
		s.showSecurityData(w, r, http.StatusBadRequest, old, &securityData{APIClients: &entered}, s.errText(r, err))
	}
	if err := x.validateAPIClients(); err != nil {
		fail(err)
		return
	}
	list, err := netacl.Parse(x.TrustedAPIClients)
	if err != nil {
		fail(err)
		return
	}
	if err := s.checkAPIClients(r, list); err != nil {
		fail(err)
		return
	}
	x.TrustedAPIClients = slices.Compact(slices.Sorted(slices.Values(netacl.Strings(list))))
	if len(x.TrustedAPIClients) == 0 {
		x.TrustedAPIClients = nil
	}
	wrong := errWrongCode
	if !u.TOTPEnabled {
		wrong = errWrongPassword
	}
	if !s.stepUp(w, r, "trusted API clients", wrong, func() (stepResult, error) {
		return s.checkOwnFactor(r, u, r.FormValue("confirm"))
	}, fail) {
		return
	}
	// Only this field changes, on the settings as they are now.
	s.securityMu.Lock()
	defer s.securityMu.Unlock()
	if old, err = s.securityForSave(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	cur := old
	cur.TrustedAPIClients = x.TrustedAPIClients
	if slices.Equal(cur.TrustedAPIClients, old.TrustedAPIClients) {
		s.redirect(w, r, "/settings/security", "Saved.")
		return
	}
	if err := s.store.SetSetting(r.Context(), settingSecurity, cur); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.apiclients", "settings", "trusted API clients %s → %s",
		apiClientList(old.TrustedAPIClients), apiClientList(cur.TrustedAPIClients))
	s.redirect(w, r, "/settings/security", "Saved.")
}

// apiClientList writes the list for the audit log.
func apiClientList(l []string) string {
	if len(l) == 0 {
		return "(none)"
	}
	return strings.Join(l, ", ")
}
