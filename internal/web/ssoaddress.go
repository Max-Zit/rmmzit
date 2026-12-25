package web

import (
	"context"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
)

// The console's own address in single sign-on. The identity provider's
// answer names the address it was made for (SAML audience, recipient and
// destination; the redirect address of OpenID Connect), and that is worth
// something only when it is compared with an address the console knows, not
// with the Host header of the request that brought the answer.
//
// SSOSettings.Address is that address. A set-up saved before 0.30 has none:
// it goes on with the address in the browser, for SAML only when the
// console knows the name is its own: the certificate names it, or a
// signed-in administrator used the console there.

const (
	settingSSOHosts = "sso_hosts" // names administrators used the console at
	maxSSOHosts     = 10
)

var errSSOAddress = uiErr("The console does not know this address as its own. A local administrator must enter the address of the console in Settings → Single sign-on.")

// parseConsoleAddress checks an address like https://rmm.example.com:8443
// and returns it in one form (lower case, no default port, no path).
func parseConsoleAddress(v string) (string, error) {
	bad := uiErr("Enter the address of the console as browsers use it, e.g. https://rmm.example.com:8443.")
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.Trim(u.Path, "/") != "" {
		return "", bad
	}
	h := strings.ToLower(u.Hostname())
	if net.ParseIP(h) == nil && !hostNameRe(h) {
		return "", bad
	}
	if p := u.Port(); p != "" && p != "443" {
		return "https://" + net.JoinHostPort(h, p), nil
	}
	if strings.Contains(h, ":") {
		h = "[" + h + "]"
	}
	return "https://" + h, nil
}

// hostNameRe: a DNS name, also one without a dot (an internal server name).
func hostNameRe(h string) bool {
	return dnsNameRe.MatchString(h) || dnsNameRe.MatchString(h+".local")
}

// requestHost is the name or IP address in the Host header, without port.
func requestHost(r *http.Request) string {
	h := r.Host
	if x, _, err := net.SplitHostPort(h); err == nil {
		h = x
	}
	return strings.ToLower(strings.Trim(h, "[]"))
}

// ssoBase is the console's address for single sign-on.
func (s *Server) ssoBase(ctx context.Context, c SSOSettings, r *http.Request) (string, error) {
	if c.Address != "" {
		return c.Address, nil
	}
	if c.Protocol == "saml" && r.TLS != nil && !s.ownHost(ctx, requestHost(r)) {
		return "", errSSOAddress
	}
	return baseURL(r), nil
}

// ownHost reports whether the console knows a name as its own: from its
// certificate (also a wildcard of it: a sign-in that worked before 0.30 must
// go on), from the address agents are told, or because an administrator used
// the console there.
func (s *Server) ownHost(ctx context.Context, host string) bool {
	if s.TLS != nil {
		if i := s.TLS.Info(); i != nil && slices.ContainsFunc(i.Names, func(n string) bool { return certNames(n, host) }) {
			return true
		}
	}
	if strings.EqualFold(s.Cert(ctx).Hostname, host) {
		return true
	}
	if n, err := s.Network(ctx); err == nil && n.PublicAgentURL != "" {
		if u, err := url.Parse(n.PublicAgentURL); err == nil && strings.EqualFold(u.Hostname(), host) {
			return true
		}
	}
	s.ssoHosts.mu.Lock()
	defer s.ssoHosts.mu.Unlock()
	s.ssoHosts.load(ctx, s)
	return slices.Contains(s.ssoHosts.list, host)
}

// certNames reports whether a name of a certificate covers host ("*" for
// exactly one label).
func certNames(name, host string) bool {
	if rest, ok := strings.CutPrefix(name, "*."); ok {
		_, parent, dot := strings.Cut(host, ".")
		return dot && net.ParseIP(host) == nil && strings.EqualFold(parent, rest)
	}
	return strings.EqualFold(name, host)
}

// ssoHostList are the names of settingSSOHosts, read once.
type ssoHostList struct {
	mu     sync.Mutex
	loaded bool
	list   []string
}

func (l *ssoHostList) load(ctx context.Context, s *Server) {
	if !l.loaded {
		l.loaded = s.store.GetSetting(ctx, settingSSOHosts, &l.list) == nil
	}
}

// learnHost remembers the name an administrator uses the console at (a
// browser does not send a wrong Host, and whoever holds an administrator's
// session needs no trick).
func (s *Server) learnHost(ctx context.Context, r *http.Request) {
	host := requestHost(r)
	if len(host) > 253 || net.ParseIP(host) == nil && !hostNameRe(host) {
		return
	}
	s.ssoHosts.mu.Lock()
	defer s.ssoHosts.mu.Unlock()
	s.ssoHosts.load(ctx, s)
	if !s.ssoHosts.loaded || slices.Contains(s.ssoHosts.list, host) || len(s.ssoHosts.list) >= maxSSOHosts {
		return
	}
	list := append(slices.Clone(s.ssoHosts.list), host)
	if err := s.store.SetSetting(ctx, settingSSOHosts, list); err != nil {
		s.log.Warn("cannot remember the address of the console", "err", err)
		return
	}
	s.ssoHosts.list = list
}
