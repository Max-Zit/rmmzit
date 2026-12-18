package web

import (
	"net/http"
	"slices"
	"strings"

	"github.com/max-zit/rmmzit/internal/netacl"
)

// Two-factor sign-in (Settings → Security). The mode decides for every
// account with a password sign-in here (local and Active Directory /
// LDAP): in "off", and in "trusted" for a client address in one of the
// trusted networks, the password alone completes the sign-in. Such a
// user is not asked for a code and not sent to set up the authenticator
// app, also when one is set up already. Everywhere else the second factor
// is required as always. Single sign-on (its own "require RMMZit's
// second factor" option) and API tokens do not change.
const (
	twoFARequired = "required"
	twoFATrusted  = "trusted"
	twoFAOff      = "off"
	// maxTwoFANets limits the trusted networks.
	maxTwoFANets = 50
)

// twoFAMode is the mode with "" (settings saved before 0.24) as required.
func (x SecuritySettings) twoFAMode() string {
	if x.TwoFactor == "" {
		return twoFARequired
	}
	return x.TwoFactor
}

func (x SecuritySettings) validateTwoFactor() error {
	switch x.TwoFactor {
	case "", twoFARequired, twoFAOff, twoFATrusted:
	default:
		return uiErr("Unknown two-factor sign-in setting.")
	}
	if len(x.TwoFactorNets) > maxTwoFANets {
		return uiErrf("At most %d trusted networks.", maxTwoFANets)
	}
	for _, n := range x.TwoFactorNets {
		p, err := netacl.ParsePrefix(n)
		if err != nil {
			return uiErrf("%q is not an IP address or network (example: 192.168.1.0/24).", n)
		}
		if p.Bits() == 0 {
			return uiErr("A trusted network cannot be every address (0.0.0.0/0 or ::/0). To sign in with the password only from everywhere, choose \"Off (password only)\".")
		}
	}
	if x.TwoFactor == twoFATrusted && len(x.TwoFactorNets) == 0 {
		return uiErr("Enter at least one trusted network.")
	}
	return nil
}

// passwordOnly tells why a password sign-in from this request needs no
// second factor ("" = it needs one). r.RemoteAddr is the real client
// address: Server.forwarded has already taken it from a trusted proxy.
func (s *Server) passwordOnly(r *http.Request) string {
	if s.DevNo2FA {
		return "password only, development mode"
	}
	x := s.security(r.Context())
	switch x.twoFAMode() {
	case twoFAOff:
		return "password only, two-factor sign-in is off"
	case twoFATrusted:
		a, ok := netacl.AddrOf(r.RemoteAddr)
		if !ok {
			return ""
		}
		nets, err := netacl.Parse(x.TwoFactorNets)
		if err == nil && netacl.Contains(nets, a) {
			return "password only, trusted network"
		}
	}
	return ""
}

type twoFAChange struct {
	Mode string
	Nets string // as entered, for the form after an error
}

// handleSecurity2FA changes the two-factor mode. Administrators only (the
// route), confirmed with the administrator's own code (or the password
// when the account has no second factor), audited with old and new.
func (s *Server) handleSecurity2FA(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	old := s.security(r.Context())
	x := old
	x.TwoFactor = strings.TrimSpace(r.FormValue("two_factor"))
	entered := &twoFAChange{Mode: x.TwoFactor, Nets: r.FormValue("two_factor_networks")}
	x.TwoFactorNets = netacl.Split(entered.Nets)
	fail := func(err error) {
		s.showSecurityForm(w, r, http.StatusBadRequest, old, entered, s.errText(r, err))
	}
	if err := x.validateTwoFactor(); err != nil {
		fail(err)
		return
	}
	if nets, err := netacl.Parse(x.TwoFactorNets); err == nil {
		x.TwoFactorNets = netacl.Strings(nets)
	}
	if x.TwoFactor == "" {
		x.TwoFactor = twoFARequired
	}
	wrong := errWrongCode
	if !u.TOTPEnabled {
		wrong = errWrongPassword
	}
	if !s.stepUp(w, r, "two-factor setting", wrong, func() (stepResult, error) {
		return s.checkOwnFactor(r, u, r.FormValue("confirm"))
	}, fail) {
		return
	}
	if x.twoFAMode() == old.twoFAMode() && slices.Equal(x.TwoFactorNets, old.TwoFactorNets) {
		s.redirect(w, r, "/settings/security", "Saved.")
		return
	}
	if err := s.store.SetSetting(r.Context(), settingSecurity, x); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.2fa", "settings", "two-factor sign-in %s → %s; trusted networks %v → %v",
		old.twoFAMode(), x.twoFAMode(), old.TwoFactorNets, x.TwoFactorNets)
	s.redirect(w, r, "/settings/security", "Saved.")
}

// twoFABanner is the mode administrators are warned about on every page
// ("" while two-factor sign-in is required, or in development mode,
// which has its own warning).
func (s *Server) twoFABanner(r *http.Request) string {
	if s.DevNo2FA {
		return ""
	}
	if m := s.security(r.Context()).twoFAMode(); m != twoFARequired {
		return m
	}
	return ""
}
