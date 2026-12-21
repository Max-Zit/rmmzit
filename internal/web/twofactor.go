package web

import (
	"net/http"
	"net/netip"
	"slices"
	"strings"

	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/netacl"
	"github.com/max-zit/rmmzit/internal/store"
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
// A request from a trusted proxy that named no client (RemoteAddr is
// still the proxy) is never from a trusted network: a proxy that does not
// send the headers must not lift the second factor for everyone behind it.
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
		if _, via := r.Context().Value(proxyPeerKey{}).(netip.Addr); !via && s.Trusted.Has(a) {
			return ""
		}
		nets, err := netacl.Parse(x.TwoFactorNets)
		if err == nil && netacl.Contains(nets, a) {
			return "password only, trusted network"
		}
	}
	return ""
}

// errNoFactorOutside refuses a password sign-in from outside the trusted
// networks for an account that has no second factor yet.
var errNoFactorOutside = uiErr("Two-factor sign-in is not set up for this account. Sign in from a trusted network and set it up under My account, or ask an administrator.")

// selfEnroll: the account signs in with a password here (local or Active
// Directory / LDAP) and has no second factor yet, so it may set one up
// itself while signed in (My account).
func selfEnroll(u *store.User) bool {
	return !u.TOTPEnabled && (u.Source == "local" || u.Source == "ldap")
}

// noFactorOutside: "not required from trusted networks", the request comes
// from elsewhere and the account has no second factor yet. Setting one up
// now would let whoever has the password register their own, so the
// sign-in is refused instead. Single sign-on keeps its own rule.
func (s *Server) noFactorOutside(r *http.Request, u *store.User) bool {
	return selfEnroll(u) && s.security(r.Context()).twoFAMode() == twoFATrusted && s.passwordOnly(r) == ""
}

// handleAccount2FAStart begins setting up the authenticator app from My
// account, confirmed with the account's password (a forgotten open browser
// is not enough). The key is shown only in this answer.
func (s *Server) handleAccount2FAStart(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if !selfEnroll(u) {
		s.redirect(w, r, "/account", "Unknown action.")
		return
	}
	if !s.stepUp(w, r, "two-factor setup", errWrongPassword, func() (stepResult, error) {
		return s.checkAccountPassword(r, u, r.FormValue("password"))
	}, s.accountFail(w, r)) {
		return
	}
	secret := auth.NewTOTPSecret()
	if err := s.store.SetPendingTOTP(r.Context(), u.ID, secret); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "2fa.setup", "user:"+u.Username, "authenticator app setup started from My account")
	d := &enrollData{Secret: secret, Next: "/account", Action: "/account/2fa/confirm", Account: true}
	d.QR, _ = auth.QRFor(auth.TOTPURI(secret, u.Username))
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusOK, "enroll", &Page{Title: "Set up two-factor sign-in", Data: d})
}

// handleAccount2FAConfirm finishes it with a code from the app. A wrong
// code counts like a wrong step-up answer; the key is not shown again
// (the setup starts over with the password), so a session cookie alone
// never reveals it.
func (s *Server) handleAccount2FAConfirm(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if !selfEnroll(u) {
		s.redirect(w, r, "/account", "Unknown action.")
		return
	}
	tf, err := s.store.GetTwoFactor(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	var step int64
	if !s.stepUp(w, r, "second factor setup", errSetupCode, func() (stepResult, error) {
		st, ok := auth.TOTPVerify(tf.Secret, r.FormValue("code"), s.now(), 0)
		if tf.Secret == "" || !ok {
			return stepWrong, nil
		}
		step = st
		return stepRight, nil
	}, s.accountFail(w, r)) {
		return
	}
	plain, hashed := auth.NewRecoveryCodes()
	if err := s.store.EnableTOTP(r.Context(), u.ID, step, hashed); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "2fa.enable", "user:"+u.Username, "authenticator app set up from My account")
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusOK, "recoverycodes", &Page{Title: "Set up two-factor sign-in", Data: &enrollData{Codes: plain, Next: "/account"}})
}

var errSetupCode = uiErr("The code is wrong. Check that the time of your phone is correct and start the setup again.")

type twoFAChange struct {
	Mode string
	Nets string // as entered, for the form after an error
}

// loopbackNets are the server itself.
var loopbackNets = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}

// checkTrustedNets refuses trusted networks with the server itself or a
// trusted proxy in them: sign-ins through a proxy on the server, or through
// a proxy that sends no client address, would all come from there.
func (s *Server) checkTrustedNets(r *http.Request, nets []netip.Prefix) error {
	n, err := s.Network(r.Context())
	if err != nil {
		return err
	}
	proxies, _ := netacl.Parse(n.TrustedProxies)
	for _, p := range nets {
		for _, l := range loopbackNets {
			if p.Overlaps(l) {
				return uiErrf("%s contains the server itself (127.0.0.0/8 or ::1). Sign-ins through a proxy on the server come from there, so it cannot be a trusted network.", p.String())
			}
		}
		for _, q := range proxies {
			if p.Overlaps(q) {
				return uiErrf("%s contains the trusted proxy %s (Settings → Network). Sign-ins through the proxy count by the client address; the proxy itself cannot be a trusted network.", p.String(), q.String())
			}
		}
	}
	return nil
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
		if err := s.checkTrustedNets(r, nets); err != nil {
			fail(err)
			return
		}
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
	// Only the two-factor fields change, on the settings as they are now
	// (a session settings save may have come in meanwhile).
	s.securityMu.Lock()
	defer s.securityMu.Unlock()
	current, err := s.securityForSave(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	old = current
	cur := old
	cur.TwoFactor, cur.TwoFactorNets = x.TwoFactor, x.TwoFactorNets
	x = cur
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
