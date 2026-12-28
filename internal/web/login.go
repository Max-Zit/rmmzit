package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"os"
	"path"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/netacl"
	"github.com/max-zit/rmmzit/internal/store"
)

type ctxKey int

const (
	ctxUser ctxKey = iota
	ctxSession
)

func userFrom(r *http.Request) *store.User {
	u, _ := r.Context().Value(ctxUser).(*store.User)
	return u
}

func sessionFrom(r *http.Request) *store.Session {
	x, _ := r.Context().Value(ctxSession).(*store.Session)
	return x
}

// cookieName: the __Host- prefix makes browsers refuse the cookie unless
// it is Secure, host-only and for path / (not possible on the dev HTTP listener).
func cookieName(r *http.Request) string {
	if r.TLS != nil {
		return "__Host-czsession"
	}
	return "czsession"
}

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, tok string, life time.Duration) {
	// #nosec G124 -- Secure whenever the request came over TLS; plain HTTP is only the loopback dev listener
	http.SetCookie(w, &http.Cookie{Name: cookieName(r), Value: tok, Path: "/", MaxAge: int(life.Seconds()),
		HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
}

func (s *Server) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	// #nosec G124 -- Secure whenever the request came over TLS; plain HTTP is only the loopback dev listener
	http.SetCookie(w, &http.Cookie{Name: cookieName(r), Path: "/", MaxAge: -1, HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
}

// loadSession puts the user of a full session into the request context
// (and the session of any stage).
func (s *Server) loadSession(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie(cookieName(r))
		if err != nil || strings.HasPrefix(r.URL.Path, "/static/") {
			next.ServeHTTP(w, r)
			return
		}
		sec := s.security(r.Context())
		x, err := s.store.SessionByToken(r.Context(), c.Value, time.Duration(sec.IdleMinutes)*time.Minute)
		if err != nil {
			if !errors.Is(err, store.ErrNotFound) {
				s.serverError(w, r, err)
				return
			}
			s.clearSessionCookie(w, r)
			next.ServeHTTP(w, r)
			return
		}
		ctx := context.WithValue(r.Context(), ctxSession, x)
		if x.Stage == store.StageFull {
			u, err := s.store.UserByID(r.Context(), x.UserID)
			if err != nil || u.Disabled || s.signInOff(r.Context(), u) {
				_ = s.store.DeleteSession(r.Context(), x.Hash)
				s.clearSessionCookie(w, r)
				next.ServeHTTP(w, r)
				return
			}
			_ = s.store.TouchSession(r.Context(), x)
			ctx = context.WithValue(ctx, ctxUser, u)
			if u.IsAdmin() {
				s.learnHost(r.Context(), r)
			}
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// requireUser sends visitors without a full session to the sign-in, and
// users who must change their password to their account page.
func (s *Server) requireUser(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := userFrom(r)
		if u == nil {
			if n, err := s.store.UserCount(r.Context()); err == nil && n == 0 {
				http.Redirect(w, r, "/setup", http.StatusSeeOther)
				return
			}
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/login?next="+url.QueryEscape(safeNext(r.URL.RequestURI())), http.StatusSeeOther)
				return
			}
			http.Error(w, "signed out", http.StatusUnauthorized)
			return
		}
		if u.MustChangePassword && r.URL.Path != "/account" && r.URL.Path != "/account/password" {
			http.Redirect(w, r, "/account", http.StatusSeeOther)
			return
		}
		// Some actions wait for a device longer than the two minutes that
		// are enough for visitors (deleting a folder, reading events).
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(slowAction))
		next(w, r)
	})
}

// slowAction is longer than any action a page waits for.
const slowAction = 10 * time.Minute

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !userFrom(r).IsAdmin() {
			s.forbidden(w, r)
			return
		}
		next(w, r)
	}
}

// safeNext keeps only local paths (no open redirects).
func safeNext(p string) string {
	if !isLocalURL(p) {
		return "/"
	}
	return p
}

// isLocalURL reports whether p is a path on this console: it starts with
// one "/" and names no scheme or host, also not the way a browser would
// read it ("/\evil.example" is "//evil.example" to some).
func isLocalURL(p string) bool {
	// Browsers drop tabs and newlines from URLs, so "/<TAB>/evil.example"
	// would become "//evil.example": refuse every control character.
	if strings.IndexFunc(p, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
		return false
	}
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") {
		return false
	}
	// http.Redirect cleans the path before the "?" ("/./\evil" becomes
	// "/\evil"), so no "\" may be in it at all, and the cleaned path must
	// still start with one "/" only.
	pp, _, _ := strings.Cut(p, "?")
	if strings.Contains(pp, "\\") || strings.HasPrefix(path.Clean(pp), "//") {
		return false
	}
	u, err := url.Parse(p)
	return err == nil && u.Scheme == "" && u.Hostname() == "" && u.User == nil
}

// ---- first-run setup

type setupData struct {
	Username  string
	NeedToken bool
}

// handleSetup creates the first administrator. It works only while there
// are no users, and asks for the one-time token from the server's data
// directory, so nobody else on the network can claim a fresh server.
func (s *Server) handleSetup(w http.ResponseWriter, r *http.Request) {
	// The form is here already (signInBody). One setup at a time, from the
	// look at the accounts to the first one: the token is gone after it.
	s.setupMu.Lock()
	defer s.setupMu.Unlock()
	n, err := s.store.UserCount(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if n > 0 {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	p := &Page{Title: "Set up RMMZit", Data: &setupData{NeedToken: s.setupToken != ""}}
	if r.Method == http.MethodGet {
		s.render(w, r, http.StatusOK, "setup", p)
		return
	}
	d := p.Data.(*setupData)
	d.Username = strings.TrimSpace(r.FormValue("username"))
	fail := func(msg string) {
		p.Error = translate(s.lang(r, nil), msg)
		s.render(w, r, http.StatusBadRequest, "setup", p)
	}
	ip := clientIP(r)
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() {
		fail("Too many failed attempts from your address. Try again later.")
		return
	}
	if s.setupToken != "" && subtle.ConstantTimeCompare([]byte(strings.TrimSpace(r.FormValue("token"))), []byte(s.setupToken)) != 1 {
		s.guard.fail(r.Context(), ip, "", "setup token")
		fail("The setup token is wrong. It is in the file setup-token.txt in the server's data directory.")
		return
	}
	if r.FormValue("password") != r.FormValue("password2") {
		fail("The passwords do not match.")
		return
	}
	u, err := s.store.CreateUser(r.Context(), store.NewUser{Username: d.Username, Password: r.FormValue("password"), Role: store.RoleAdmin, DisplayName: r.FormValue("display_name"), First: true})
	if errors.Is(err, store.ErrNotFirst) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err != nil {
		fail(err.Error())
		return
	}
	s.setupToken = ""
	if s.SetupTokenFile != "" {
		_ = os.Remove(s.SetupTokenFile)
	}
	s.auditAs(r, u.Username, "setup", "user:"+u.Username, "first administrator created")
	s.log.Info("first administrator created", "user", u.Username, "ip", ip)
	// The administrator must set up the second factor before the session is full.
	tok, _, err := s.store.CreateSession(r.Context(), u.ID, store.StageMFA, store.MFATimeout, ip, r.UserAgent())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.setSessionCookie(w, r, tok, store.MFATimeout)
	http.Redirect(w, r, "/login/enroll", http.StatusSeeOther)
}

// ---- sign-in

type loginData struct {
	Username string
	Next     string
	SSO      string // label of the single sign-on button ("" = none)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if n, err := s.store.UserCount(r.Context()); err == nil && n == 0 {
		http.Redirect(w, r, "/setup", http.StatusSeeOther)
		return
	}
	d := &loginData{Next: safeNext(r.FormValue("next"))}
	if c := s.SSO(r.Context()); c.Protocol != "" {
		d.SSO = c.label()
	}
	p := &Page{Title: "Sign in", Data: d}
	if r.Method == http.MethodGet {
		if userFrom(r) != nil {
			http.Redirect(w, r, d.Next, http.StatusSeeOther)
			return
		}
		s.render(w, r, http.StatusOK, "login", p)
		return
	}
	began := time.Now()
	d.Username = clipText(strings.TrimSpace(r.FormValue("username")), maxTypedName)
	ip := clientIP(r)
	// A directory that does not answer must not hold up local accounts.
	leave, ok := s.guard.enter(r.Context(), ip, s.asksDirectory(r.Context(), d.Username))
	if !ok {
		return
	}
	defer leave()
	lang := s.lang(r, nil)
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() {
		p.Error = translate(lang, "Too many failed attempts from your address. Try again after %s.", until.Local().Format("15:04"))
		s.render(w, r, http.StatusTooManyRequests, "login", p)
		return
	}
	if s.guard.userThrottled(ip, d.Username, s.knownBrowser(r, d.Username)) {
		auth.BurnTime(r.FormValue("password"))
		p.Error = translate(lang, "Too many failed attempts for this user. Try again later.")
		s.render(w, r, http.StatusTooManyRequests, "login", p)
		return
	}
	// Active Directory / LDAP for usernames that are not local accounts.
	u, viaLDAP, err := s.ldapSignIn(r.Context(), d.Username, r.FormValue("password"))
	if viaLDAP && err != nil && !errors.Is(err, errLDAPCredentials) {
		var ue *uiError
		if errors.As(err, &ue) {
			// A group or customer problem: tell the user why.
			s.guard.fail(r.Context(), ip, d.Username, "directory")
			s.auditAs(r, d.Username, "login.failed", "user:"+d.Username, "directory sign-in refused: %v", err)
			p.Error = s.errText(r, err)
			s.render(w, r, http.StatusForbidden, "login", p)
			return
		}
		s.log.Warn("directory sign-in failed", "user", d.Username, "err", err)
		s.auditAs(r, d.Username, "login.failed", "user:"+d.Username, "directory not reachable: %v", err)
		if errors.As(err, new(*ldapServiceError)) {
			go s.noteLDAPService(err) // #nosec G118 -- outlives the request; own timeout
		}
		p.Error = translate(lang, "The directory (Active Directory / LDAP) cannot be reached. Try again or ask your administrator.")
		s.render(w, r, http.StatusServiceUnavailable, "login", p)
		return
	}
	if viaLDAP && err != nil {
		err = store.ErrNotFound // wrong password: like a local account
	}
	if !viaLDAP {
		u, err = s.store.CheckPassword(r.Context(), d.Username, r.FormValue("password"))
	}
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.serverError(w, r, err)
			return
		}
		s.guard.fail(r.Context(), ip, d.Username, "password")
		s.auditAs(r, d.Username, "login.failed", "user:"+d.Username, "wrong username or password")
		s.evenAnswer(r.Context(), began)
		p.Error = translate(lang, "Wrong username or password.")
		s.render(w, r, http.StatusUnauthorized, "login", p)
		return
	}
	// Two-factor sign-in off, a trusted network, or development mode: the
	// password is enough, also for accounts that have an authenticator.
	if how := s.passwordOnly(r); how != "" {
		x := &store.Session{UserID: u.ID, IP: ip, UserAgent: r.UserAgent(), Epoch: u.Epoch}
		if s.finishLogin(w, r, x, u, how) {
			http.Redirect(w, r, d.Next, http.StatusSeeOther)
		}
		return
	}
	// Not from a trusted network and no second factor yet: whoever has the
	// password must not set one up here (it is set up from a trusted
	// network, under My account).
	if s.noFactorOutside(r, u) {
		s.guard.fail(r.Context(), ip, d.Username, "no second factor outside the trusted networks")
		s.auditAs(r, u.Username, "login.failed", "user:"+u.Username, "password right, but no second factor set up and not from a trusted network")
		p.Error = s.errText(r, errNoFactorOutside)
		s.render(w, r, http.StatusForbidden, "login", p)
		return
	}
	// Password ok: the second factor follows (setup if it does not exist yet).
	tok, _, err := s.store.CreateSessionFor(r.Context(), u, store.StageMFA, store.MFATimeout, ip, r.UserAgent())
	if errors.Is(err, store.ErrSessionEnded) {
		http.Redirect(w, r, "/login", http.StatusSeeOther) // a new password or a reset came in between
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.setSessionCookie(w, r, tok, store.MFATimeout)
	next := "/login/2fa"
	if !u.TOTPEnabled {
		next = "/login/enroll"
	}
	http.Redirect(w, r, next+"?next="+url.QueryEscape(d.Next), http.StatusSeeOther)
}

// maxTypedName is the longest user name that is looked at (a directory may
// take user@domain).
const maxTypedName = 256

// evenAnswerAfter: while directory sign-in is on, a refused sign-in is
// answered no earlier than this. Names of local accounts are checked here,
// all others by the directory, and the time would tell which are which.
var evenAnswerAfter = time.Second

func (s *Server) evenAnswer(ctx context.Context, began time.Time) {
	if !s.LDAP(ctx).Enabled {
		return
	}
	t := time.NewTimer(time.Until(began.Add(evenAnswerAfter)))
	defer t.Stop()
	select {
	case <-t.C:
	case <-ctx.Done():
	}
}

// mfaUser is the user of a password-verified sign-in waiting for its code.
func (s *Server) mfaUser(r *http.Request) (*store.Session, *store.User) {
	x := sessionFrom(r)
	if x == nil || x.Stage != store.StageMFA {
		return nil, nil
	}
	u, err := s.store.UserByID(r.Context(), x.UserID)
	if err != nil || u.Disabled {
		return nil, nil
	}
	return x, u
}

func (s *Server) finishLogin(w http.ResponseWriter, r *http.Request, x *store.Session, u *store.User, how string) bool {
	sec := s.security(r.Context())
	life := time.Duration(sec.SessionHours) * time.Hour
	tok, err := s.store.PromoteSession(r.Context(), x, life)
	if errors.Is(err, store.ErrSessionEnded) {
		// Signed out, or an administrator set a new password or reset the
		// second factor while this sign-in was on its way.
		s.clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return false
	}
	if err != nil {
		s.serverError(w, r, err)
		return false
	}
	s.setSessionCookie(w, r, tok, life)
	_ = s.store.MarkLogin(r.Context(), u.ID)
	s.guard.success(clientIP(r), u.Username)
	s.rememberBrowser(w, r, u.Username)
	s.auditAs(r, u.Username, "login", "user:"+u.Username, "signed in (%s)", how)
	return true
}

type twoFAData struct {
	Next string
	Keys bool // a security key may answer
}

func (s *Server) handleLogin2FA(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if !u.TOTPEnabled {
		http.Redirect(w, r, "/login/enroll", http.StatusSeeOther)
		return
	}
	d := &twoFAData{Next: safeNext(r.FormValue("next"))}
	if keys, err := s.keysHere(r, u.ID); err == nil {
		d.Keys = len(keys) > 0
	}
	p := &Page{Title: "Two-factor sign-in", Data: d, Lang: s.lang(r, u)}
	if r.Method == http.MethodGet {
		s.render(w, r, http.StatusOK, "login2fa", p)
		return
	}
	ip := clientIP(r)
	// One code of an account after the other, from wherever they come. The
	// place of the address is taken after that, so waiting for a slow
	// directory holds up nobody else.
	release, free := s.guard.hold(r.Context(), u.ID)
	if !free {
		if r.Context().Err() == nil {
			p.Error = translate(p.Lang, errStepUpBusy.Error())
			s.render(w, r, http.StatusTooManyRequests, "login2fa", p)
		}
		return
	}
	defer release()
	leave, free := s.guard.enter(r.Context(), ip, false)
	if !free {
		return
	}
	defer leave()
	if until := s.guard.blocked(r.Context(), ip); !until.IsZero() || s.guard.userThrottled(ip, u.Username, s.knownBrowser(r, u.Username)) {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
		s.clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	res, how, wrong := stepWrong, "", errWrongCode
	var err error
	if a := r.FormValue("key"); a != "" {
		var k *store.SecurityKey
		if res, k, err = s.checkKey(r, u, x.Hash, keyLogin, a); k != nil {
			how = keyLabel(k.Name)
		}
		wrong = errKeyRefused
	} else {
		res, how, err = s.anyCode(r, u, r.FormValue("code"))
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if e := stepErr(res); e != nil {
		p.Error = translate(p.Lang, e.Error())
		s.render(w, r, http.StatusUnauthorized, "login2fa", p)
		return
	}
	if res != stepRight {
		s.guard.fail(r.Context(), ip, u.Username, "second factor")
		s.auditAs(r, u.Username, "login.failed", "user:"+u.Username, "wrong second-factor code")
		p.Error = translate(p.Lang, wrong.Error())
		s.render(w, r, http.StatusUnauthorized, "login2fa", p)
		return
	}
	if s.finishLogin(w, r, x, u, how) {
		http.Redirect(w, r, d.Next, http.StatusSeeOther)
	}
}

type enrollData struct {
	Secret string
	QR     *auth.QR
	Codes  []string
	Next   string
	// Action receives the code: the sign-in, or My account for a user
	// who sets it up while signed in (Account; cancel goes back there).
	Action  string
	Account bool
	More    bool   // a further app of an account that has one
	Name    string // of the app, as entered
}

// handleEnroll sets up the mandatory authenticator app.
// enrollKey derives the keys of handleEnroll; per process (after a restart
// the page shows a new key).
var enrollKey = func() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}()

func (s *Server) handleEnroll(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if u.TOTPEnabled {
		http.Redirect(w, r, "/login/2fa", http.StatusSeeOther)
		return
	}
	// A sign-in still waiting from before the mode changed is not enough
	// either.
	if s.noFactorOutside(r, u) {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
		s.clearSessionCookie(w, r)
		s.auditAs(r, u.Username, "login.failed", "user:"+u.Username, "second factor setup refused: not from a trusted network")
		p := &Page{Title: "Sign in", Data: &loginData{Next: "/"}}
		p.Error = s.errText(r, errNoFactorOutside)
		s.render(w, r, http.StatusForbidden, "login", p)
		return
	}
	d := &enrollData{Next: safeNext(r.FormValue("next")), Action: "/login/enroll"}
	p := &Page{Title: "Set up two-factor sign-in", Data: d, Lang: s.lang(r, u)}
	// The key belongs to this sign-in: whoever saw the key of another one
	// (somebody else knew the password too) knows nothing about this one.
	secret := auth.TOTPSecretFor(enrollKey, x.Hash)
	show := func(status int) {
		d.Secret = secret
		d.QR, _ = auth.QRFor(auth.TOTPURI(secret, u.Username))
		s.render(w, r, status, "enroll", p)
	}
	if r.Method == http.MethodGet {
		show(http.StatusOK)
		return
	}
	step, ok := auth.TOTPVerify(secret, r.FormValue("code"), s.now(), 0)
	if !ok {
		// Not counted as an attack: the page showed the key, so there is
		// nothing to guess, only phones with a wrong clock.
		p.Error = translate(p.Lang, errSetupCode.Error())
		d.Name = r.FormValue("name")
		show(http.StatusBadRequest)
		return
	}
	plain, hashed := auth.NewRecoveryCodes()
	err := s.store.EnableTOTP(r.Context(), u.ID, x.Hash, r.FormValue("name"), secret, step, hashed)
	if errors.Is(err, store.ErrSessionEnded) || errors.Is(err, store.ErrFactorSet) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.auditAs(r, u.Username, "2fa.enable", "user:"+u.Username, "authenticator app set up")
	if !s.finishLogin(w, r, x, u, "new authenticator") {
		return
	}
	d.Codes = plain
	p.User = nil // the page is shown in the guest layout
	s.render(w, r, http.StatusOK, "recoverycodes", p)
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	if x := sessionFrom(r); x != nil {
		_ = s.store.DeleteSession(r.Context(), x.Hash)
		if u := userFrom(r); u != nil {
			s.audit(r, "logout", "user:"+u.Username, "signed out")
		}
	}
	s.clearSessionCookie(w, r)
	http.Redirect(w, r, "/login", http.StatusSeeOther)
}

func (s *Server) handleLang(w http.ResponseWriter, r *http.Request) {
	l := r.FormValue("lang")
	if !validLang(l) {
		http.Error(w, "unknown language", http.StatusBadRequest)
		return
	}
	// #nosec G124 -- Secure whenever the request came over TLS; plain HTTP is only the loopback dev listener
	http.SetCookie(w, &http.Cookie{Name: "lang", Value: l, Path: "/", MaxAge: 365 * 86400, Secure: r.TLS != nil, SameSite: http.SameSiteLaxMode, HttpOnly: true})
	if u := userFrom(r); u != nil {
		_ = s.store.SetLang(r.Context(), u.ID, l)
	}
	back := "/"
	if ref, err := urlPath(r.Referer()); err == nil {
		back = safeNext(ref)
	}
	http.Redirect(w, r, back, http.StatusSeeOther)
}

// ---- brute-force protection

// loginGuard counts failed sign-ins per address and per username in
// memory. An address that reaches the limit is blocked in the database
// (so a restart does not release it), each repeated block within a day
// twice as long. A username that fails too often from many addresses is
// only throttled for the window, so a guesser cannot lock an
// administrator out for long; a browser the user already signed in with
// (a signed cookie) and the server itself are not throttled at all, and
// an administrator can lift it in Settings → Security. Loopback is never
// blocked: the server's own console must always work.
//
// Failed enrollments on the agent port count apart from the console
// (scope agent): many clients often share one address (NAT, a container
// network, a TCP proxy), and a broken installer must not lock their
// administrators out of the console. IPv6 addresses count per /64, the
// block a single client usually holds.
type loginGuard struct {
	store *store.Store
	now   func() time.Time
	cfg   func(ctx context.Context) SecuritySettings

	mu    sync.Mutex
	ips   map[string][]time.Time
	users map[string][]time.Time
	busy  map[string]*ipSlots    // sign-in checks running per address (enter)
	steps map[string][]time.Time // wrong step-up answers per session (stepup.go)
	// apiFails: wrong API tokens of trusted API clients (apiclients.go)
	apiFails map[string][]time.Time
	// codes: wrong authenticator codes per user, for a day (factors.go);
	// warned: when the user was told about them.
	codes    map[string][]time.Time
	blocking map[string]bool // addresses whose block is being stored
	warned   map[string]time.Time
	swept    time.Time
}

const maxBlock = 7 * 24 * time.Hour

// Block scopes: the console (sign-in, API tokens, password checks) and
// the agent port (enrollment). The agent one is stored with a prefix.
const (
	scopeConsole = ""
	scopeAgent   = store.AgentScope
)

func newLoginGuard(st *store.Store, now func() time.Time) *loginGuard {
	return &loginGuard{store: st, now: now, ips: map[string][]time.Time{}, users: map[string][]time.Time{}, steps: map[string][]time.Time{}, apiFails: map[string][]time.Time{}, codes: map[string][]time.Time{}, blocking: map[string]bool{}, warned: map[string]time.Time{}}
}

func (g *loginGuard) settings(ctx context.Context) SecuritySettings {
	if g.cfg != nil {
		return g.cfg(ctx)
	}
	x := DefaultSecurity
	if err := g.store.GetSetting(ctx, settingSecurity, &x); err != nil || x.Validate() != nil {
		return DefaultSecurity
	}
	return x
}

func isLoopback(ip string) bool {
	a, ok := netacl.AddrOf(ip)
	return ok && a.IsLoopback()
}

// blockKey is what an address is counted and blocked under: the address
// itself, or its /64 for IPv6, with the scope in front.
func blockKey(scope, ip string) string {
	if a, ok := netacl.AddrOf(ip); ok {
		a = a.Unmap()
		if a.Is6() {
			p, _ := a.Prefix(64)
			return scope + p.String()
		}
		return scope + a.String()
	}
	return scope + ip
}

func prune(list []time.Time, since time.Time) []time.Time {
	out := list[:0]
	for _, t := range list {
		if t.After(since) {
			out = append(out, t)
		}
	}
	return out
}

// sweep drops counters with nothing left in the window, at most once a
// minute (g.mu held): one-shot addresses and made-up usernames must not
// pile up in memory.
func (g *loginGuard) sweep(since time.Time) {
	if g.now().Sub(g.swept) < time.Minute {
		return
	}
	g.swept = g.now()
	for _, m := range []map[string][]time.Time{g.ips, g.users} {
		for k, v := range m {
			if v = prune(v, since); len(v) == 0 {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
	}
	// Wrong tokens of trusted API clients count for a minute.
	for k, v := range g.apiFails {
		if v = prune(v, g.now().Add(-time.Minute)); len(v) == 0 {
			delete(g.apiFails, k)
		} else {
			g.apiFails[k] = v
		}
	}
	for k := range g.codes {
		g.codesOver(k) // drops what is older than a day
	}
	for k, t := range g.warned {
		if g.now().Sub(t) >= wrongCodesFor {
			delete(g.warned, k)
		}
	}
	// Step-up counts last as long as a session may.
	for k, v := range g.steps {
		if len(v) == 0 || g.now().Sub(v[len(v)-1]) > maxBlock {
			delete(g.steps, k)
		}
	}
}

// ipSlots are the checks of one address that run at the same time.
type ipSlots struct {
	ch   chan struct{}
	refs int
}

// signInsAtOnce is how many passwords or codes of one address are checked at
// the same time. The others wait, so failures count before the next ones
// are checked and a burst cannot pass the limit of attempts.
const signInsAtOnce = 3

// enter waits for a free check of the address; false when the browser went
// away meanwhile. Checks in the directory have places of their own.
func (g *loginGuard) enter(ctx context.Context, ip string, directory bool) (leave func(), ok bool) {
	k := blockKey(scopeConsole, ip)
	if directory {
		k = "directory " + k
	}
	return g.slot(ctx, k, signInsAtOnce)
}

// slot waits for one of n places under a name.
func (g *loginGuard) slot(ctx context.Context, k string, n int) (leave func(), ok bool) {
	g.mu.Lock()
	if g.busy == nil {
		g.busy = map[string]*ipSlots{}
	}
	x := g.busy[k]
	if x == nil {
		x = &ipSlots{ch: make(chan struct{}, n)}
		g.busy[k] = x
	}
	x.refs++
	g.mu.Unlock()
	done := func() {
		g.mu.Lock()
		if x.refs--; x.refs == 0 {
			delete(g.busy, k)
		}
		g.mu.Unlock()
	}
	select {
	case x.ch <- struct{}{}:
		return func() { <-x.ch; done() }, true
	case <-ctx.Done():
		done()
		return nil, false
	}
}

func (g *loginGuard) blocked(ctx context.Context, ip string) time.Time {
	return g.blockedIn(ctx, scopeConsole, ip)
}

func (g *loginGuard) blockedIn(ctx context.Context, scope, ip string) time.Time {
	if isLoopback(ip) {
		return time.Time{}
	}
	key := blockKey(scope, ip)
	g.mu.Lock()
	soon := g.blocking[key]
	g.mu.Unlock()
	if soon { // the block is being stored: nothing slips through meanwhile
		return g.now().Add(time.Duration(g.settings(ctx).BlockMinutes) * time.Minute)
	}
	until, err := g.store.BlockedUntil(ctx, key)
	if err != nil {
		return time.Time{}
	}
	return until
}

// userThrottled: too many failures for username from anywhere. Never for
// the server itself (loopback) nor for a browser the user signed in with
// before (known).
func (g *loginGuard) userThrottled(ip, username string, known bool) bool {
	if username == "" || known || isLoopback(ip) {
		return false
	}
	cfg := g.settings(context.Background())
	g.mu.Lock()
	defer g.mu.Unlock()
	k := strings.ToLower(username)
	g.users[k] = prune(g.users[k], g.now().Add(-time.Duration(cfg.WindowMinutes)*time.Minute))
	if len(g.users[k]) == 0 {
		delete(g.users, k)
		return false
	}
	return len(g.users[k]) >= 4*cfg.MaxAttempts
}

// throttledUsers lists the usernames throttled right now (Settings →
// Security), sorted.
func (g *loginGuard) throttledUsers(ctx context.Context) []string {
	cfg := g.settings(ctx)
	since := g.now().Add(-time.Duration(cfg.WindowMinutes) * time.Minute)
	g.mu.Lock()
	defer g.mu.Unlock()
	var out []string
	for k, v := range g.users {
		n := 0 // (prune would change the list)
		for _, t := range v {
			if t.After(since) {
				n++
			}
		}
		if n >= 4*cfg.MaxAttempts {
			out = append(out, k)
		}
	}
	for k := range g.codes {
		if g.codesOver(k) && !slices.Contains(out, k) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func (g *loginGuard) clearUser(username string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.users, strings.ToLower(username))
	delete(g.codes, strings.ToLower(username))
}

func (g *loginGuard) fail(ctx context.Context, ip, username, reason string) {
	g.failIn(ctx, scopeConsole, ip, username, reason)
}

func (g *loginGuard) failIn(ctx context.Context, scope, ip, username, reason string) {
	// Counted and blocked also when the browser is gone meanwhile.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	cfg := g.settings(ctx)
	since := g.now().Add(-time.Duration(cfg.WindowMinutes) * time.Minute)
	key := blockKey(scope, ip)
	g.mu.Lock()
	g.sweep(since)
	if username != "" && !isLoopback(ip) {
		k := strings.ToLower(username)
		g.users[k] = append(prune(g.users[k], since), g.now())
	}
	var block bool
	if !isLoopback(ip) {
		g.ips[key] = append(prune(g.ips[key], since), g.now())
		if len(g.ips[key]) >= cfg.MaxAttempts && !g.blocking[key] {
			block = true
			g.blocking[key] = true // blockedIn says so until the block is stored
		}
	}
	g.mu.Unlock()
	if block {
		d := func(strikes int) time.Duration {
			b := time.Duration(cfg.BlockMinutes) * time.Minute
			for i := 1; i < strikes && b < maxBlock; i++ {
				b *= 2
			}
			return min(b, maxBlock)
		}
		_, err := g.store.BlockIP(ctx, key, d, reason)
		g.mu.Lock()
		delete(g.blocking, key)
		if err == nil {
			delete(g.ips, key)
		}
		g.mu.Unlock()
		if err != nil { // still counted: the next failure tries again
			return
		}
		_ = g.store.Audit(ctx, "-", ip, "login.blocked", "ip:"+key, "address blocked after failed sign-ins ("+reason+")")
	}
}

func (g *loginGuard) success(ip, username string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.ips, blockKey(scopeConsole, ip))
	delete(g.users, strings.ToLower(username))
}

// ---- known browsers

// A browser that completed a sign-in gets a long-lived cookie with a MAC
// of the user (up to knownMax users per browser, see knownMAC). It only lifts the
// username throttle: password and second factor are still checked. The
// key lives in the settings, so restarts keep the cookies valid.
const (
	settingKnownKey = "known_browser_key"
	knownMax        = 8
	knownLife       = 180 * 24 * time.Hour
)

func knownCookieName(r *http.Request) string {
	if r.TLS != nil {
		return "__Host-rzknown"
	}
	return "rzknown"
}

func (s *Server) knownKey(ctx context.Context) []byte {
	s.knownMu.Lock()
	defer s.knownMu.Unlock()
	if s.knownK != nil {
		return s.knownK
	}
	var h string
	if err := s.store.GetSetting(ctx, settingKnownKey, &h); err == nil {
		if k, err := hex.DecodeString(h); err == nil && len(k) == 32 {
			s.knownK = k
			return k
		}
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil
	}
	if err := s.store.SetSetting(ctx, settingKnownKey, hex.EncodeToString(k)); err != nil {
		return nil
	}
	s.knownK = k
	return k
}

// knownMAC is the cookie entry of a user: a MAC over the user ID and the
// user's known epoch, so it is different for every account and stops
// counting when the epoch goes up (password changed or reset, second
// factor reset, account disabled, signed out everywhere). "" for a
// username that does not exist.
func (s *Server) knownMAC(ctx context.Context, username string) string {
	if username == "" {
		return ""
	}
	k := s.knownKey(ctx)
	if k == nil {
		return ""
	}
	id, epoch, err := s.store.KnownEpoch(ctx, username)
	if err != nil {
		return ""
	}
	m := hmac.New(sha256.New, k)
	m.Write([]byte("known-browser-v2\x00" + strconv.FormatInt(id, 10) + "\x00" + strconv.FormatInt(epoch, 10)))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil)[:16])
}

func knownList(r *http.Request) []string {
	c, err := r.Cookie(knownCookieName(r))
	if err != nil {
		return nil
	}
	var out []string
	for _, v := range strings.Split(c.Value, ".") {
		if len(v) == 22 && len(out) < knownMax {
			out = append(out, v)
		}
	}
	return out
}

// knownBrowser: this browser signed in as username before.
func (s *Server) knownBrowser(r *http.Request, username string) bool {
	if username == "" {
		return false
	}
	want := s.knownMAC(r.Context(), username)
	if want == "" {
		return false
	}
	for _, v := range knownList(r) {
		if hmac.Equal([]byte(v), []byte(want)) {
			return true
		}
	}
	return false
}

func (s *Server) rememberBrowser(w http.ResponseWriter, r *http.Request, username string) {
	mac := s.knownMAC(r.Context(), username)
	if mac == "" {
		return
	}
	list := []string{mac}
	for _, v := range knownList(r) {
		if v != mac && len(list) < knownMax {
			list = append(list, v)
		}
	}
	// #nosec G124 -- Secure whenever the request came over TLS; plain HTTP is only the loopback dev listener
	http.SetCookie(w, &http.Cookie{Name: knownCookieName(r), Value: strings.Join(list, "."), Path: "/",
		MaxAge: int(knownLife.Seconds()), HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
}

// urlPath returns the path and query of a same-site URL (the Referer).
func urlPath(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if u.RawQuery != "" {
		return u.Path + "?" + u.RawQuery, nil
	}
	return u.Path, nil
}
