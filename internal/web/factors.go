package web

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/webauthn"
)

// Several second factors for one account (My account → Two-factor sign-in):
// up to five authenticator apps, and security keys or passkeys that stand in
// for a code at the sign-in. Adding or removing one needs the password (or a
// recent single sign-on) and a factor the account has already, so neither an
// open browser nor the password alone can plant or remove one. Without an
// app there is no second factor: the last app stays, and only an
// administrator's reset removes everything.

const (
	// wrongCodesMax wrong codes within wrongCodesFor close the authenticator
	// codes of an account for browsers it was never signed in with; recovery
	// codes and security keys still work. Each app is one more chance for a
	// guess, and whoever is asked for a code has the password already.
	wrongCodesMax = 50
	wrongCodesFor = 24 * time.Hour
	// wrongCodesWarn wrong codes tell the user (once within wrongCodesFor).
	wrongCodesWarn = 5

	factorTime = 10 * time.Minute // to finish adding an app
	keyTime    = 5 * time.Minute  // for the answer of a security key
	maxKeyJSON = 32 << 10
)

var (
	errCodeUsed      = uiErr("This code was used already. Wait for the next one.")
	errCodesClosed   = uiErr("Too many wrong codes. Use a recovery code or a security key, or try again tomorrow.")
	errTooLate       = uiErr("This took too long. Start again.")
	errSetupCode     = uiErr("The code is wrong. Check that the time of your phone is correct and try again.")
	errKeyRefused    = uiErr("The security key was not accepted.")
	errKeyRegister   = uiErr("The security key could not be registered. Try again.")
	errKeyKnown      = uiErr("This security key is registered already.")
	errKeyNeedsName  = uiErr("Security keys and passkeys need the console opened under a name, not an IP address, and with a certificate the browser trusts.")
	errOnlyApp       = uiErr("This is your only authenticator app. Add another one first.")
	errTooManyApps   = uiErrf("You have %d authenticator apps, which is the most possible. Remove one first.", store.MaxAuthenticators)
	errTooManyKeys   = uiErrf("You have %d security keys, which is the most possible. Remove one first.", store.MaxSecurityKeys)
	errFactorMissing = uiErr("Not found.")
)

// ---- codes

// appCode compares a code with the authenticator apps of a user and uses it
// up. The caller holds the account (loginGuard.hold), so a wrong code is
// counted before the next one is looked at. It returns the app of the code
// (stepRight, stepUsed).
func (s *Server) appCode(r *http.Request, u *store.User, code string) (stepResult, *store.Authenticator, error) {
	ctx := r.Context()
	if s.guard.codesClosed(clientIP(r), u.Username, s.knownBrowser(r, u.Username)) {
		return stepClosed, nil, nil
	}
	tf, err := s.store.GetTwoFactor(ctx, u.ID)
	if err != nil {
		return stepWrong, nil, err
	}
	if !tf.Enabled {
		return stepWrong, nil, nil
	}
	var used *store.Authenticator
	for i := range tf.Apps {
		a := &tf.Apps[i]
		if step, ok := auth.TOTPVerify(a.Secret, code, s.now(), a.LastStep); ok {
			if ok, err = s.store.UseTOTPStep(ctx, u.ID, a.ID, step); err != nil {
				return stepWrong, nil, err
			} else if ok {
				return stepRight, a, nil
			}
		}
		if _, was := auth.TOTPVerify(a.Secret, code, s.now(), 0); was {
			used = a
		}
	}
	if used != nil {
		return stepUsed, used, nil // right, but not a second time: no guess
	}
	if n, warn := s.guard.wrongCode(u.Username); warn {
		s.auditAs(r, u.Username, "2fa.wrong", "user:"+u.Username, "%d wrong two-factor codes within a day", n)
		s.mailUser(ctx, u, "RMMZit: wrong two-factor codes for your account", fmt.Sprintf(
			"%d wrong two-factor codes were entered for the RMMZit account %s, the last one from the address %s.\n\n"+
				"Whoever entered them knows the password of the account or uses a browser that was left signed in. If it was not you, change the password now and tell your administrator.\n", n, u.Username, clientIP(r)))
	}
	return stepWrong, nil, nil
}

// anyCode is appCode that also takes a recovery code. how names what was
// used, for the audit log.
func (s *Server) anyCode(r *http.Request, u *store.User, code string) (res stepResult, how string, err error) {
	code = strings.TrimSpace(code)
	if isCode(code) {
		res, a, err := s.appCode(r, u, code)
		if a == nil {
			return res, "authenticator code", err
		}
		return res, "code of the " + appLabel(a.Name), err
	}
	if code == "" || !u.TOTPEnabled {
		return stepWrong, "code", nil
	}
	ok, err := s.store.UseRecoveryCode(r.Context(), u.ID, code)
	if ok {
		return stepRight, "recovery code", nil
	}
	return stepWrong, "recovery code", err
}

func appLabel(name string) string {
	if name == "" {
		return "authenticator app"
	}
	return "authenticator app " + strconv.Quote(name)
}

func keyLabel(name string) string {
	if name == "" {
		return "security key"
	}
	return "security key " + strconv.Quote(name)
}

// stepErr is the message of a result that is neither right nor a wrong
// answer (nil: use the message of the page).
func stepErr(res stepResult) error {
	switch res {
	case stepUsed:
		return errCodeUsed
	case stepClosed:
		return errCodesClosed
	case stepSignInAgain:
		return errSignInAgain
	case stepLate:
		return errTooLate
	}
	return nil
}

// holdWait is how long a check waits for the ones before it (the password
// of a directory account may take that long).
const holdWait = 40 * time.Second

// hold makes the checks of one account's codes wait for each other; false
// when the browser went away meanwhile or it took too long.
func (g *loginGuard) hold(ctx context.Context, userID int64) (release func(), ok bool) {
	wctx, cancel := context.WithTimeout(ctx, holdWait)
	defer cancel()
	return g.slot(wctx, "user "+strconv.FormatInt(userID, 10), 1)
}

func (g *loginGuard) codesClosed(ip, username string, known bool) bool {
	if known || isLoopback(ip) {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.codesOver(strings.ToLower(username))
}

// codesOver: g.mu is held.
func (g *loginGuard) codesOver(k string) bool {
	l := prune(g.codes[k], g.now().Add(-wrongCodesFor))
	if len(l) == 0 {
		delete(g.codes, k)
		return false
	}
	g.codes[k] = l
	return len(l) >= wrongCodesMax
}

// wrongCode counts a wrong authenticator code of a user; warn: tell them.
func (g *loginGuard) wrongCode(username string) (n int, warn bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	k := strings.ToLower(username)
	l := append(prune(g.codes[k], g.now().Add(-wrongCodesFor)), g.now())
	if len(l) > wrongCodesMax {
		l = l[len(l)-wrongCodesMax:]
	}
	g.codes[k] = l
	if len(l) < wrongCodesWarn || g.now().Sub(g.warned[k]) < wrongCodesFor {
		return len(l), false
	}
	g.warned[k] = g.now()
	return len(l), true
}

// mailUser tells a user about a change of the account: at the address of
// the directory, else (a local account has none) the administrators who get
// the console's notices.
func (s *Server) mailUser(ctx context.Context, u *store.User, subject, body string) {
	ctx = context.WithoutCancel(ctx)
	go func() { // #nosec G118 -- outlives the request; own timeout
		e := s.Email(ctx)
		if u.Email == "" || !e.Configured() {
			s.mailAdmins(ctx, subject, body)
			return
		}
		mctx, cancel := context.WithTimeout(ctx, 90*time.Second)
		defer cancel()
		if _, err := s.sendMail(mctx, e, []string{u.Email}, subject, body, ""); err != nil {
			s.log.Warn("notice email failed", "err", err)
		}
	}()
}

// ---- what is waiting for the second request of a session

// pendingFactors keeps, per session and in memory only, the secret of an
// app being added and the challenge a security key has to sign.
type pendingFactors struct {
	mu   sync.Mutex
	apps map[string]pendingApp
	keys map[string]keyChallenge
}

type pendingApp struct {
	secret  string
	first   bool // sets two-factor sign-in up, else a further app
	tries   int
	expires time.Time
}

type keyChallenge struct {
	value   []byte
	purpose string
	expires time.Time
}

func (p *pendingFactors) putApp(session string, a pendingApp, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.apps == nil {
		p.apps = map[string]pendingApp{}
	}
	for k, v := range p.apps {
		if now.After(v.expires) {
			delete(p.apps, k)
		}
	}
	a.expires = now.Add(factorTime)
	p.apps[session] = a
}

func (p *pendingFactors) app(session string, now time.Time) (pendingApp, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	a, ok := p.apps[session]
	return a, ok && !now.After(a.expires)
}

// wrongApp counts a wrong code for the new secret, which is given up after
// a few. Nothing can be guessed here (the browser has the secret), so a
// phone with a wrong clock does not count against the address.
func (p *pendingFactors) wrongApp(session string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if a, ok := p.apps[session]; ok {
		if a.tries++; a.tries >= 10 {
			delete(p.apps, session)
			return
		}
		p.apps[session] = a
	}
}

// takeApp forgets the secret; false when another request took it before.
func (p *pendingFactors) takeApp(session, secret string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if a, ok := p.apps[session]; !ok || a.secret != secret {
		return false
	}
	delete(p.apps, session)
	return true
}

// Purposes of a challenge: an answer for one is worth nothing for another.
const (
	keyLogin    = "login"
	keyConfirm  = "confirm"
	keyRegister = "register"
)

func (p *pendingFactors) challenge(session, purpose string, now time.Time) []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.keys == nil {
		p.keys = map[string]keyChallenge{}
	}
	for k, v := range p.keys {
		if now.After(v.expires) {
			delete(p.keys, k)
		}
	}
	p.keys[session] = keyChallenge{value: b, purpose: purpose, expires: now.Add(keyTime)}
	return b
}

// takeChallenge returns the challenge once (nil: none, another purpose or
// too late).
func (p *pendingFactors) takeChallenge(session, purpose string, now time.Time) []byte {
	p.mu.Lock()
	defer p.mu.Unlock()
	c, ok := p.keys[session]
	if !ok || c.purpose != purpose {
		return nil
	}
	delete(p.keys, session)
	if now.After(c.expires) {
		return nil
	}
	return c.value
}

// ---- security keys

// relyingParty is the name keys are bound to (the host of the console as
// the browser has it) and the origin the browser reports; "" for an IP
// address, where browsers offer no keys. The browser vouches for both: a key
// made for one name does not answer for another, so a wrong Host header
// gains nothing.
func relyingParty(r *http.Request) (rp, origin string) {
	rp = requestHost(r)
	if net.ParseIP(rp) != nil || !hostNameRe(rp) {
		return "", ""
	}
	scheme := "https"
	if r.TLS == nil {
		scheme = "http" // the loopback development listener
	}
	return rp, scheme + "://" + strings.ToLower(r.Host)
}

type keyRef struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

// keyOptions is what the browser needs to ask for a key (static/app.js).
type keyOptions struct {
	Challenge string   `json:"challenge"`
	RPID      string   `json:"rp_id"`
	UserID    string   `json:"user_id,omitempty"`
	UserName  string   `json:"user_name,omitempty"`
	Algs      []int    `json:"algs,omitempty"`
	Keys      []keyRef `json:"keys"` // that may answer, or are registered already
}

// keysHere are the user's keys that work at the address of the request.
func (s *Server) keysHere(r *http.Request, userID int64) ([]store.SecurityKey, error) {
	rp, _ := relyingParty(r)
	if rp == "" {
		return nil, nil
	}
	all, err := s.store.SecurityKeys(r.Context(), userID)
	var out []store.SecurityKey
	for _, k := range all {
		if k.RPID == rp {
			out = append(out, k)
		}
	}
	return out, err
}

// offerKeys answers with a challenge for the user's keys.
func (s *Server) offerKeys(w http.ResponseWriter, r *http.Request, u *store.User, session, purpose string) {
	keys, err := s.keysHere(r, u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if len(keys) == 0 || !u.TOTPEnabled {
		http.Error(w, "no security key", http.StatusNotFound)
		return
	}
	rp, _ := relyingParty(r)
	o := keyOptions{Challenge: webauthn.B64.EncodeToString(s.factors.challenge(session, purpose, s.now())), RPID: rp}
	for _, k := range keys {
		o.Keys = append(o.Keys, keyRef{"public-key", k.CredID})
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(o)
}

// checkKey verifies the answer of a security key of the user to the
// challenge of the session.
func (s *Server) checkKey(r *http.Request, u *store.User, session, purpose, answer string) (stepResult, *store.SecurityKey, error) {
	challenge := s.factors.takeChallenge(session, purpose, s.now())
	var a webauthn.Assertion
	if challenge == nil {
		// Too slow, or another tab asked meanwhile: no guess.
		return stepLate, nil, nil
	}
	if !u.TOTPEnabled || len(answer) > maxKeyJSON || json.Unmarshal([]byte(answer), &a) != nil {
		return stepWrong, nil, nil
	}
	keys, err := s.keysHere(r, u.ID)
	if err != nil {
		return stepWrong, nil, err
	}
	rp, origin := relyingParty(r)
	for i := range keys {
		k := &keys[i]
		if k.CredID != a.ID {
			continue
		}
		n, err := webauthn.VerifyAssertion(a, webauthn.Credential{PublicKey: k.PublicKey, Alg: k.Alg, SignCount: k.SignCount}, challenge, rp, []string{origin})
		if err != nil {
			s.log.Info("security key refused", "user", u.Username, "err", err)
			return stepWrong, nil, nil
		}
		ok, err := s.store.UseSecurityKey(r.Context(), u.ID, k.ID, n)
		if err != nil || !ok {
			return stepWrong, nil, err
		}
		return stepRight, k, nil
	}
	return stepWrong, nil, nil
}

// handleLogin2FAKey offers the sign-in with a security key (after the
// password).
func (s *Server) handleLogin2FAKey(w http.ResponseWriter, r *http.Request) {
	x, u := s.mfaUser(r)
	if u == nil {
		http.Error(w, "signed out", http.StatusUnauthorized)
		return
	}
	s.offerKeys(w, r, u, x.Hash, keyLogin)
}

// handleAccountKeyOffer offers a security key instead of a code where a
// factor is added or removed.
func (s *Server) handleAccountKeyOffer(w http.ResponseWriter, r *http.Request) {
	s.offerKeys(w, r, userFrom(r), sessionFrom(r).Hash, keyConfirm)
}

// ---- My account

// factorData is the page that asks for the password and a factor before a
// factor is added or removed.
type factorData struct {
	Kind   string // app or key
	Remove bool
	ID     int64
	Name   string
	Keys   bool // a security key may answer instead of a code
}

// Action is where the form goes.
func (d *factorData) Action() string {
	if d.Remove {
		return "/account/2fa/remove"
	}
	return "/account/2fa/add"
}

// factorFor checks what a page about a factor names: the kind, and the app
// or key that is removed. Otherwise the request is answered.
func (s *Server) factorFor(w http.ResponseWriter, r *http.Request, remove bool) *factorData {
	u := userFrom(r)
	fail := func(err error) *factorData {
		s.redirectErr(w, r, "/account", err)
		return nil
	}
	d := &factorData{Kind: r.FormValue("kind"), Remove: remove}
	if !u.TOTPEnabled || d.Kind != "app" && d.Kind != "key" {
		s.redirect(w, r, "/account", "Unknown action.")
		return nil
	}
	tf, err := s.store.GetTwoFactor(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return nil
	}
	keys, err := s.store.SecurityKeys(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return nil
	}
	rp, _ := relyingParty(r)
	for _, k := range keys {
		d.Keys = d.Keys || rp != "" && k.RPID == rp
	}
	if !remove {
		switch {
		case d.Kind == "app" && len(tf.Apps) >= store.MaxAuthenticators:
			return fail(errTooManyApps)
		case d.Kind == "key" && rp == "":
			return fail(errKeyNeedsName)
		case d.Kind == "key" && len(keys) >= store.MaxSecurityKeys:
			return fail(errTooManyKeys)
		}
		return d
	}
	d.ID, _ = strconv.ParseInt(r.FormValue("id"), 10, 64)
	found := false
	if d.Kind == "app" {
		for _, a := range tf.Apps {
			if a.ID == d.ID {
				found, d.Name = true, a.Name
			}
		}
		if found && len(tf.Apps) == 1 {
			return fail(errOnlyApp)
		}
	} else {
		for _, k := range keys {
			if k.ID == d.ID {
				found, d.Name = true, k.Name
			}
		}
	}
	if !found {
		return fail(errFactorMissing)
	}
	return d
}

func (s *Server) showFactor(w http.ResponseWriter, r *http.Request, status int, d *factorData, err error) {
	title := "Add an authenticator app"
	switch {
	case d.Remove && d.Kind == "app":
		title = "Remove an authenticator app"
	case d.Remove:
		title = "Remove a security key"
	case d.Kind == "key":
		title = "Add a security key or passkey"
	}
	p := &Page{Title: title, Nav: "account", Data: d}
	if err != nil {
		p.Error = s.errText(r, err)
	}
	s.render(w, r, status, "factor", p)
}

func (s *Server) handleFactorAsk(remove bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if d := s.factorFor(w, r, remove); d != nil {
			s.showFactor(w, r, http.StatusOK, d, nil)
		}
	}
}

// proveFactor asks for the password (single sign-on: a recent sign-in) and
// a factor the account has. The password comes first: a recovery code is
// used up only with the right one.
func (s *Server) proveFactor(w http.ResponseWriter, r *http.Request, d *factorData, what string) bool {
	u := userFrom(r)
	return s.stepUp(w, r, what, errWrongConfirm, func() (stepResult, error) {
		if u.Source == "local" || u.Source == "ldap" {
			if res, err := s.checkAccountPassword(r, u, r.FormValue("password")); err != nil || res != stepRight {
				return res, err
			}
		} else if !s.freshSignIn(r) {
			return stepSignInAgain, nil
		}
		if a := r.FormValue("key"); a != "" {
			res, _, err := s.checkKey(r, u, sessionFrom(r).Hash, keyConfirm, a)
			return res, err
		}
		res, _, err := s.anyCode(r, u, r.FormValue("code"))
		return res, err
	}, func(err error) { s.showFactor(w, r, http.StatusBadRequest, d, err) })
}

// handleFactorAdd shows the key of a new app, or asks for the new security
// key, once the user proved who they are.
func (s *Server) handleFactorAdd(w http.ResponseWriter, r *http.Request) {
	d := s.factorFor(w, r, false)
	if d == nil {
		return
	}
	if d.Kind == "app" {
		if s.proveFactor(w, r, d, "adding an authenticator app") {
			s.startApp(w, r, false)
		}
		return
	}
	if !s.proveFactor(w, r, d, "adding a security key") {
		return
	}
	u := userFrom(r)
	keys, err := s.keysHere(r, u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	rp, _ := relyingParty(r)
	// The key gets a random user ID, nothing about the account.
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	o := keyOptions{Challenge: webauthn.B64.EncodeToString(s.factors.challenge(sessionFrom(r).Hash, keyRegister, s.now())), RPID: rp,
		UserID: webauthn.B64.EncodeToString(id), UserName: u.Username, Algs: webauthn.Algorithms, Keys: []keyRef{}}
	for _, k := range keys {
		o.Keys = append(o.Keys, keyRef{"public-key", k.CredID})
	}
	raw, err := json.Marshal(o)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusOK, "factorkey", &Page{Title: "Add a security key or passkey", Nav: "account", Data: string(raw)})
}

// startApp makes the secret of a new app and shows it, only in this answer.
func (s *Server) startApp(w http.ResponseWriter, r *http.Request, first bool) {
	u := userFrom(r)
	secret := auth.NewTOTPSecret()
	s.factors.putApp(sessionFrom(r).Hash, pendingApp{secret: secret, first: first}, s.now())
	s.audit(r, "2fa.setup", "user:"+u.Username, "authenticator app setup started from My account")
	d := &enrollData{Secret: secret, Next: "/account", Action: "/account/2fa/confirm", Account: true, More: !first}
	d.QR, _ = auth.QRFor(auth.TOTPURI(secret, u.Username))
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusOK, "enroll", &Page{Title: enrollTitle(first), Data: d})
}

func enrollTitle(first bool) string {
	if first {
		return "Set up two-factor sign-in"
	}
	return "Add an authenticator app"
}

// selfEnroll: the account signs in with a password here (local or Active
// Directory / LDAP) and has no second factor yet, so it may set one up
// itself while signed in (My account).
func selfEnroll(u *store.User) bool {
	return !u.TOTPEnabled && (u.Source == "local" || u.Source == "ldap")
}

// handleAccount2FAStart begins setting up the first authenticator app from
// My account, confirmed with the account's password (a forgotten open
// browser is not enough).
func (s *Server) handleAccount2FAStart(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if !selfEnroll(u) {
		s.redirect(w, r, "/account", "Unknown action.")
		return
	}
	if s.stepUp(w, r, "two-factor setup", errWrongPassword, func() (stepResult, error) {
		return s.checkAccountPassword(r, u, r.FormValue("password"))
	}, s.accountFail(w, r)) {
		s.startApp(w, r, true)
	}
}

// handleAccount2FAConfirm finishes adding an app with a code from it. After
// a wrong code the key is not shown again, so a session cookie alone never
// reveals it.
func (s *Server) handleAccount2FAConfirm(w http.ResponseWriter, r *http.Request) {
	u, x := userFrom(r), sessionFrom(r)
	a, ok := s.factors.app(x.Hash, s.now())
	if !ok || a.first != !u.TOTPEnabled || a.first && !selfEnroll(u) {
		s.redirectErr(w, r, "/account", errTooLate)
		return
	}
	name := r.FormValue("name")
	step, ok := auth.TOTPVerify(a.secret, r.FormValue("code"), s.now(), 0)
	if !ok {
		s.factors.wrongApp(x.Hash)
		p := &Page{Title: enrollTitle(a.first), Data: &enrollData{Next: "/account", Action: "/account/2fa/confirm", Account: true, More: !a.first, Name: name}}
		p.Error = s.errText(r, errSetupCode)
		s.render(w, r, http.StatusBadRequest, "enroll", p)
		return
	}
	if !s.factors.takeApp(x.Hash, a.secret) { // two requests at once: one app
		s.redirectErr(w, r, "/account", errTooLate)
		return
	}
	if !a.first {
		if err := s.store.AddAuthenticator(r.Context(), u.ID, x.Hash, name, a.secret, step); err != nil {
			s.factorFailed(w, r, err)
			return
		}
		s.factorChanged(r, u, "2fa.app.add", appLabel(store.FactorName(name)), true)
		s.redirect(w, r, "/account#two-factor", "Authenticator app added.")
		return
	}
	plain, hashed := auth.NewRecoveryCodes()
	if err := s.store.EnableTOTP(r.Context(), u.ID, x.Hash, name, a.secret, step, hashed); err != nil {
		s.factorFailed(w, r, err)
		return
	}
	s.audit(r, "2fa.enable", "user:"+u.Username, "authenticator app set up from My account")
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusOK, "recoverycodes", &Page{Title: "Set up two-factor sign-in", Data: &enrollData{Codes: plain, Next: "/account"}})
}

// handleKeyAdd registers a security key. Its challenge was given out after
// the proof, to this session only, so it stands for the proof.
func (s *Server) handleKeyAdd(w http.ResponseWriter, r *http.Request) {
	u, x := userFrom(r), sessionFrom(r)
	challenge := s.factors.takeChallenge(x.Hash, keyRegister, s.now())
	if challenge == nil {
		s.redirectErr(w, r, "/account", errTooLate)
		return
	}
	rp, origin := relyingParty(r)
	var reg webauthn.Registration
	raw := r.FormValue("key")
	if rp == "" || len(raw) > maxKeyJSON || json.Unmarshal([]byte(raw), &reg) != nil {
		s.redirectErr(w, r, "/account", errKeyRegister)
		return
	}
	c, err := webauthn.VerifyRegistration(reg, challenge, rp, []string{origin})
	if err != nil {
		s.log.Info("security key registration refused", "user", u.Username, "err", err)
		s.redirectErr(w, r, "/account", errKeyRegister)
		return
	}
	name := store.FactorName(r.FormValue("name"))
	k := store.SecurityKey{Name: name, CredID: webauthn.B64.EncodeToString(c.ID), PublicKey: c.PublicKey, Alg: c.Alg, SignCount: c.SignCount, RPID: rp}
	if err := s.store.AddSecurityKey(r.Context(), u.ID, x.Hash, k); err != nil {
		s.factorFailed(w, r, err)
		return
	}
	s.factorChanged(r, u, "2fa.key.add", keyLabel(name), true)
	s.redirect(w, r, "/account#two-factor", "Security key added.")
}

func (s *Server) handleFactorRemove(w http.ResponseWriter, r *http.Request) {
	d := s.factorFor(w, r, true)
	if d == nil {
		return
	}
	u, x := userFrom(r), sessionFrom(r)
	if d.Kind == "app" {
		if !s.proveFactor(w, r, d, "removing an authenticator app") {
			return
		}
		if err := s.store.RemoveAuthenticator(r.Context(), u.ID, x.Hash, d.ID); err != nil {
			s.factorFailed(w, r, err)
			return
		}
		s.factorChanged(r, u, "2fa.app.remove", appLabel(d.Name), false)
		s.redirect(w, r, "/account#two-factor", "Authenticator app removed.")
		return
	}
	if !s.proveFactor(w, r, d, "removing a security key") {
		return
	}
	if err := s.store.RemoveSecurityKey(r.Context(), u.ID, x.Hash, d.ID); err != nil {
		s.factorFailed(w, r, err)
		return
	}
	s.factorChanged(r, u, "2fa.key.remove", keyLabel(d.Name), false)
	s.redirect(w, r, "/account#two-factor", "Security key removed.")
}

// handleFactorRename names an app or a key; a name proves nothing, so no
// code is asked for.
func (s *Server) handleFactorRename(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	kind := r.FormValue("kind")
	id, err := strconv.ParseInt(r.FormValue("id"), 10, 64)
	if err != nil || kind != "app" && kind != "key" {
		s.redirect(w, r, "/account", "Unknown action.")
		return
	}
	if err := s.store.RenameFactor(r.Context(), u.ID, kind == "key", id, r.FormValue("name")); err != nil {
		s.factorFailed(w, r, err)
		return
	}
	name := store.FactorName(r.FormValue("name"))
	if kind == "key" {
		s.audit(r, "2fa.key.rename", "user:"+u.Username, "security key #%d is now called %q", id, name)
	} else {
		s.audit(r, "2fa.app.rename", "user:"+u.Username, "authenticator app #%d is now called %q", id, name)
	}
	s.redirect(w, r, "/account#two-factor", "Saved.")
}

// factorChanged writes the audit entry and tells the owner, in case it was
// not them.
func (s *Server) factorChanged(r *http.Request, u *store.User, action, what string, added bool) {
	if added {
		s.audit(r, action, "user:"+u.Username, "%s added", what)
		s.mailUser(r.Context(), u, "RMMZit: a second factor was added to your account", fmt.Sprintf(
			"The %s was added to the RMMZit account %s as a second factor, from the address %s.\n\n"+
				"If this was not you, remove it under My account → Two-factor sign-in, change the password and tell your administrator.\n", what, u.Username, clientIP(r)))
		return
	}
	s.audit(r, action, "user:"+u.Username, "%s removed", what)
	s.mailUser(r.Context(), u, "RMMZit: a second factor was removed from your account", fmt.Sprintf(
		"The %s no longer works for the RMMZit account %s. It was removed from the address %s.\n\n"+
			"If this was not you, change the password and tell your administrator.\n", what, u.Username, clientIP(r)))
}

func (s *Server) factorFailed(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, store.ErrLimit) && strings.HasPrefix(r.URL.Path, "/account/2fa/key"):
		err = errTooManyKeys
	case errors.Is(err, store.ErrLimit):
		err = errTooManyApps
	case errors.Is(err, store.ErrLastAuthenticator):
		err = errOnlyApp
	case errors.Is(err, store.ErrConflict):
		err = errKeyKnown
	case errors.Is(err, store.ErrNotFound):
		err = errFactorMissing
	case errors.Is(err, store.ErrSessionEnded), errors.Is(err, store.ErrFactorSet):
		err = errTooLate
	default:
		s.serverError(w, r, err)
		return
	}
	s.redirectErr(w, r, "/account", err)
}
