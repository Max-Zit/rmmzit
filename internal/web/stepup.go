package web

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/go-ldap/ldap/v3"

	"github.com/max-zit/rmmzit/internal/store"
)

// Step-up: a signed-in user confirms a sensitive action (an API token, new
// recovery codes, a password change, a BitLocker key, the console backup)
// with the password or a code again. The sign-in protection applies: a
// blocked address or a throttled user cannot try, every wrong answer
// counts against the address and the user, and stepUpMax wrong answers end
// the session, so a stolen session cookie is not enough to guess a code.

// stepUpMax wrong answers in one session end it.
const stepUpMax = 5

// stepUpFresh: an account that has neither a password nor a code here
// (single sign-on without RMMZit's own second factor) confirms by a
// sign-in this recent; directory accounts also need it for API tokens.
const stepUpFresh = 15 * time.Minute

var (
	errStepUpBlocked = uiErr("Too many failed attempts. Try again later.")
	errStepUpBusy    = uiErr("Another confirmation of your account is still being checked. Try again in a moment.")
	errSignInAgain   = uiErr("Sign out and sign in again to confirm it is you, then repeat this within 15 minutes.")
	errWrongCode     = uiErr("The code is wrong or was already used.")
	errWrongPassword = uiErr("The current password is wrong.")
	errWrongConfirm  = uiErr("The password or code is wrong.")
)

type stepResult int

const (
	stepWrong       stepResult = iota // counted as a failure
	stepRight                         // the action may go on
	stepSignInAgain                   // nothing to check here: a fresh sign-in is needed (not counted)
	stepUsed                          // a right code, but used before (not counted)
	stepClosed                        // codes are closed for the account (not counted)
	stepLate                          // the challenge of the security key is gone (not counted)
)

// stepUp runs check under the sign-in protection and reports whether the
// action may go on. Otherwise the request is answered: fail shows the
// reason, or the session has ended and the browser goes to the sign-in.
// wrong is the message for a wrong answer; reason names it in the log.
func (s *Server) stepUp(w http.ResponseWriter, r *http.Request, reason string, wrong error, check func() (stepResult, error), fail func(error)) bool {
	ctx := r.Context()
	u, x := userFrom(r), sessionFrom(r)
	ip := clientIP(r)
	// Checks of one account wait for each other, so a wrong answer is counted
	// before the next one is looked at.
	release, ok := s.guard.hold(ctx, u.ID)
	if !ok {
		if ctx.Err() == nil {
			fail(errStepUpBusy)
		}
		return false // (or the browser went away)
	}
	defer release()
	// From here on the answer counts, also when the browser goes away.
	r = r.WithContext(context.WithoutCancel(ctx))
	ctx = r.Context()
	// The session may have ended while the request waited (too many wrong
	// answers of others of its requests, a sign-out).
	if _, err := s.store.SessionByHash(ctx, x.Hash); errors.Is(err, store.ErrNotFound) {
		s.clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return false
	} else if err != nil {
		s.serverError(w, r, err)
		return false
	}
	if !s.guard.blocked(ctx, ip).IsZero() || s.guard.userThrottled(ip, u.Username, s.knownBrowser(r, u.Username)) {
		fail(errStepUpBlocked)
		return false
	}
	// The attempt is counted before the check, so parallel requests of one
	// session cannot all be checked before the first failures are counted.
	n, ok := s.guard.stepReserve(x.Hash)
	if !ok {
		fail(errStepUpBlocked)
		return false
	}
	res, err := check()
	if err != nil {
		s.guard.stepRelease(x.Hash)
		if errors.As(err, new(*ldapServiceError)) || errors.As(err, new(*ldap.Error)) {
			s.log.Warn("directory confirmation failed", "user", u.Username, "err", err)
			fail(uiErr("The directory (Active Directory / LDAP) cannot be reached. Try again or ask your administrator."))
			return false
		}
		s.serverError(w, r, err)
		return false
	}
	switch res {
	case stepRight:
		s.guard.stepClear(x.Hash)
		return true
	case stepSignInAgain, stepUsed, stepClosed, stepLate:
		s.guard.stepRelease(x.Hash)
		fail(stepErr(res))
		return false
	}
	s.guard.fail(ctx, ip, u.Username, reason)
	if n >= stepUpMax {
		// The count stays when the session could not be deleted.
		if err := s.store.DeleteSession(ctx, x.Hash); err == nil {
			s.guard.stepClear(x.Hash)
		} else {
			s.log.Error("cannot end a session", "err", err)
		}
		s.audit(r, "session.end", "user:"+u.Username, "session ended after %d wrong confirmations (%s)", stepUpMax, reason)
		s.clearSessionCookie(w, r)
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return false
	}
	fail(wrong)
	return false
}

// stepReserve counts a step-up attempt of a session before it is checked
// and returns the count; false once stepUpMax are counted. A right answer
// clears them (stepClear), an attempt that was not an answer is given
// back (stepRelease).
func (g *loginGuard) stepReserve(session string) (int, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.steps[session]) >= stepUpMax {
		return len(g.steps[session]), false
	}
	g.steps[session] = append(g.steps[session], g.now())
	return len(g.steps[session]), true
}

func (g *loginGuard) stepRelease(session string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if l := g.steps[session]; len(l) > 0 {
		g.steps[session] = l[:len(l)-1]
	}
}

func (g *loginGuard) stepClear(session string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	delete(g.steps, session)
}

// freshSignIn: the session was signed in within stepUpFresh.
func (s *Server) freshSignIn(r *http.Request) bool {
	x := sessionFrom(r)
	return x != nil && s.now().Sub(x.CreatedAt) < stepUpFresh
}

// checkCode verifies a code of one of the authenticator apps (each code
// once). The caller holds the account (stepUp).
func (s *Server) checkCode(r *http.Request, u *store.User, code string) (stepResult, error) {
	res, _, err := s.appCode(r, u, code)
	return res, err
}

// checkPassword verifies the password of a local account.
func (s *Server) checkPassword(r *http.Request, u *store.User, password string) (stepResult, error) {
	if _, err := s.store.CheckPassword(r.Context(), u.Username, password); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return stepWrong, nil
		}
		return stepWrong, err
	}
	return stepRight, nil
}

// checkDirectoryPassword verifies the password of an Active Directory /
// LDAP account in the directory, like its sign-in. A directory that cannot
// be reached is an error, not a wrong answer.
func (s *Server) checkDirectoryPassword(r *http.Request, u *store.User, password string) (stepResult, error) {
	if u.Source != "ldap" {
		return stepWrong, nil
	}
	v, ok, err := s.ldapSignIn(r.Context(), u.Username, password)
	var ue *uiError
	switch {
	case !ok, errors.Is(err, errLDAPCredentials), errors.As(err, &ue):
		return stepWrong, nil
	case err != nil:
		return stepWrong, err
	case v.ID != u.ID:
		return stepWrong, nil
	case v.Role != u.Role || u.AllCustomers && !v.AllCustomers:
		// The directory has changed the rights since the sign-in: this request
		// was let in with the old ones. The next one has the new ones.
		return stepWrong, nil
	}
	return stepRight, nil
}

// checkAccountPassword verifies the password the account signs in with:
// here (local) or in the directory (LDAP). Single sign-on has none.
func (s *Server) checkAccountPassword(r *http.Request, u *store.User, password string) (stepResult, error) {
	switch u.Source {
	case "local":
		return s.checkPassword(r, u, password)
	case "ldap":
		return s.checkDirectoryPassword(r, u, password)
	}
	return stepWrong, nil
}

// isCode: six digits (spaces allowed), the form of an authenticator code;
// no password can look like this (they are longer).
func isCode(v string) bool {
	v = strings.ReplaceAll(strings.TrimSpace(v), " ", "")
	if len(v) != 6 {
		return false
	}
	for _, c := range v {
		if c < '0' || c > '9' {
			return false
		}
	}
	return true
}

// checkOwnFactor verifies the strongest answer the account has: a code for
// accounts with RMMZit's second factor, else the password of a local
// account (two-factor sign-in off or not required from trusted networks)
// or the directory password of an Active Directory / LDAP account; a
// single sign-on account without a second factor has nothing to type and
// confirms with a recent sign-in.
func (s *Server) checkOwnFactor(r *http.Request, u *store.User, answer string) (stepResult, error) {
	switch {
	case u.TOTPEnabled:
		return s.checkCode(r, u, answer)
	case u.Source == "local":
		return s.checkPassword(r, u, answer)
	case u.Source == "ldap":
		return s.checkDirectoryPassword(r, u, answer)
	case u.Source == "sso" && s.freshSignIn(r):
		return stepRight, nil
	}
	return stepSignInAgain, nil
}

// confirmed asks for the password or a code of the signed-in user (the
// field "confirm") before a change that decides who may sign in: an open
// browser must not be enough to make a way in that stays.
func (s *Server) confirmed(w http.ResponseWriter, r *http.Request, what string, fail func(error)) bool {
	if u := userFrom(r); r.FormValue("confirm") == "" && (u.TOTPEnabled || u.Source != "sso") {
		fail(errWrongConfirm) // left empty: no guess, not counted
		return false
	}
	return s.stepUp(w, r, what, errWrongConfirm,
		func() (stepResult, error) { return s.checkConfirm(r, userFrom(r), r.FormValue("confirm")) }, fail)
}

// checkConfirm verifies the answer to "your password or a code": a code
// for accounts with RMMZit's second factor, the password for local
// accounts. A directory account with a second factor answers with its
// code; an LDAP one without with its directory password; a single sign-on
// one without confirms with a recent sign-in.
func (s *Server) checkConfirm(r *http.Request, u *store.User, answer string) (stepResult, error) {
	switch {
	case u.TOTPEnabled && isCode(answer):
		return s.checkCode(r, u, answer)
	case u.Source == "local":
		return s.checkPassword(r, u, answer)
	case u.TOTPEnabled:
		return stepWrong, nil
	case u.Source == "ldap":
		return s.checkDirectoryPassword(r, u, answer)
	case u.Source == "sso" && s.freshSignIn(r):
		return stepRight, nil
	}
	return stepSignInAgain, nil
}
