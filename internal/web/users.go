package web

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"

	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/store"
)

type usersData struct {
	Users     []*store.User // active
	Disabled  []*store.User
	Customers []store.Customer
	Form      store.NewUser
}

func (s *Server) handleUsers(w http.ResponseWriter, r *http.Request) {
	s.showUsers(w, r, http.StatusOK, &usersData{Form: store.NewUser{Role: store.RoleTechnician}}, "")
}

func (s *Server) showUsers(w http.ResponseWriter, r *http.Request, status int, d *usersData, errMsg string) {
	all, err := s.store.Users(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Users, d.Disabled = nil, nil
	for _, u := range all {
		if u.Disabled {
			d.Disabled = append(d.Disabled, u)
		} else {
			d.Users = append(d.Users, u)
		}
	}
	if d.Customers, err = s.store.AllCustomers(r.Context()); err != nil {
		s.serverError(w, r, err)
		return
	}
	p := &Page{Title: "Users", Nav: "users", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "users", p)
}

func formIDs(r *http.Request, name string) []int64 {
	_ = r.ParseForm()
	var out []int64
	for _, v := range r.PostForm[name] {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil && id > 0 {
			out = append(out, id)
		}
	}
	return out
}

func (s *Server) handleUserCreate(w http.ResponseWriter, r *http.Request) {
	n := store.NewUser{
		Username: r.FormValue("username"), DisplayName: r.FormValue("display_name"), Password: r.FormValue("password"),
		Role: r.FormValue("role"), AllCustomers: r.FormValue("all_customers") == "1", CustomerIDs: formIDs(r, "customers"),
		MustChangePassword: true,
	}
	if !s.confirmed(w, r, "new user", func(err error) {
		n.Password = ""
		s.showUsers(w, r, http.StatusBadRequest, &usersData{Form: n}, err.Error())
	}) {
		return
	}
	u, err := s.store.CreateUser(r.Context(), n)
	if err != nil {
		n.Password = ""
		s.showUsers(w, r, http.StatusBadRequest, &usersData{Form: n}, storeErr(err))
		return
	}
	s.audit(r, "user.create", "user:"+u.Username, "created user %q with role %s (all customers: %v, customers: %v)", u.Username, u.Role, u.AllCustomers, u.CustomerIDs)
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "User created. Give them the password; they must change it and set up two-factor sign-in at the first sign-in.")
}

type userData struct {
	U         *store.User
	Customers []store.Customer
	Self      bool
	Tokens    []store.APIToken
}

func (s *Server) loadUser(w http.ResponseWriter, r *http.Request) *store.User {
	id, ok := pathID(r, "id")
	if !ok {
		s.notFound(w, r)
		return nil
	}
	u, err := s.store.UserByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r)
		return nil
	}
	if err != nil {
		s.serverError(w, r, err)
		return nil
	}
	return u
}

func (s *Server) handleUser(w http.ResponseWriter, r *http.Request) {
	if u := s.loadUser(w, r); u != nil {
		s.showUser(w, r, http.StatusOK, u, "")
	}
}

func (s *Server) showUser(w http.ResponseWriter, r *http.Request, status int, u *store.User, errMsg string) {
	cs, err := s.store.AllCustomers(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	toks, err := s.store.APITokens(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	p := &Page{Title: u.Username, Nav: "users", Data: &userData{U: u, Customers: cs, Self: u.ID == userFrom(r).ID, Tokens: toks}}
	if errMsg != "" {
		p.Error = translate(s.lang(r, userFrom(r)), errMsg)
	}
	s.render(w, r, status, "user", p)
}

func (s *Server) handleUserUpdate(w http.ResponseWriter, r *http.Request) {
	u := s.loadUser(w, r)
	if u == nil {
		return
	}
	role, all, disabled := r.FormValue("role"), r.FormValue("all_customers") == "1", r.FormValue("disabled") == "1"
	ids := formIDs(r, "customers")
	// More rights need a confirmation, fewer do not.
	if role == store.RoleAdmin && !disabled && (!u.IsAdmin() || u.Disabled) &&
		!s.confirmed(w, r, "new administrator", func(err error) { s.showUser(w, r, http.StatusBadRequest, u, err.Error()) }) {
		return
	}
	if err := s.store.UpdateUser(r.Context(), u.ID, r.FormValue("display_name"), role, all, disabled, ids); err != nil {
		s.showUser(w, r, http.StatusBadRequest, u, storeErr(err))
		return
	}
	if disabled || role != store.RoleAdmin {
		s.dropConnects(u.ID)
	}
	s.audit(r, "user.update", "user:"+u.Username, "role %s, all customers %v, customers %v, disabled %v", role, all, ids, disabled)
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "Saved.")
}

func (s *Server) handleUserPassword(w http.ResponseWriter, r *http.Request) {
	u := s.loadUser(w, r)
	if u == nil {
		return
	}
	if u.Source != "local" {
		s.showUser(w, r, http.StatusBadRequest, u, "This account signs in through its directory; its password is changed there.")
		return
	}
	if u.ID == userFrom(r).ID {
		s.showUser(w, r, http.StatusBadRequest, u, "Change your own password under My account.")
		return
	}
	if !s.confirmed(w, r, "password of a user", func(err error) { s.showUser(w, r, http.StatusBadRequest, u, err.Error()) }) {
		return
	}
	s.dropConnects(u.ID) // before, so none is exchanged in between, and after
	if err := s.store.SetPassword(r.Context(), u.ID, r.FormValue("password"), true, ""); err != nil {
		s.showUser(w, r, http.StatusBadRequest, u, storeErr(err))
		return
	}
	s.dropConnects(u.ID)
	s.audit(r, "user.password", "user:"+u.Username, "password set by an administrator; all sessions and API tokens of the user ended, waiting work of the user was cancelled")
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "Password set. The user must change it at the next sign-in.")
}

func (s *Server) handleUserReset2FA(w http.ResponseWriter, r *http.Request) {
	u := s.loadUser(w, r)
	if u == nil {
		return
	}
	if u.ID == userFrom(r).ID {
		s.showUser(w, r, http.StatusBadRequest, u, "You cannot reset your own two-factor sign-in; ask another administrator.")
		return
	}
	if !s.confirmed(w, r, "two-factor reset", func(err error) { s.showUser(w, r, http.StatusBadRequest, u, err.Error()) }) {
		return
	}
	s.dropConnects(u.ID)
	if err := s.store.ResetTwoFactor(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.dropConnects(u.ID)
	s.audit(r, "2fa.reset", "user:"+u.Username, "two-factor sign-in reset by an administrator; waiting work of the user was cancelled")
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "Two-factor sign-in reset. The user sets it up again at the next sign-in.")
}

// handleUserRelease lets a single sign-on account be used by the next person
// who signs in with its username (their account at the identity provider
// was made anew).
func (s *Server) handleUserRelease(w http.ResponseWriter, r *http.Request) {
	u := s.loadUser(w, r)
	if u == nil {
		return
	}
	if !s.confirmed(w, r, "single sign-on account", func(err error) { s.showUser(w, r, http.StatusBadRequest, u, err.Error()) }) {
		return
	}
	s.dropConnects(u.ID)
	if err := s.store.ForgetSSOSubject(r.Context(), u.ID); err != nil {
		s.showUser(w, r, http.StatusBadRequest, u, storeErr(err))
		return
	}
	s.dropConnects(u.ID)
	s.audit(r, "user.release", "user:"+u.Username, "released from the person at the identity provider; sessions, API tokens and second factors ended, waiting work was cancelled; the next one who signs in with this username gets the account")
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10), "Released. The account belongs to the next person who signs in with this username.")
}

// handleUserTokenDelete: an administrator revokes another user's API token.
func (s *Server) handleUserTokenDelete(w http.ResponseWriter, r *http.Request) {
	u := s.loadUser(w, r)
	if u == nil {
		return
	}
	tid, ok := pathID(r, "tid")
	if !ok {
		s.notFound(w, r)
		return
	}
	if conn, err := s.ofConnection(r.Context(), u.ID, tid); err != nil {
		s.serverError(w, r, err)
		return
	} else if conn {
		s.redirectErr(w, r, settingsConnPath, errTokenOfConnection)
		return
	}
	if err := s.store.DeleteAPIToken(r.Context(), u.ID, tid); err != nil {
		s.notFound(w, r)
		return
	}
	s.audit(r, "token.revoke", "user:"+u.Username, "API token #%d of %s revoked by an administrator", tid, u.Username)
	s.redirect(w, r, "/users/"+strconv.FormatInt(u.ID, 10)+"#tokens", "Token revoked.")
}

// ---- own account

type accountData struct {
	Sessions []store.Session
	Current  string
	Codes    []string
	Tokens   []store.APIToken
	NewToken string // shown once, right after it was made
	TOTP     bool   // the account has a second factor: token creation asks for a code
	Apps     []store.Authenticator
	Keys     []store.SecurityKey
	KeyHost  string // the name security keys are made for here ("": an IP address)
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	s.showAccount(w, r, http.StatusOK, &accountData{}, "")
}

func (s *Server) showAccount(w http.ResponseWriter, r *http.Request, status int, d *accountData, errMsg string) {
	u := userFrom(r)
	list, err := s.store.UserSessions(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Sessions, d.Current = list, sessionFrom(r).Hash
	tf, err := s.store.GetTwoFactor(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.TOTP, d.Apps = tf.Enabled, tf.Apps
	if d.Keys, err = s.store.SecurityKeys(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	d.KeyHost, _ = relyingParty(r)
	if d.Tokens, err = s.store.APITokens(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	p := &Page{Title: "My account", Nav: "account", Data: d}
	if errMsg != "" {
		p.Error = translate(s.lang(r, u), errMsg)
	}
	s.render(w, r, status, "account", p)
}

// accountFail shows a refused step-up on the account page.
func (s *Server) accountFail(w http.ResponseWriter, r *http.Request) func(error) {
	return func(err error) { s.showAccount(w, r, http.StatusBadRequest, &accountData{}, err.Error()) }
}

func (s *Server) handleAccountPassword(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if u.Source != "local" {
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, "This account signs in through its directory; its password is changed there.")
		return
	}
	if !s.stepUp(w, r, "password change", errWrongPassword,
		func() (stepResult, error) { return s.checkPassword(r, u, r.FormValue("current")) }, s.accountFail(w, r)) {
		return
	}
	if r.FormValue("password") != r.FormValue("password2") {
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, "The passwords do not match.")
		return
	}
	if r.FormValue("password") == r.FormValue("current") {
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, "The new password must be different.")
		return
	}
	if err := s.store.SetPassword(r.Context(), u.ID, r.FormValue("password"), false, sessionFrom(r).Hash); errors.Is(err, store.ErrSessionEnded) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	} else if err != nil {
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, storeErr(err))
		return
	}
	// Other browsers no longer count as known (the epoch went up); this one does.
	s.rememberBrowser(w, r, u.Username)
	s.audit(r, "account.password", "user:"+u.Username, "password changed; other sessions ended")
	s.redirect(w, r, "/account", "Password changed. Your other sessions were signed out.")
}

// handleAccountRecovery makes new recovery codes; it needs a current
// authenticator code, so a forgotten open browser is not enough.
func (s *Server) handleAccountRecovery(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	if !s.stepUp(w, r, "recovery codes", errWrongCode,
		func() (stepResult, error) { return s.checkCode(r, u, r.FormValue("code")) }, s.accountFail(w, r)) {
		return
	}
	plain, hashed := auth.NewRecoveryCodes()
	if err := s.store.SetRecoveryCodes(r.Context(), u.ID, sessionFrom(r).Hash, hashed); err != nil {
		s.factorFailed(w, r, err)
		return
	}
	s.audit(r, "2fa.recovery", "user:"+u.Username, "new recovery codes made; the old ones no longer work")
	s.showAccount(w, r, http.StatusOK, &accountData{Codes: plain}, "")
}

func (s *Server) handleAccountSignout(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	list, err := s.store.UserSessions(r.Context(), u.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	cur := sessionFrom(r).Hash
	n := 0
	for _, x := range list {
		if x.Hash != cur {
			_ = s.store.DeleteSession(r.Context(), x.Hash)
			n++
		}
	}
	// Other browsers no longer count as known; this one does.
	if err := s.store.BumpKnownEpoch(r.Context(), u.ID); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.rememberBrowser(w, r, u.Username)
	s.audit(r, "account.signout", "user:"+u.Username, "signed out %d other sessions", n)
	s.redirect(w, r, "/account", "Your other sessions were signed out.")
}

// userTable is the argument of the usertable template.
type userTable struct {
	P     *Page
	Users []*store.User
}

// handleAPITokenCreate makes an API token and shows it once.
func (s *Server) handleAPITokenCreate(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	// A token outlives the session, so it needs the second factor again.
	// An account of a directory also needs a recent sign-in there: the
	// directory has just confirmed that the account still may use RMMZit
	// (single sign-on without a second factor here has only that).
	// A local account without one (two-factor sign-in off or not required
	// from trusted networks) confirms with its password instead.
	wrong, answer := errWrongCode, r.FormValue("code")
	if !u.TOTPEnabled {
		wrong, answer = errWrongPassword, r.FormValue("password")
	}
	if !s.stepUp(w, r, "API token", wrong, func() (stepResult, error) {
		if u.Source != "local" && !s.freshSignIn(r) {
			return stepSignInAgain, nil
		}
		return s.checkOwnFactor(r, u, answer)
	}, s.accountFail(w, r)) {
		return
	}
	days, _ := strconv.Atoi(r.FormValue("days"))
	// Running scripts as the signed-in user is chosen here once; a token
	// without it needs a new token (scriptasuser.go).
	opt := store.APITokenOptions{RunAsUser: r.FormValue("run_as_user") == "1", Session: sessionFrom(r).Hash}
	limit, err := s.tokenAddresses(r, r.FormValue("addresses"))
	if err != nil {
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, s.errText(r, err))
		return
	}
	opt.SourceAddress = limit
	secret, t, err := s.store.CreateAPITokenWith(r.Context(), u, r.FormValue("name"), r.FormValue("role"), days, opt)
	if errors.Is(err, store.ErrSessionEnded) {
		http.Redirect(w, r, "/login", http.StatusSeeOther)
		return
	}
	if err != nil {
		s.showAccount(w, r, http.StatusBadRequest, &accountData{}, err.Error())
		return
	}
	more := ""
	if t.RunAsUser {
		more += ", may run scripts as the signed-in user"
	}
	if t.SourceAddress != "" {
		more += ", only from " + t.SourceAddress
	}
	s.audit(r, "token.create", "user:"+strconv.FormatInt(u.ID, 10), "created API token %q (role %s, %d days%s)", t.Name, t.Role, days, more)
	w.Header().Set("Cache-Control", "no-store")
	s.showAccount(w, r, http.StatusOK, &accountData{NewToken: secret}, "")
}

// errTokenOfConnection: without its token a connection would be gone, and the
// audit log would not say so.
var errTokenOfConnection = uiErr("This token belongs to a FullZit connection. End the connection here.")

// ofConnection reports whether a token of a user belongs to a FullZit
// connection.
func (s *Server) ofConnection(ctx context.Context, userID, id int64) (bool, error) {
	list, err := s.store.APITokens(ctx, userID)
	return slices.ContainsFunc(list, func(t store.APIToken) bool { return t.ID == id && t.ConnectionID != nil }), err
}

func (s *Server) handleAPITokenDelete(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, ok := pathID(r, "tid")
	if !ok {
		s.redirect(w, r, "/account", "Unknown action.")
		return
	}
	if conn, err := s.ofConnection(r.Context(), u.ID, id); err != nil {
		s.serverError(w, r, err)
		return
	} else if conn {
		s.redirectErr(w, r, settingsConnPath, errTokenOfConnection)
		return
	}
	if err := s.store.DeleteAPIToken(r.Context(), u.ID, id); err != nil {
		if s.dbFailed(w, r, err) {
			return
		}
		s.redirect(w, r, "/account", "Unknown action.")
		return
	}
	s.audit(r, "token.delete", "user:"+strconv.FormatInt(u.ID, 10), "deleted API token #%d", id)
	s.redirect(w, r, "/account", "Saved.")
}
