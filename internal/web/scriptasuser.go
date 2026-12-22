package web

import (
	"context"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Scripts as the signed-in user (API kind "script" with run_as "user"):
// the agent runs the script with the limited token of the user signed in
// on a Windows device instead of as SYSTEM. Three locks must all be open:
//
//   - the console setting (Settings → Sign-in and security), off by
//     default, changed by an administrator with the second factor;
//   - the API token: chosen when the token is made (which needs the second
//     factor), never changed later;
//   - the agent: it refuses run_as "user" unless the signed command names
//     it, and never falls back to SYSTEM (internal/agent/runas*.go).
//
// The console pages do not offer it; it is for the API only.

// runAsUserAgentVersion is the first agent that runs scripts as the user.
const runAsUserAgentVersion = "0.26.0"

// maxRunAsUserName caps the user name of a request (DOMAIN\name or a UPN).
const maxRunAsUserName = 256

// ctxAPITokenKey carries the API token of a call (apiRoute).
type ctxAPITokenKey struct{}

// apiTokenFrom is the API token of the call, or nil.
func apiTokenFrom(ctx context.Context) *store.APIToken {
	t, _ := ctx.Value(ctxAPITokenKey{}).(*store.APIToken)
	return t
}

// validRunAsUser: a user name as Windows writes it ("name" or
// "DOMAIN\name"; the agent compares it with the signed-in users), printable,
// without spaces at the ends and without the characters Windows does not
// allow in account names (nor "@": a UPN is not matched).
func validRunAsUser(s string) bool {
	if s == "" || len(s) > maxRunAsUserName || !utf8.ValidString(s) || strings.TrimSpace(s) != s {
		return false
	}
	for _, c := range s {
		if !unicode.IsPrint(c) || strings.ContainsRune(`/[]:;|=,+*?<>"@`, c) {
			return false
		}
	}
	return strings.Count(s, `\`) <= 1 && !strings.HasPrefix(s, `\`) && !strings.HasSuffix(s, `\`)
}

// checkRunAs checks the run_as and user fields of a script request against
// the console setting, the token and the device. It returns the run_as
// value for the agent ("" for SYSTEM / root, as before).
func (s *Server) checkRunAs(ctx context.Context, d *store.Device, runAs, user string) (string, error) {
	switch runAs {
	case "", proto.RunAsSystem:
		if user != "" {
			return "", apiErr(http.StatusBadRequest, `user needs run_as "user"`)
		}
		return "", nil
	case proto.RunAsUser:
	default:
		return "", apiErr(http.StatusBadRequest, `run_as must be "system" or "user"`)
	}
	if user != "" && !validRunAsUser(user) {
		return "", apiErr(http.StatusBadRequest, `user must be a Windows user name such as "name" or "DOMAIN\name"`)
	}
	if !s.security(ctx).ScriptsAsUser {
		return "", apiErr(http.StatusForbidden, "scripts as the signed-in user are switched off in Settings → Sign-in and security")
	}
	if t := apiTokenFrom(ctx); t == nil || !t.RunAsUser {
		return "", apiErr(http.StatusForbidden, "this API token may not run scripts as the signed-in user; create a token with that option")
	}
	if !strings.Contains(d.OS, "Windows") {
		return "", apiErr(http.StatusBadRequest, "scripts as the signed-in user run only on Windows devices")
	}
	if tooOldFor(d, runAsUserAgentVersion) {
		return "", apiErr(http.StatusBadRequest, "the agent of this device is too old to run scripts as the signed-in user (it needs %s)", runAsUserAgentVersion)
	}
	return proto.RunAsUser, nil
}

// runAsTokenStill checks, when a waiting task runs, that the API token
// that queued it may still run scripts as the signed-in user; "" when it
// may, else the reason for the audit log. A failed check refuses.
func (s *Server) runAsTokenStill(ctx context.Context, id int64) string {
	if id <= 0 {
		return "no API token is recorded for the task"
	}
	ok, err := s.store.RunAsUserTokenValid(ctx, id)
	switch {
	case err != nil:
		s.log.Error("tasks: cannot check the API token of a script as the user", "token", id, "err", err)
		return "the API token could not be checked"
	case !ok:
		return "the API token was deleted, has expired or may no longer run scripts as the signed-in user"
	}
	return ""
}

// agentUserName is the account an agent reports, made safe for the audit
// log: valid UTF-8, printable, at most maxRunAsUserName bytes.
func agentUserName(s string) string {
	s = strings.Map(func(c rune) rune {
		if !unicode.IsPrint(c) {
			return -1
		}
		return c
	}, strings.ToValidUTF8(s, "?"))
	for len(s) > maxRunAsUserName {
		_, n := utf8.DecodeLastRuneInString(s)
		s = s[:len(s)-n]
	}
	return s
}

// runAsWho names the user of a request for the audit log and task titles.
func runAsWho(user string) string {
	if user == "" {
		return "the signed-in user"
	}
	return user
}

// handleSecurityScriptsAsUser switches scripts as the signed-in user on or
// off. Administrators only (the route), confirmed with the administrator's
// own code (or the password when the account has no second factor),
// audited.
func (s *Server) handleSecurityScriptsAsUser(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	on := r.FormValue("scripts_as_user") == "on"
	old := s.security(r.Context())
	fail := func(err error) {
		s.showSecurityData(w, r, http.StatusBadRequest, old, &securityData{}, s.errText(r, err))
	}
	wrong := errWrongCode
	if !u.TOTPEnabled {
		wrong = errWrongPassword
	}
	if !s.stepUp(w, r, "scripts as the signed-in user", wrong, func() (stepResult, error) {
		return s.checkOwnFactor(r, u, r.FormValue("confirm"))
	}, fail) {
		return
	}
	// Only this field changes, on the settings as they are now.
	s.securityMu.Lock()
	defer s.securityMu.Unlock()
	cur, err := s.securityForSave(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if cur.ScriptsAsUser == on {
		s.redirect(w, r, "/settings/security", "Saved.")
		return
	}
	cur.ScriptsAsUser = on
	if err := s.store.SetSetting(r.Context(), settingSecurity, cur); err != nil {
		s.serverError(w, r, err)
		return
	}
	state := "off"
	if on {
		state = "on"
	}
	s.audit(r, "settings.scriptsasuser", "settings", "scripts as the signed-in user (API) switched %s", state)
	s.redirect(w, r, "/settings/security", "Saved.")
}
