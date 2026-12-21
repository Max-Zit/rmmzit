package agent

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Scripts as the signed-in user (proto.ScriptRun.RunAs == proto.RunAsUser).
// This file holds the decisions, so they can be tested anywhere; the
// Windows calls are in runas_windows.go. The rules:
//
//   - only when the signed command names run_as "user": never as a
//     default, and never falling back to SYSTEM when it cannot be done;
//   - the user of exactly one signed-in session (several sessions only
//     when User names exactly one of them);
//   - with that user's own limited token: never the linked (elevated)
//     token, never SYSTEM; a full administrator token (UAC off) is refused;
//   - PowerShell gets the script on stdin, cmd from a file in a folder of
//     its own that only SYSTEM and that user can read, created with its
//     permissions in one step (no file the user can change, no link race).

// userSession is a Windows session with a signed-in user.
type userSession struct {
	ID     uint32
	Domain string // computer name for local accounts
	Name   string
	Active bool // false: disconnected
}

// Account is the user as DOMAIN\name.
func (s userSession) Account() string {
	if s.Domain == "" {
		return s.Name
	}
	return s.Domain + `\` + s.Name
}

// matches reports whether want ("name" or "DOMAIN\name", any case) names
// the session's user.
func (s userSession) matches(want string) bool {
	if dom, name, ok := strings.Cut(want, `\`); ok {
		return strings.EqualFold(dom, s.Domain) && strings.EqualFold(name, s.Name)
	}
	return strings.EqualFold(want, s.Name)
}

// pickSession chooses the session to run in: with want empty the only
// session with a signed-in user; with want the only session of that user.
// Anything else is refused, naming who is signed in.
func pickSession(list []userSession, want string) (userSession, error) {
	if len(list) == 0 {
		return userSession{}, errors.New("nobody is signed in on this device; the script did not run")
	}
	if want == "" {
		if len(list) > 1 {
			return userSession{}, fmt.Errorf("%d sessions have a signed-in user (%s); name the user to run as; the script did not run", len(list), sessionNames(list))
		}
		return list[0], nil
	}
	var hit []userSession
	for _, s := range list {
		if s.matches(want) {
			hit = append(hit, s)
		}
	}
	switch len(hit) {
	case 0:
		return userSession{}, fmt.Errorf("%s is not signed in on this device (signed in: %s); the script did not run", want, sessionNames(list))
	case 1:
		return hit[0], nil
	}
	return userSession{}, fmt.Errorf("%s matches %d sessions (%s); the script did not run", want, len(hit), sessionNames(hit))
}

// sessionNames lists the users of sessions for an error message.
func sessionNames(list []userSession) string {
	var out []string
	for _, s := range list {
		state := "active"
		if !s.Active {
			state = "disconnected"
		}
		out = append(out, fmt.Sprintf("%s in session %d, %s", s.Account(), s.ID, state))
	}
	sort.Strings(out)
	return strings.Join(out, "; ")
}

// Token elevation types (TOKEN_ELEVATION_TYPE).
const (
	elevationDefault = 1 // no split token: a standard user, or UAC is off
	elevationFull    = 2 // the elevated half of a split token
	elevationLimited = 3 // the filtered half of a split token
)

// integrityHigh is SECURITY_MANDATORY_HIGH_RID (administrators, elevated).
const integrityHigh = 0x3000

// tokenFacts are what the agent reads from the user's token.
type tokenFacts struct {
	Service       bool   // SYSTEM, LocalService or NetworkService
	ElevationType uint32 // elevation* above
	Elevated      bool   // TokenElevation
	Integrity     uint32 // mandatory label RID
}

// checkUserToken refuses any token that is not a plain, limited user
// token: a service account, the elevated half of a split token, a full
// administrator token without a split (UAC off, or the built-in
// Administrator without Admin Approval Mode), or high integrity.
func checkUserToken(f tokenFacts) error {
	switch {
	case f.Service:
		return errors.New("the session's token is a service account, not a user; the script did not run")
	case f.ElevationType == elevationFull:
		return errors.New("the signed-in user's token is elevated; the script did not run")
	case f.ElevationType == elevationDefault && f.Elevated:
		return errors.New("UAC is off (or this is the built-in Administrator); the signed-in user's token is not limited, so the script did not run")
	case f.ElevationType != elevationDefault && f.ElevationType != elevationLimited:
		return fmt.Errorf("unknown token elevation type %d; the script did not run", f.ElevationType)
	case f.Elevated || f.Integrity >= integrityHigh:
		return errors.New("the signed-in user's token has administrator rights; the script did not run")
	}
	return nil
}

// checkRunAs validates the run_as fields of a command. It returns whether
// the script runs as the signed-in user; an unknown value is refused, and
// a user name without run_as "user" too.
func checkRunAs(a proto.ScriptRun) (bool, error) {
	switch a.RunAs {
	case "":
		if a.User != "" {
			return false, errors.New(`a user name needs run_as "user"`)
		}
		return false, nil
	case proto.RunAsUser:
		if len(a.User) > 256 || strings.ContainsAny(a.User, "\x00\r\n") {
			return false, errors.New("bad user name")
		}
		return true, nil
	}
	return false, fmt.Errorf("unknown run_as %q", a.RunAs)
}
