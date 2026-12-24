package rd

import (
	"context"
	"strings"
	"time"
)

// Consent is the answer of the person at the computer to a remote desktop
// request (a policy can require it).
type Consent int

// signInWindow: the technician signed in when they sent a password this
// shortly before a new user session appeared.
const signInWindow = 20 * time.Second

// signInWatch tells whether the desktop that comes up after the sign-in or
// lock screen belongs to someone who must be asked. Only a session that
// began while it was watched, right after the technician typed something and
// sent it at the sign-in screen, is the technician's own. An Enter alone (to
// get past the curtain) does not count, and each Enter uses up what was typed.
type signInWatch struct {
	had   bool      // a user is signed in
	own   bool      // the technician signed that user in
	enter time.Time // the technician's last Enter (or click after typing) on the sign-in screen
	typed bool      // characters since the last Enter
}

// key and click note what the technician does at the sign-in screen.
func (w *signInWatch) key(code string, now time.Time) {
	switch {
	case code == "Enter" || code == "NumpadEnter":
		w.enter = time.Time{}
		if w.typed {
			w.enter, w.typed = now, false
		}
	case code == "" || strings.HasPrefix(code, "Key") || strings.HasPrefix(code, "Digit") || strings.HasPrefix(code, "Numpad"):
		w.typed = true
	}
}

func (w *signInWatch) click(now time.Time) {
	if w.typed {
		w.enter = now // perhaps the arrow next to the password
	}
}

func (w *signInWatch) see(signedIn bool, now time.Time) {
	if signedIn && !w.had {
		w.own = !w.enter.IsZero() && now.Sub(w.enter) < signInWindow
		w.enter, w.typed = time.Time{}, false
	}
	if !signedIn {
		w.own = false
	}
	w.had = signedIn
}

const (
	// ConsentYes: the user allowed the session.
	ConsentYes Consent = iota
	// ConsentNo: the user refused it.
	ConsentNo
	// ConsentTimeout: the user did not answer in time.
	ConsentTimeout
	// ConsentNobody: nobody can answer (nobody signed in, or the screen is
	// locked); the technician sees only the sign-in screen.
	ConsentNobody
	// ConsentUnavailable: this computer cannot ask its user.
	ConsentUnavailable
)

// Later asks the user of the computer when a session began without an answer
// (ConsentNobody) and the user's own desktop comes up: until they allow it,
// the technician neither sees nor controls it.
type Later struct {
	// Ask shows the question and returns the answer.
	Ask func(ctx context.Context) Consent
	// Wait tells the technician that the user is being asked; Refused ends
	// the session with the reason.
	Wait    func()
	Refused func(Consent)
}

// consentText is the question shown to the user (ASCII on Linux).
func consentText(technician string, viewOnly bool) string {
	what := "connect to this computer and control it"
	if viewOnly {
		what = "view this screen"
	}
	return technician + " wants to " + what + " with RMMZit remote desktop. Allow it?"
}
