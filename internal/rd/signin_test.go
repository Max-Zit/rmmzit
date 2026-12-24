package rd

import (
	"testing"
	"time"
)

func TestSignInWatch(t *testing.T) {
	at := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	s := func(n int) time.Time { return at.Add(time.Duration(n) * time.Second) }
	// The technician signs in.
	var w signInWatch
	w.key("KeyA", s(1))
	w.key("Enter", s(2))
	w.see(true, s(5))
	if !w.own {
		t.Error("the technician's own sign-in is asked about")
	}
	// ... with the arrow next to the password.
	w = signInWatch{}
	w.click(s(0))
	if !w.enter.IsZero() {
		t.Error("a click alone counts")
	}
	w.see(false, s(1))
	w.key("KeyA", s(2))
	w.click(s(3))
	w.see(true, s(4))
	if !w.own {
		t.Error("sign-in with the mouse")
	}
	// A user behind the lock screen unlocks: ask, whatever was typed.
	w = signInWatch{had: true}
	w.key("Enter", s(1))
	w.see(true, s(2))
	if w.own {
		t.Error("the user behind the lock screen is not asked")
	}
	// Someone else signs in at the computer.
	w = signInWatch{}
	w.see(true, s(1))
	if w.own {
		t.Error("a user who signs in is not asked")
	}
	w = signInWatch{}
	w.key("Enter", s(1))
	w.see(true, s(100))
	if w.own {
		t.Error("an old Enter counts")
	}
	// An Enter without a password (the curtain), then a user signs in.
	w = signInWatch{}
	w.key("Enter", s(1))
	w.see(true, s(3))
	if w.own {
		t.Error("an Enter alone counts")
	}
	// A wrong password, another Enter, then a user signs in.
	w = signInWatch{}
	w.key("KeyA", s(1))
	w.key("Enter", s(2))
	w.key("Enter", s(3))
	w.see(true, s(5))
	if w.own {
		t.Error("a used password counts again")
	}
	// The technician signs out, a user signs in.
	w = signInWatch{had: true, own: true}
	w.see(false, s(1))
	w.see(true, s(200))
	if w.own {
		t.Error("the next user is not asked")
	}
}
