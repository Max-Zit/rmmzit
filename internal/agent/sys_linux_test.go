//go:build linux

package agent

import (
	"testing"
	"time"
)

// A who that hangs is given up after the limit.
func TestLoggedOnUserTimeLimit(t *testing.T) {
	saveC, saveL := whoCmd, whoLimit
	t.Cleanup(func() { whoCmd, whoLimit = saveC, saveL })
	whoCmd, whoLimit = []string{"sleep", "60"}, 100*time.Millisecond
	done := make(chan string, 1)
	go func() { done <- loggedOnUser() }()
	select {
	case u := <-done:
		if u != "" {
			t.Fatalf("user %q", u)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("loggedOnUser still waits for a hanging who")
	}
}
