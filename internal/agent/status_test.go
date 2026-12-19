package agent

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"
	"time"
)

// While the agent cannot connect, the status file is refreshed (so the
// tray does not take the agent for stopped) with the reason, and the last
// contact stays.
func TestStatusRefreshedWhileOffline(t *testing.T) {
	old := StatusEvery
	StatusEvery = 20 * time.Millisecond
	t.Cleanup(func() { StatusEvery = old })
	dir := t.TempDir()
	contact := time.Date(2026, 12, 1, 8, 0, 0, 0, time.UTC)
	a := &Agent{Dir: dir, Cfg: &Config{ServerURL: "https://rmm.example:8444"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.status.LastContact = contact
	a.status.Connected = true
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan bool, 1)
	go func() { done <- a.waitRetry(ctx, time.Hour, errors.New("dial tcp: connection refused")) }()

	read := func() Status {
		s, _ := ReadStatus(StatusPath(dir))
		return s
	}
	var first time.Time
	for end := time.Now().Add(10 * time.Second); first.IsZero(); {
		if time.Now().After(end) {
			t.Fatal("no status written")
		}
		first = read().Updated
		time.Sleep(5 * time.Millisecond)
	}
	for end := time.Now().Add(10 * time.Second); !read().Updated.After(first); {
		if time.Now().After(end) {
			t.Fatal("the status was not refreshed while waiting")
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if <-done {
		t.Fatal("waitRetry did not report the end of ctx")
	}
	s := read()
	if s.Connected || !s.LastContact.Equal(contact) || s.LastError != "dial tcp: connection refused" || s.Server != "rmm.example" {
		t.Fatalf("status %+v", s)
	}
	a.publishStatus(true)
	if s := read(); !s.Connected || s.LastError != "" {
		t.Fatalf("after connecting: %+v", s)
	}
}

// R6: an offline status without a reason clears the reason of an earlier
// failed attempt (it would mislead).
func TestPublishOfflineClearsOldError(t *testing.T) {
	dir := t.TempDir()
	a := &Agent{Dir: dir, Cfg: &Config{ServerURL: "https://rmm.example:8444"}, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	a.publishOffline(errors.New("dial tcp: connection refused"))
	if s, _ := ReadStatus(StatusPath(dir)); s.LastError != "dial tcp: connection refused" {
		t.Fatalf("reason %q", s.LastError)
	}
	a.publishOffline(nil)
	if s, _ := ReadStatus(StatusPath(dir)); s.Connected || s.LastError != "" {
		t.Fatalf("after an offline status without a reason: %+v", s)
	}
}
