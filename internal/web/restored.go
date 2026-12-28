package web

import (
	"context"
	"net/http"
	"sync"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// A console restored from a backup starts with old data: work the live
// console did since would run again, and a restore only made as a test would
// act on the same devices beside the live console. So everything it does by
// itself waits until an administrator confirms. What people start runs.

// restoredSetting is the setting store.SettingRestored.
type restoredSetting struct {
	HeldSince time.Time `json:"held_since,omitzero"`
	ResumedAt time.Time `json:"resumed_at,omitzero"`
}

// restoredState keeps the setting: it changes only while the server is
// stopped, or with the confirmation.
type restoredState struct {
	mu     sync.Mutex
	loaded bool
	x      restoredSetting
}

func (s *Server) restoredSetting(ctx context.Context) (restoredSetting, error) {
	s.restored.mu.Lock()
	defer s.restored.mu.Unlock()
	if !s.restored.loaded {
		var x restoredSetting
		if err := s.store.GetSetting(ctx, store.SettingRestored, &x); err != nil {
			return x, err
		}
		s.restored.x, s.restored.loaded = x, true
	}
	return s.restored.x, nil
}

// held reports whether the automatic work waits (also while that cannot be
// read).
func (s *Server) held(ctx context.Context) bool {
	if s.store == nil {
		return false // tests
	}
	x, err := s.restoredSetting(ctx)
	return err != nil || !x.HeldSince.IsZero()
}

// automatic is fn unless the automatic work waits.
func (s *Server) automatic(fn func(context.Context)) func(context.Context) {
	return func(ctx context.Context) {
		if !s.held(ctx) {
			fn(ctx)
		}
	}
}

// slotGone reports whether a time slot was before the console went on after
// a restore or an update that was undone: its scripts may have run already.
func (s *Server) slotGone(ctx context.Context, due time.Time) bool {
	x, err := s.restoredSetting(ctx)
	return err != nil || due.Before(x.ResumedAt)
}

func (s *Server) handleRestored(w http.ResponseWriter, r *http.Request) {
	x := restoredSetting{ResumedAt: s.now()}
	if s.held(r.Context()) {
		if err := s.store.SetSetting(r.Context(), store.SettingRestored, x); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.restored.mu.Lock()
		s.restored.x, s.restored.loaded = x, true
		s.restored.mu.Unlock()
		s.audit(r, "restore.confirm", "settings", "confirmed the restored console: policies, schedules, emails and the API work again")
	}
	s.redirect(w, r, "/", "Policies, schedules, emails and the API work again.")
}
