package web

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// accessRecheck is how often an open terminal or remote desktop checks
// that its user may still use it (shorter in tests).
var accessRecheck = 30 * time.Second

// watchAccess ends a long-lived connection (cancel) when the session it was
// opened with ends (sign-out, expiry, password or two-factor reset), the
// user is disabled or deleted, can no longer see the device's customer, or
// lost the role the connection needs (allowed). While the connection is
// open its session counts as active, so a working technician is not signed
// out for inactivity.
func (s *Server) watchAccess(ctx context.Context, cancel context.CancelFunc, r *http.Request, deviceID int64, allowed func(*store.User) bool) {
	sess := sessionFrom(r)
	if sess == nil {
		return
	}
	hash := sess.Hash
	t := time.NewTicker(accessRecheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if !s.accessStill(ctx, hash, deviceID, allowed) {
				cancel()
				return
			}
		}
	}
}

// accessStill reports whether the session and its user may still use the
// device (0: only the role counts); a passing database error keeps the
// connection.
func (s *Server) accessStill(ctx context.Context, hash string, deviceID int64, allowed func(*store.User) bool) bool {
	x, err := s.store.SessionByHash(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		return false
	}
	if err != nil {
		return true
	}
	if x.Stage != store.StageFull {
		return false
	}
	u, err := s.store.UserByID(ctx, x.UserID)
	if errors.Is(err, store.ErrNotFound) {
		return false
	}
	if err != nil {
		return true
	}
	if u.Disabled || !allowed(u) || s.signInOff(ctx, u) {
		return false
	}
	if deviceID != 0 {
		d, err := s.store.Device(ctx, deviceID)
		if errors.Is(err, store.ErrNotFound) {
			return false
		}
		if err == nil && !u.SeesCustomer(d.CustomerID) {
			return false
		}
	}
	_ = s.store.TouchSession(ctx, x)
	return true
}
