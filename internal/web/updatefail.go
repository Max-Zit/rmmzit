package web

import (
	"context"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// A failed agent update is not repeated by itself: every try takes the
// device offline, and what stopped the installer once (Smart App Control,
// an application control policy) stops it again. The last try of a device
// is kept with the package it was for; another package, a newer version or
// a signed build of the same one, is tried again.

const (
	// updateTime is how long an update may take before a device that is
	// still on the old version counts as failed.
	updateTime = 5 * time.Minute
	// lostTries: so many tries whose answer never came (the connection
	// ended first) are enough.
	lostTries = 3
)

// noteTry follows up on the last update when an agent says hello.
func (s *Server) noteTry(ctx context.Context, id int64, h *proto.Hello) {
	t, err := s.store.UpdateTry(ctx, id)
	if err == nil && t != nil {
		switch f := h.UpdateFailed; {
		case proto.CompareVersions(h.AgentVersion, t.Version) >= 0:
			err = s.store.ClearUpdateTry(ctx, id)
		case f != nil && f.Version == t.Version && (t.Reason == "" && t.Detail == ""):
			reason := f.Reason
			if reason != proto.UpdateBlocked && reason != proto.UpdateInstaller {
				reason = updateUndone
			}
			err = s.store.UpdateTryFailed(ctx, id, f.Version, reason, showControls(f.Detail))
		}
	}
	if err != nil {
		s.log.Warn("cannot note the agent update", "device", id, "err", err)
	}
}

// updateUndone: the old agent came back and does not know why.
const updateUndone = "undone"

// failedTry is the try when it failed for the package the device is offered
// now (nil: not tried, still running, or for another package).
func (p *Packages) failedTry(d *store.Device, t *store.UpdateTry, now time.Time) *store.UpdateTry {
	if t == nil || !p.Offers(d) || !p.hasSum(d, t.SHA256) {
		return nil
	}
	if t.Reason != "" || t.Lost >= lostTries || t.Started && now.Sub(t.TriedAt) >= updateTime {
		return t
	}
	return nil
}

// hasSum reports whether a hash is one of the packages for the device's
// system (a Linux device may have either architecture).
func (p *Packages) hasSum(d *store.Device, sum string) bool {
	for _, pk := range p.List {
		if pk.SHA256 == sum && (pk.Platform == proto.PlatformWindows) == d.IsWindows() {
			return true
		}
	}
	return false
}

// triedAlready: the package was tried on the device, so it is not offered
// again by itself.
func (p *Packages) triedAlready(d *store.Device, t *store.UpdateTry) bool {
	return t != nil && p.hasSum(d, t.SHA256) && (t.Started || t.Lost >= lostTries)
}
