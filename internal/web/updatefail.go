package web

import (
	"context"
	"regexp"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// A failed agent update is not repeated again and again: every try takes
// the device offline. What Windows blocked once (Smart App Control, an
// application control policy) it blocks again, so that package is given up;
// anything else may pass (a full disk, a laptop switched off in the middle,
// another installation), so it is tried a few times, a day apart. The tries
// belong to a package: a newer version, or a signed build of the same one,
// starts over.

const (
	// updateTime is how long an update may take: a device seen on the old
	// version after that has failed (the agent refuses another update for
	// the same time).
	updateTime = 15 * time.Minute
	updateTry  = 24 * time.Hour // between two automatic tries of a package
	updateMost = 3              // tries of a package
	// updateUndone: the old agent came back and does not know why.
	updateUndone = "undone"
)

var (
	sha256RE = regexp.MustCompile(`^[0-9a-f]{64}$`)
	tryRE    = regexp.MustCompile(`^[0-9a-z-]{1,20}$`)
)

// noteTry follows up on the last update when an agent says hello.
func (s *Server) noteTry(ctx context.Context, id int64, h *proto.Hello) {
	t, err := s.store.UpdateTry(ctx, id)
	if err == nil && t != nil && proto.CompareVersions(h.AgentVersion, t.Version) >= 0 {
		err, t = s.store.ClearUpdateTry(ctx, id), nil
	}
	f := h.UpdateFailed
	if err == nil && f != nil && proto.ValidVersion(f.Version) && proto.CompareVersions(h.AgentVersion, f.Version) < 0 && sha256RE.MatchString(f.SHA256) && tryRE.MatchString(f.Try) {
		// The agent reports its last try only. One the server knows nothing
		// of (another package, or the same one again) lost its answer.
		if t == nil || t.SHA256 != f.SHA256 || t.Try != "" && t.Try != f.Try {
			if err = s.store.SaveUpdateTry(ctx, id, f.Version, f.SHA256); err == nil {
				t, err = s.store.UpdateTry(ctx, id)
			}
		}
		if err == nil && t != nil && (t.Reason == "" || t.Reason == updateUndone) {
			reason := f.Reason
			if reason != proto.UpdateBlocked && reason != proto.UpdateInstaller {
				reason = updateUndone
			}
			if reason != t.Reason || t.Try == "" {
				err = s.store.UpdateTryFailed(ctx, id, f.SHA256, f.Try, reason, showControls(f.Detail))
			}
		}
	}
	if err != nil {
		s.log.Warn("cannot note the agent update", "device", id, "err", err)
	}
}

// failedTry is the try when it failed for the package the device is offered
// now (nil: not tried, still running or not known yet, or for another
// package).
func (p *Packages) failedTry(d *store.Device, t *store.UpdateTry, now time.Time) *store.UpdateTry {
	if t == nil || !p.Offers(d) || !p.hasSum(d, t.SHA256) {
		return nil
	}
	if t.Reason != "" || now.Sub(t.TriedAt) >= updateTime && d.LastSeenAt != nil && d.LastSeenAt.Sub(t.TriedAt) >= updateTime {
		return t
	}
	return nil
}

// givenUp: the package is not tried again by itself.
func givenUp(t *store.UpdateTry) bool {
	return t.Reason == proto.UpdateBlocked || t.Tries >= updateMost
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

// triedAlready: the package was tried on the device and is not tried by
// itself now.
func (p *Packages) triedAlready(d *store.Device, t *store.UpdateTry, now time.Time) bool {
	return t != nil && p.hasSum(d, t.SHA256) && (givenUp(t) || now.Sub(t.TriedAt) < updateTry)
}
