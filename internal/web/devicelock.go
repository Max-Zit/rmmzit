package web

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/max-zit/rmmzit/internal/store"
)

// The device lock (padlock): a locked device cannot be removed (nor its
// agent uninstalled), moved, renamed or given another device policy, in
// the console and through the API, until someone unlocks it. The store
// refuses these changes (store.ErrDeviceLocked); everything else (scripts,
// terminal, files, remote desktop, updates, monitoring, tags) keeps working.

// handleDeviceLock locks (lock=1) or unlocks (lock=0) a device:
// administrators, and technicians on the devices of their customers.
func (s *Server) handleDeviceLock(w http.ResponseWriter, r *http.Request) {
	d := s.deviceFor(w, r)
	if d == nil {
		return
	}
	u := userFrom(r)
	if !u.CanWrite() {
		s.forbidden(w, r)
		return
	}
	to := "/devices/" + strconv.FormatInt(d.ID, 10)
	lock := r.FormValue("lock") == "1"
	changed, err := s.store.LockDevice(r.Context(), d.ID, lock, s.issuer(r))
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !changed {
		s.redirect(w, r, to, "")
		return
	}
	if lock {
		s.audit(r, "device.lock", deviceTarget(d), "locked %q: it cannot be removed, moved, renamed or given another device policy until it is unlocked", d.Hostname)
		s.redirect(w, r, to, "The device is locked.")
		return
	}
	s.audit(r, "device.unlock", deviceTarget(d), "unlocked %q (locked by %s)", d.Hostname, d.LockedBy)
	s.redirect(w, r, to, "The device is unlocked.")
}

// errLocked refuses a change to a locked device.
var errLocked = uiErr("This device is locked. Unlock it first.")

// deviceChangeFailed answers a refused or failed change of a device: a
// locked device gets its message, anything else is a server error.
func (s *Server) deviceChangeFailed(w http.ResponseWriter, r *http.Request, to string, err error) {
	if errors.Is(err, store.ErrDeviceLocked) {
		s.redirectErr(w, r, to, errLocked)
		return
	}
	if errors.Is(err, errDeviceIsolated) {
		s.redirectErr(w, r, to, err)
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		s.notFound(w, r) // deleted meanwhile
		return
	}
	s.serverError(w, r, err)
}
