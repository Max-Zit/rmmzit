package web

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/max-zit/rmmzit/internal/store"
)

// Settings → Keys of removed devices: the BitLocker recovery keys that
// outlive their devices. Administrators only.

const (
	removedKeysPath = "/settings/removed-keys"
	removedKeysMax  = 200
)

type removedKeysData struct {
	Q        string
	Keys     []store.RemovedKey
	More     bool
	Max      int
	Revealed map[int64]string
}

func (s *Server) handleRemovedKeys(w http.ResponseWriter, r *http.Request) {
	s.showRemovedKeys(w, r, r.FormValue("q"), nil)
}

func (s *Server) showRemovedKeys(w http.ResponseWriter, r *http.Request, q string, revealed map[int64]string) {
	list, err := s.store.RemovedKeys(r.Context(), q, removedKeysMax+1)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := &removedKeysData{Q: q, Keys: list, Max: removedKeysMax, Revealed: revealed}
	if len(list) > removedKeysMax {
		d.Keys, d.More = list[:removedKeysMax], true
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusOK, "removedkeys", &Page{Title: "Keys of removed devices", Nav: "settings", Data: d})
}

// handleRemovedKey shows (reveal) or deletes one key, confirmed again.
func (s *Server) handleRemovedKey(w http.ResponseWriter, r *http.Request) {
	u, q := userFrom(r), r.FormValue("q")
	back := removedKeysPath + "?q=" + url.QueryEscape(q)
	id, _ := pathID(r, "kid")
	k, err := s.store.RemovedKey(r.Context(), id)
	if s.dbFailed(w, r, err) {
		return
	}
	action := r.FormValue("action")
	if err != nil || action != "reveal" && action != "delete" {
		s.redirect(w, r, back, "Unknown action.")
		return
	}
	target := "device:" + strconv.FormatInt(k.DeviceID, 10)
	if !s.stepUp(w, r, "password for a BitLocker recovery key", errWrongConfirm, func() (stepResult, error) {
		res, err := s.checkConfirm(r, u, r.FormValue("password"))
		if err == nil && res == stepWrong {
			s.auditAs(r, u.Username, "bitlocker.reveal", target, "refused: wrong password or code for the recovery key of %s on the removed device %q", k.Volume, k.Hostname)
		}
		return res, err
	}, func(err error) { s.redirectErr(w, r, back, err) }) {
		return
	}
	if action == "delete" {
		if err := s.store.DeleteRemovedKey(r.Context(), k.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "bitlocker.delete", target, "deleted the BitLocker recovery key of %s of the removed device %q (%s, protector %s) for good", k.Volume, k.Hostname, k.Customer, k.ProtectorID)
		s.redirect(w, r, back, "The key was deleted.")
		return
	}
	key, err := s.store.OpenSecret(sealBitLocker, k.Sealed)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "bitlocker.reveal", target, "showed the BitLocker recovery key of %s of the removed device %q (%s, protector %s)", k.Volume, k.Hostname, k.Customer, k.ProtectorID)
	s.showRemovedKeys(w, r, q, map[int64]string{k.ID: key})
}
