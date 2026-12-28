package web

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// Settings → Network passages, the switch of a site, the answer under
// Approvals and "End now".

// EndReason is why a passage ended, in the user's language.
func (p *Page) EndReason(why string) string {
	for _, by := range []string{"ended by ", "refused by "} {
		if n, ok := strings.CutPrefix(why, by); ok {
			return p.T(by+"%s", n)
		}
	}
	return p.T(why)
}

// passageRow is a waiting passage under Approvals, with what the device
// really is.
type passageRow struct {
	store.LanPassage
	Target string
	D      *store.Device
}

type lanData struct {
	S     LanSettings
	Ports string
	Fixed string
	List  []store.LanPassage
}

func portList(p []int) string {
	out := make([]string, len(p))
	for i, n := range p {
		out[i] = strconv.Itoa(n)
	}
	return strings.Join(out, ", ")
}

func (s *Server) handleLanSettings(w http.ResponseWriter, r *http.Request) {
	x, err := s.lanSettings(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	list, err := s.store.Passages(r.Context(), 0, lanListed)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "passages", &Page{Title: "Network passages", Nav: "settings", Data: &lanData{S: x, Ports: portList(x.Ports), Fixed: portList(lanPorts), List: list}})
}

func (s *Server) handleLanSave(w http.ResponseWriter, r *http.Request) {
	x := LanSettings{Enabled: r.FormValue("enabled") == "1"}
	for _, f := range strings.FieldsFunc(r.FormValue("ports"), func(c rune) bool { return c == ',' || c == ' ' || c == ';' || c == '\n' || c == '\r' }) {
		n, err := strconv.Atoi(f)
		if err != nil || n < 1 || n > 65535 {
			s.redirectErr(w, r, settingsLanPath, uiErrf("%q is not a port (1 to 65535).", f))
			return
		}
		if !slices.Contains(lanPorts, n) && !slices.Contains(x.Ports, n) {
			x.Ports = append(x.Ports, n)
		}
	}
	if len(x.Ports) > maxLanPorts {
		s.redirectErr(w, r, settingsLanPath, uiErrf("At most %d ports.", maxLanPorts))
		return
	}
	slices.Sort(x.Ports)
	if !s.lanConfirm(w, r, settingsLanPath) {
		return
	}
	if err := s.store.SetSetting(r.Context(), settingLan, x); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.passages", "settings", "network passages switched on: %v, more ports: %s", x.Enabled, orDefault(portList(x.Ports), "none"))
	s.RunPassages(r.Context()) // what is open ends when they are off
	s.redirect(w, r, settingsLanPath, "Saved.")
}

// lanConfirm asks the administrator for the password or a code again.
func (s *Server) lanConfirm(w http.ResponseWriter, r *http.Request, back string) bool {
	return s.stepUp(w, r, "network passages", errWrongConfirm, func() (stepResult, error) {
		return s.checkConfirm(r, userFrom(r), r.FormValue("password"))
	}, func(err error) { s.redirectErr(w, r, back, err) })
}

// handleSiteLan switches passages into a site's network on for some hours,
// or off.
func (s *Server) handleSiteLan(w http.ResponseWriter, r *http.Request) {
	x := s.siteFor(w, r)
	if x == nil {
		return
	}
	back := "/sites/" + strconv.FormatInt(x.ID, 10)
	hours, err := strconv.Atoi(r.FormValue("hours"))
	if err != nil || hours < 0 || hours > maxLanSiteHours {
		s.redirect(w, r, back, "Unknown action.")
		return
	}
	var until *time.Time
	if hours > 0 { // switching off needs no confirmation
		if !s.lanConfirm(w, r, back) {
			return
		}
		t := s.now().Add(time.Duration(hours) * time.Hour)
		until = &t
	}
	if err := s.store.SetSiteLanUntil(r.Context(), x.ID, until); err != nil {
		s.serverError(w, r, err)
		return
	}
	if until != nil {
		s.audit(r, "passage.site", "site:"+strconv.FormatInt(x.ID, 10), "network passages into site %q of %q allowed for %d hours", x.Name, x.Customer, hours)
	} else {
		s.audit(r, "passage.site", "site:"+strconv.FormatInt(x.ID, 10), "network passages into site %q of %q switched off", x.Name, x.Customer)
	}
	s.RunPassages(r.Context())
	s.redirect(w, r, back, "Saved.")
}

// passageOf loads the passage of a request.
func (s *Server) passageOf(w http.ResponseWriter, r *http.Request, back string) *store.LanPassage {
	id, _ := pathID(r, "lid")
	p, err := s.store.Passage(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || err == nil && !p.Active() {
		s.redirect(w, r, back, errLanNoSuchText)
		return nil
	}
	if err != nil {
		s.serverError(w, r, err)
		return nil
	}
	return p
}

// handlePassageEnd ends a passage now: administrators, and technicians of
// the customer (ending is always the safe side).
func (s *Server) handlePassageEnd(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	back := safeNext(r.FormValue("back"))
	if back == "/" {
		back = settingsLanPath
	}
	id, _ := pathID(r, "lid")
	p, err := s.store.Passage(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) || err == nil && !u.SeesCustomer(p.CustomerID) {
		s.notFound(w, r)
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !u.CanWrite() {
		s.forbidden(w, r)
		return
	}
	if err := s.endPassage(r.Context(), p, u.Username, clientIP(r), store.PassageEnded, "ended by "+u.Username); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.redirect(w, r, back, "The passage has ended.")
}

// handlePassageAnswer: an administrator allows or refuses the address of a
// waiting passage.
func (s *Server) handlePassageAnswer(w http.ResponseWriter, r *http.Request) {
	const back = "/approvals"
	u := userFrom(r)
	p := s.passageOf(w, r, back)
	if p == nil {
		return
	}
	if p.Status != store.StatusPending {
		s.redirect(w, r, back, "This request does not wait any more.")
		return
	}
	if r.FormValue("answer") != "approve" {
		if err := s.endPassage(r.Context(), p, u.Username, clientIP(r), store.PassageRefused, "refused by "+u.Username); err != nil {
			s.serverError(w, r, err)
			return
		}
		s.redirect(w, r, back, "The request was refused.")
		return
	}
	if s.ownFullZit(r.Context(), u, p.TokenID) {
		s.showApprovals(w, r, http.StatusBadRequest, s.errText(r, errOwnFullZit))
		return
	}
	wrong := errWrongCode
	if !u.TOTPEnabled {
		wrong = errWrongPassword
	}
	fail := func(err error) { s.showApprovals(w, r, http.StatusBadRequest, s.errText(r, err)) }
	if !s.stepUp(w, r, "approval", wrong, func() (stepResult, error) {
		return s.checkOwnFactor(r, u, r.FormValue("confirm"))
	}, fail) {
		return
	}
	if err := s.passageRefusal(r.Context(), p); err != nil {
		var no *refusal
		if errors.As(err, &no) {
			fail(uiErrf("Not possible any more: %s.", no.text))
			return
		}
		s.serverError(w, r, err)
		return
	}
	done, err := s.store.ApprovePassage(r.Context(), p.ID, u.Username)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !done {
		s.redirect(w, r, back, "This request does not wait any more.")
		return
	}
	s.audit(r, "passage.approve", passageTarget(p), "approved passage #%d through %q to %s for %d minutes (asked by %s: %s)", p.ID, p.Device, lanTarget(p), p.Minutes, p.CreatedBy, p.Reason)
	s.redirect(w, r, back, "Approved: the passage is open.")
}
