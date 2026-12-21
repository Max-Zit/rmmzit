package web

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Network isolation: the task kinds isolate and release (console and API,
// technician). The agent blocks all traffic of the computer except its
// channel to this server and shows the message to the signed-in user; the
// device carries isolated/isolated_at, and an "isolated" alert stays open
// until it is released. The agent reports its state with hello and
// heartbeats, so the console stays right after restarts or changes made
// outside RMMZit.

// AlertIsolated is the alert of an isolated device.
const AlertIsolated = "isolated"

func init() {
	alertTitles[AlertIsolated] = "Computer isolated"
	taskKinds["isolate"] = taskIsolate
	taskKinds["release"] = taskRelease
}

// errIsolateOld refuses isolation on agents that do not know it.
var errIsolateOld = uiErr("Update the agent to 0.24 or newer to isolate this computer.")

// isolateTask checks an isolate or release request and returns the task's
// title and arguments.
func isolateTask(d *store.Device, kind, message string) (string, any, error) {
	if tooOldFor(d, proto.IsolateVersion) {
		return "", nil, errIsolateOld
	}
	if kind == "release" {
		return "Release the network isolation", struct{}{}, nil
	}
	message = strings.TrimSpace(cleanMessage(message))
	if utf8.RuneCountInString(message) > proto.MaxIsolateMessage {
		return "", nil, uiErr("The message is longer than 500 characters.")
	}
	return "Isolate the computer from the network", proto.Isolate{Message: message}, nil
}

func taskIsolate(s *Server, ctx context.Context, d *store.Device, t *store.DeviceTask) (taskOutcome, error) {
	var a proto.Isolate
	if err := taskArgs(t, &a); err != nil {
		return taskOutcome{}, err
	}
	if tooOldFor(d, proto.IsolateVersion) {
		return taskOutcome{}, errIsolateOld
	}
	var res proto.Isolation
	if err := s.call(ctx, d.ID, t.CreatedBy, proto.KindIsolate, a, &res, actionTimeout); err != nil {
		s.taskAudit(ctx, t, d, "device.isolate", "isolating %q from the network failed: %v", d.Hostname, err)
		return taskOutcome{}, err
	}
	if _, err := s.store.SetIsolation(context.WithoutCancel(ctx), d.ID, true, res.Since); err != nil {
		return taskOutcome{}, err
	}
	msg := ""
	if a.Message != "" {
		msg = "; message to the user: " + a.Message
	}
	s.taskAudit(ctx, t, d, "device.isolate", "isolated %q from the network; still allowed: %s%s", d.Hostname, strings.Join(res.Allowed, ", "), msg)
	return outcome(true, "", "The computer is isolated; only its connection to RMMZit stays open."), nil
}

func taskRelease(s *Server, ctx context.Context, d *store.Device, t *store.DeviceTask) (taskOutcome, error) {
	if tooOldFor(d, proto.IsolateVersion) {
		return taskOutcome{}, errIsolateOld
	}
	if err := s.call(ctx, d.ID, t.CreatedBy, proto.KindRelease, nil, nil, actionTimeout); err != nil {
		s.taskAudit(ctx, t, d, "device.release", "releasing the network isolation of %q failed: %v", d.Hostname, err)
		return taskOutcome{}, err
	}
	s.isoErrs.set(d.ID, "")
	if _, err := s.store.SetIsolation(context.WithoutCancel(ctx), d.ID, false, time.Time{}); err != nil {
		return taskOutcome{}, err
	}
	s.taskAudit(ctx, t, d, "device.release", "released the network isolation of %q", d.Hostname)
	return outcome(true, "", "The network isolation is released."), nil
}

// agentIsolation records the state an agent reports (nil: an older agent
// that reports none). A change the console did not make is audited.
// An isolation the agent reports with an error (recorded on the computer,
// but its rules are not in force) keeps the device isolated: the alert
// stays open with the text, and the device page shows it.
func (s *Server) agentIsolation(ctx context.Context, d *store.Device, iso *proto.Isolation) error {
	if iso == nil {
		return nil
	}
	iso.Error = oneLine(iso.Error, maxIsolationError)
	newErr := s.isoErrs.set(d.ID, iso.Error)
	changed, err := s.store.SetIsolation(ctx, d.ID, iso.Isolated || iso.Error != "", iso.Since)
	if err != nil {
		return err
	}
	if newErr && s.isoErrs.mayAudit(d.ID, s.now()) {
		_ = s.store.Audit(ctx, "-", "server", "device.isolation", deviceTarget(d), fmt.Sprintf("the agent of %q reports: %s", d.Hostname, iso.Error))
	}
	if !changed || iso.Error != "" {
		return nil
	}
	if !s.isoErrs.mayAudit(d.ID, s.now()) {
		return nil
	}
	what := "is no longer isolated"
	if iso.Isolated {
		what = "is isolated from the network"
	}
	_ = s.store.Audit(ctx, "-", "server", "device.isolation", deviceTarget(d), fmt.Sprintf("the agent of %q reports that the computer %s", d.Hostname, what))
	return nil
}

// isolationErrors holds the errors agents report with their isolation
// (device ID → text), until they report without one. After a server
// restart the next heartbeat brings them back.
type isolationErrors struct {
	mu sync.Mutex
	m  map[int64]string
	at map[int64]time.Time // last audit entry from an agent's report
}

// maxIsolationError is the most characters of an agent's isolation error
// the server keeps (alerts, mails, the device page).
const maxIsolationError = 300

// isolationAuditGap is the least time between two audit entries from the
// isolation reports of one device: an agent that flips its state or its
// error in every heartbeat cannot flood the audit log.
const isolationAuditGap = 10 * time.Minute

// mayAudit reports whether an audit entry for the device's report may be
// written now, and notes the time if so.
func (e *isolationErrors) mayAudit(id int64, now time.Time) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if last, ok := e.at[id]; ok && now.After(last) && now.Sub(last) < isolationAuditGap {
		return false
	}
	if e.at == nil {
		e.at = map[int64]time.Time{}
	}
	e.at[id] = now
	return true
}

// cleanMessage drops control and format characters (terminal escapes, bidi
// overrides) but keeps line breaks and tabs.
func cleanMessage(s string) string {
	return strings.Map(func(c rune) rune {
		if c == '\n' || c == '\t' {
			return c
		}
		if unicode.IsControl(c) || unicode.Is(unicode.Cf, c) {
			return -1
		}
		return c
	}, s)
}

// set records the error of a device ("": none); it reports a new error.
func (e *isolationErrors) set(id int64, msg string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	old := e.m[id]
	if msg == "" {
		delete(e.m, id)
	} else if e.m == nil {
		e.m = map[int64]string{id: msg}
	} else {
		e.m[id] = msg
	}
	return msg != "" && msg != old
}

func (e *isolationErrors) get(id int64) string {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.m[id]
}

// errDeviceIsolated refuses removing an isolated device: its agent would
// stay isolated with nobody able to release it.
var errDeviceIsolated = uiErr("Release the network isolation first.")

// handleIsolate isolates (action=isolate, with an optional message) or
// releases (action=release) a device from its page.
func (s *Server) handleIsolate(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	kind := r.FormValue("action")
	if kind != "isolate" && kind != "release" {
		s.redirect(w, r, s.deviceURL(d, ""), "Unknown action.")
		return
	}
	title, args, err := isolateTask(d, kind, r.FormValue("message"))
	if err != nil {
		s.redirectErr(w, r, s.deviceURL(d, ""), err)
		return
	}
	s.startTask(w, r, d, kind, title, nil, args)
}

// IsolateOld: the device's agent is too old for isolation (device page).
func (dd *deviceData) IsolateOld() bool { return tooOldFor(dd.D, proto.IsolateVersion) }
