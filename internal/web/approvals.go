package web

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Approvals: what an API token asks for on a domain controller and could
// take over or harm the whole domain waits until an administrator allows it
// in the console with their own code or password. People who work in the
// console are not held up.

// approvalLife is how long a request waits for an administrator.
const approvalLife = 24 * time.Hour

// maxPending is how many tasks of one API token may wait at once.
const maxPending = 50

// errHold: the task needs an approval it does not have (the computer became
// a domain controller since it was queued).
var errHold = fmt.Errorf("waits for an %s", store.RoleAdmin)

// needsApproval reports whether a task of the API waits. Code that runs with
// full rights on a domain controller counts whichever way it gets there: as
// a script, or as a program of a public catalogue (remote control programs
// are there too). Packages of the software library do not wait: an
// administrator put them there with their arguments. args is the argument
// of the task as it is stored. winget upgrades only what is installed;
// Chocolatey would also install what is missing, so all of it waits.
// What takes a domain controller off the network waits too; starting a
// service, starting it anew and calling a restart off do not.
func needsApproval(d *store.Device, kind string, args json.RawMessage) bool {
	switch kind {
	case "ad.user.create", "ad.user.disable", "ad.user.reset_password", "ad.user.enable":
		return true
	case "isolate":
		return mayBeDC(d)
	case "power":
		var a proto.Power
		return mayBeDC(d) && (json.Unmarshal(args, &a) != nil || a.Action != "cancel")
	case "service":
		var a serviceTask
		return mayBeDC(d) && (json.Unmarshal(args, &a) != nil || a.Action == "stop")
	case "patch.install": // with a restart at its end
		var a patchInstallTask
		return mayBeDC(d) && (json.Unmarshal(args, &a) != nil || a.Reboot)
	case "script", "choco":
		return mayBeDC(d)
	case "winget":
		var a wingetTask
		return mayBeDC(d) && (json.Unmarshal(args, &a) != nil || a.Action != proto.WingetUpgrade)
	}
	return false
}

// waitingMail collects requests that wait for an administrator: the first
// goes out at once, the ones of the next minutes together in one email.
type waitingMail struct {
	mu    sync.Mutex
	timer bool
	texts []string
}

// waitingMailEvery is the shortest time between two such emails.
var waitingMailEvery = 5 * time.Minute

const waitingMailMost = 50 // requests named in one email

// noteWaiting tells the administrators by email that a request waits.
func (s *Server) noteWaiting(ctx context.Context, text string) {
	s.waiting.mu.Lock()
	if s.waiting.timer {
		s.waiting.texts = append(s.waiting.texts, text)
		s.waiting.mu.Unlock()
		return
	}
	s.waiting.timer = true
	s.waiting.mu.Unlock()
	time.AfterFunc(waitingMailEvery, s.sendWaiting)
	s.mailAdmins(ctx, "RMMZit: a request waits for your approval", text)
}

func (s *Server) sendWaiting() {
	s.waiting.mu.Lock()
	texts := s.waiting.texts
	s.waiting.texts, s.waiting.timer = nil, len(texts) > 0
	s.waiting.mu.Unlock()
	if len(texts) == 0 {
		return
	}
	time.AfterFunc(waitingMailEvery, s.sendWaiting)
	subject := "RMMZit: a request waits for your approval"
	if len(texts) > 1 {
		subject = fmt.Sprintf("RMMZit: %d requests wait for your approval", len(texts))
	}
	more := ""
	if len(texts) > waitingMailMost {
		more = fmt.Sprintf("\n----\n\nand %d more\n", len(texts)-waitingMailMost)
		texts = texts[:waitingMailMost]
	}
	s.mailAdmins(context.Background(), subject, strings.Join(texts, "\n----\n\n")+more)
}

// noteApproval tells the administrators that a task waits for them.
func (s *Server) noteApproval(ctx context.Context, d *store.Device, t *store.DeviceTask) {
	ctx = context.WithoutCancel(ctx)
	s.noteWaiting(ctx,
		fmt.Sprintf("%s asks on %s:\n\n%s\n\nIt waits for an administrator in RMMZit → Approvals, for up to 24 hours.\n", showControls(t.CreatedBy), approvalDevice(d), showControls(taskText("en", t.Title, t.TitleArgs))))
}

// approvalDevice names a device by what it is, not only by what it is
// called in the console.
func approvalDevice(d *store.Device) string {
	n := showControls(d.Hostname)
	if d.RealHostname != "" && d.RealHostname != d.Hostname {
		n += " (computer name " + showControls(d.RealHostname) + ")"
	}
	if isDC(d) {
		n += ", a domain controller"
	}
	return n
}

// showControls makes characters visible that would hide or reorder the text
// next to them on the page (control and format characters, separators other
// than the space); tabs and line ends stay.
func showControls(s string) string {
	return controlRE.ReplaceAllStringFunc(strings.ReplaceAll(s, "\r\n", "\n"), func(c string) string {
		if c == "\n" || c == "\t" {
			return c
		}
		r, _ := utf8.DecodeRuneInString(c)
		return fmt.Sprintf("⟨U+%04X⟩", r)
	})
}

var controlRE = regexp.MustCompile(`[\p{Cc}\p{Cf}\p{Co}\p{Zl}\p{Zp}\x{00A0}\x{2000}-\x{200A}\x{202F}\x{205F}\x{3000}\x{115F}\x{1160}\x{3164}\x{FFA0}]`)

type approvalRow struct {
	T      store.DeviceTask
	D      *store.Device
	Script string
	Shell  string
	As     string
	Limit  int // seconds a script may run
	// Details: what else the task holds, as it will run.
	Details []approvalDetail
}

type approvalDetail struct{ Label, Value string }

// approvalDetails are read from the stored argument, the same one the task
// runs with.
func approvalDetails(t *store.DeviceTask) (out []approvalDetail) {
	add := func(label, v string) {
		if v != "" {
			out = append(out, approvalDetail{label, v})
		}
	}
	switch t.Kind {
	case "ad.user.create":
		var a adTask
		if json.Unmarshal(t.Args, &a) != nil {
			return nil
		}
		add("Name", strings.TrimSpace(a.GivenName+" "+a.Surname))
		add("User name", a.SAM)
		add("User principal name", a.UPN)
		add("Email", a.Mail)
		add("Unit", a.OU)
		add("Groups", orDefault(strings.Join(a.Groups, ", "), "—"))
		add("Same groups as", a.CopyOf)
		add("Groups that are not copied", strings.Join(leftOutText(a.LeftOut), ", "))
	case "power":
		var a proto.Power
		if json.Unmarshal(t.Args, &a) == nil {
			add("Message", a.Message)
		}
	case "isolate":
		var a proto.Isolate
		if json.Unmarshal(t.Args, &a) == nil {
			add("Message", a.Message)
		}
	case "patch.install":
		var a patchInstallTask
		if json.Unmarshal(t.Args, &a) == nil {
			add("Updates", strings.Join(a.Titles, ", "))
		}
	}
	return out
}

func (s *Server) approvalRows(ctx context.Context) ([]approvalRow, error) {
	list, err := s.store.PendingTasks(ctx)
	if err != nil {
		return nil, err
	}
	var rows []approvalRow
	for _, t := range list {
		d, err := s.store.Device(ctx, t.DeviceID)
		if err != nil {
			continue
		}
		row := approvalRow{T: t, D: d, Details: approvalDetails(&t)}
		if t.Kind == "script" {
			var a scriptTask
			if json.Unmarshal(t.Args, &a) == nil {
				row.Script, row.Shell, row.Limit = a.Script, a.Shell, a.Timeout
				if a.RunAs == proto.RunAsUser {
					row.As = runAsWho(a.User)
				}
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func (s *Server) handleApprovals(w http.ResponseWriter, r *http.Request) {
	s.showApprovals(w, r, http.StatusOK, "")
}

type approvalsData struct {
	Rows     []approvalRow
	Passages []passageRow // that wait
}

func (s *Server) waitingPassages(ctx context.Context) ([]passageRow, error) {
	list, err := s.store.Passages(ctx, 0, lanListed)
	var out []passageRow
	for _, p := range list {
		if p.Status != store.StatusPending || !p.ExpiresAt.After(s.now()) {
			continue
		}
		d, err := s.store.Device(ctx, p.DeviceID)
		if err != nil {
			continue
		}
		out = append(out, passageRow{LanPassage: p, Target: lanTarget(&p), D: d})
	}
	return out, err
}

func (s *Server) showApprovals(w http.ResponseWriter, r *http.Request, status int, errMsg string) {
	rows, err := s.approvalRows(r.Context())
	var waiting []passageRow
	if err == nil {
		waiting, err = s.waitingPassages(r.Context())
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, status, "approvals", &Page{Title: "Approvals", Nav: "approvals", Data: &approvalsData{Rows: rows, Passages: waiting}, Error: errMsg})
}

// errOwnFullZit: a FullZit that also says who the administrators are could
// otherwise answer its own question.
var errOwnFullZit = uiErr("You signed in through the FullZit that asks for this. Another administrator, who does not sign in through it, has to decide.")

// ownFullZit reports whether the user signs in through the FullZit whose
// token (id) made a request.
func (s *Server) ownFullZit(ctx context.Context, u *store.User, id int64) bool {
	if u.Source != "sso" {
		return false
	}
	t, err := s.store.APITokenByID(ctx, id)
	if err != nil || t.ConnectionID == nil {
		return false // without its token the request does not run anyway
	}
	c, err := s.store.ConnectionByID(ctx, *t.ConnectionID)
	return err != nil || s.ssoIs(ctx, c.Origin)
}

func (s *Server) handleApproval(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, ok := pathID(r, "tid")
	t, err := s.store.Task(r.Context(), id)
	if ok && s.dbFailed(w, r, err) {
		return
	}
	if !ok || err != nil || t.Status != store.StatusPending {
		s.redirect(w, r, "/approvals", "This request does not wait any more.")
		return
	}
	d, err := s.store.Device(r.Context(), t.DeviceID)
	if s.dbFailed(w, r, err) {
		return
	}
	if err != nil {
		s.redirect(w, r, "/approvals", "This request does not wait any more.")
		return
	}
	title := taskText("en", t.Title, t.TitleArgs)
	if r.FormValue("answer") != "approve" {
		done, err := s.store.RefuseTask(r.Context(), t.ID, u.Username)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		if done {
			s.audit(r, "approval.refuse", deviceTarget(d), "refused %s on %q (task #%d, asked by %s)", title, d.Hostname, t.ID, t.CreatedBy)
		} else {
			s.redirect(w, r, "/approvals", "This request does not wait any more.")
			return
		}
		s.redirect(w, r, "/approvals", "The request was refused.")
		return
	}
	if t.TokenID != nil && s.ownFullZit(r.Context(), u, *t.TokenID) {
		s.showApprovals(w, r, http.StatusBadRequest, s.errText(r, errOwnFullZit))
		return
	}
	wrong := errWrongCode
	if !u.TOTPEnabled {
		wrong = errWrongPassword
	}
	if !s.stepUp(w, r, "approval", wrong, func() (stepResult, error) {
		return s.checkOwnFactor(r, u, r.FormValue("confirm"))
	}, func(err error) { s.showApprovals(w, r, http.StatusBadRequest, s.errText(r, err)) }) {
		return
	}
	done, err := s.store.ApproveTask(r.Context(), t.ID, u.Username, taskLifetime)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !done {
		s.redirect(w, r, "/approvals", "This request does not wait any more.")
		return
	}
	detail := ""
	if t.Kind == "script" {
		var a scriptTask
		if json.Unmarshal(t.Args, &a) == nil {
			detail = "\n--- script ---\n" + clip(a.Script, auditScript)
		}
	}
	if t.Kind == "ad.user.create" {
		var a adTask
		if json.Unmarshal(t.Args, &a) == nil {
			detail = ": " + a.text()
		}
	}
	s.audit(r, "approval.allow", deviceTarget(d), "approved %s on %q (task #%d, asked by %s)%s", title, d.Hostname, t.ID, t.CreatedBy, detail)
	go s.dispatchTasks(context.Background(), []int64{d.ID}) // #nosec G118 -- the task outlives this request
	s.redirect(w, r, "/approvals", "Approved. It runs as soon as the computer is online.")
}

// cleanNote is the note of an API client about a task: one line of
// printable text.
func cleanNote(s string) string {
	s = oneLine(strings.ToValidUTF8(s, ""), 100000)
	if r := []rune(s); len(r) > 300 {
		s = string(r[:300])
	}
	return s
}
