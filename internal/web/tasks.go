package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Device activity: every action of the console on an agent is a task. A
// task waits until its device is online (up to taskLifetime), the tasks of a
// device run one after the other, a running task can be cancelled (the
// agent stops what it runs for it), and finished tasks stay as history.
// Job runs (library scripts and packages on many devices) show up as tasks
// of their devices too. Titles and results are translation keys with
// arguments, so the activity reads in each user's language.

const (
	taskLifetime = 24 * time.Hour
	// taskWait is how long a page waits for a new task before it shows the
	// device's activity instead (quick tasks show their result at once).
	taskWait = 20 * time.Second
)

var errTaskCancelled = errors.New("cancelled")

type taskRunner struct {
	mu      sync.Mutex
	running map[int64]context.CancelCauseFunc
}

func (t *taskRunner) add(id int64, cancel context.CancelCauseFunc) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.running == nil {
		t.running = map[int64]context.CancelCauseFunc{}
	}
	t.running[id] = cancel
}

func (t *taskRunner) remove(id int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	delete(t.running, id)
}

// ids are the tasks that run now.
func (t *taskRunner) ids() []int64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]int64, 0, len(t.running))
	for id := range t.running {
		out = append(out, id)
	}
	return out
}

func (t *taskRunner) cancel(id int64) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c := t.running[id]; c != nil {
		c(errTaskCancelled)
		return true
	}
	return false
}

// taskOutcome is how a task ended: a translation key and its arguments.
type taskOutcome struct {
	OK     bool
	Result string
	Args   []string
	Link   string // where the details are
}

func outcome(ok bool, link, result string, args ...any) taskOutcome {
	o := taskOutcome{OK: ok, Result: result, Link: link}
	for _, a := range args {
		o.Args = append(o.Args, fmt.Sprint(a))
	}
	return o
}

// taskKind runs one kind of task on a connected device.
type taskKind func(s *Server, ctx context.Context, d *store.Device, t *store.DeviceTask) (taskOutcome, error)

var taskKinds = map[string]taskKind{}

// queueTask adds a task for a device and starts it if the device is online.
// title is a translation key, titleArgs fill its %s.
func (s *Server) queueTask(ctx context.Context, d *store.Device, by, kind, title string, titleArgs []string, args any) (*store.DeviceTask, error) {
	return s.queueTaskWith(ctx, d, by, kind, title, titleArgs, args, "", false, time.Time{})
}

// queueTaskUntil is queueTask for work that must not start after until
// (zero: the usual time) and is queued only when the conditions are met
// (store.ErrAlready).
func (s *Server) queueTaskUntil(ctx context.Context, d *store.Device, by, kind, title string, titleArgs []string, args any, until time.Time, once ...store.Once) (*store.DeviceTask, error) {
	return s.queueTaskWith(ctx, d, by, kind, title, titleArgs, args, "", false, until, once...)
}

// queueTaskWith is queueTask with the note of an API client; wait: the task
// waits for an administrator first (approvals.go).
func (s *Server) queueTaskWith(ctx context.Context, d *store.Device, by, kind, title string, titleArgs []string, args any, note string, wait bool, until time.Time, once ...store.Once) (*store.DeviceTask, error) {
	if taskKinds[kind] == nil {
		return nil, fmt.Errorf("unknown task %q", kind)
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return nil, err
	}
	t := &store.DeviceTask{DeviceID: d.ID, Kind: kind, Title: title, TitleArgs: titleArgs, Args: raw, CreatedBy: by, ExpiresAt: s.now().Add(taskLifetime), TokenID: apiTokenID(ctx), PolicyID: policyFrom(ctx), Note: note}
	if !until.IsZero() && until.Before(t.ExpiresAt) {
		t.ExpiresAt = until
	}
	if wait {
		t.Status, t.ExpiresAt = store.StatusPending, s.now().Add(approvalLife)
	}
	if err := s.store.AddTask(ctx, t, once...); err != nil {
		return nil, err
	}
	if wait {
		go s.noteApproval(ctx, d, t) // #nosec G118 -- outlives the request; own timeout
		return t, nil
	}
	go s.dispatchTasks(context.Background(), []int64{d.ID}) // #nosec G118 -- the task outlives the request that queued it
	return t, nil
}

// DispatchTasks starts the next queued task of each connected device that
// runs none. It is called when a task is queued, when an agent connects,
// when a task ends and every minute.
func (s *Server) DispatchTasks(ctx context.Context) {
	if err := s.store.ExpireTasks(ctx, false); err != nil {
		s.log.Warn("tasks: cannot expire", "err", err)
	}
	// A task that counts as running although nothing runs it (its result
	// could not be stored) would hold up its device until the next restart.
	if n, err := s.store.CloseLostTasks(ctx, s.tasks.ids(), s.now().Add(-lostAfter), "the result could not be stored"); err != nil {
		s.log.Warn("tasks: cannot close lost ones", "err", err)
	} else if n > 0 {
		s.log.Warn("tasks: closed tasks whose result could not be stored", "tasks", n)
	}
	if err := s.store.PurgeADPasswords(ctx); err != nil {
		s.log.Warn("cannot delete old first passwords", "err", err)
	}
	s.dispatchTasks(ctx, s.hub.connectedIDs())
}

// dispatchTasks starts the next queued task of the given devices.
func (s *Server) dispatchTasks(ctx context.Context, ids []int64) {
	ids = s.onlyConnected(ids)
	if len(ids) == 0 {
		return
	}
	list, err := s.store.ClaimTasks(ctx, ids)
	if err != nil {
		s.log.Warn("tasks: cannot claim", "err", err)
		return
	}
	for i := range list {
		go s.runTask(&list[i]) // #nosec G118 -- a task outlives the call that started it; own timeout
	}
}

// lostAfter: a task that was claimed longer ago has its runner, or none.
const lostAfter = 2 * time.Minute

// againAfter are the pauses between tries to store a result (a variable for
// tests).
var againAfter = []time.Duration{time.Second, 5 * time.Second, 15 * time.Second, 40 * time.Second}

// again runs fn until it succeeds or the tries are used up.
func again(fn func() error) error {
	err := fn()
	for _, d := range againAfter {
		if err == nil {
			break
		}
		time.Sleep(d)
		err = fn()
	}
	return err
}

// finishTask stores the outcome of a task; a short failure of the database
// must not lose it.
func (s *Server) finishTask(id int64, status, result string, args []string, link string) {
	if err := again(func() error {
		return s.store.FinishTask(context.Background(), id, status, result, args, link)
	}); err != nil {
		s.log.Warn("tasks: cannot store a result", "task", id, "err", err)
	}
}

func (s *Server) runTask(t *store.DeviceTask) {
	ctx, cancel := context.WithCancelCause(context.Background())
	defer cancel(nil)
	s.tasks.add(t.ID, cancel)
	defer s.tasks.remove(t.ID)
	out, err := s.taskBody(ctx, t)
	if errors.Is(err, errHold) {
		if err := s.store.HoldTask(context.Background(), t.ID, approvalLife); err != nil {
			s.log.Warn("tasks: cannot hold a task", "task", t.ID, "err", err)
		} else if d, err := s.store.Device(context.Background(), t.DeviceID); err == nil {
			s.noteApproval(context.Background(), d, t)
		}
		s.dispatchTasks(context.Background(), []int64{t.DeviceID})
		return
	}
	if errors.Is(err, errNotNow) {
		if err := s.store.ReleaseTask(context.Background(), t.ID, errNotNow.Error()); err != nil {
			s.log.Warn("tasks: cannot give a task back", "task", t.ID, "err", err)
		}
		s.dispatchTasks(context.Background(), []int64{t.DeviceID})
		return
	}
	status := "done"
	switch {
	case errors.Is(context.Cause(ctx), errTaskCancelled):
		status, out.Result, out.Args = "cancelled", "stopped from the console", nil
	case errors.Is(err, errCreatorGone), errors.Is(err, errTokenGone), errors.Is(err, errPolicyGone):
		status, out.Result, out.Args = "expired", err.Error(), nil
	case err != nil:
		status, out.Result, out.Args = "failed", clip(err.Error(), 2000), nil
	case !out.OK:
		status = "failed"
	}
	s.finishTask(t.ID, status, out.Result, out.Args, out.Link)
	s.dispatchTasks(context.Background(), []int64{t.DeviceID}) // the device's next task
}

func (s *Server) taskBody(ctx context.Context, t *store.DeviceTask) (taskOutcome, error) {
	d, err := s.store.Device(ctx, t.DeviceID)
	if err != nil {
		return taskOutcome{}, err
	}
	if ok, err := s.creatorMayRun(ctx, t.CreatedBy, d); err != nil {
		return taskOutcome{}, err
	} else if !ok {
		return taskOutcome{}, errCreatorGone
	}
	if ok, err := s.policyStill(ctx, t, d.ID); err != nil {
		return taskOutcome{}, err
	} else if !ok {
		return taskOutcome{}, errPolicyGone
	}
	if ok, err := s.workTokenStill(ctx, t.TokenID); err != nil {
		return taskOutcome{}, err
	} else if !ok {
		s.taskAudit(ctx, t, d, "task.refused", "%s on %q not run: the API token was deleted", taskText("en", t.Title, t.TitleArgs), d.Hostname)
		return taskOutcome{}, errTokenGone
	}
	if t.TokenID != nil && t.ApprovedBy == "" && needsApproval(d, t.Kind, t.Args) {
		s.taskAudit(ctx, t, d, "approval.ask", "%s on %q (task #%d) waits for an administrator", taskText("en", t.Title, t.TitleArgs), d.Hostname, t.ID)
		return taskOutcome{}, errHold
	}
	return taskKinds[t.Kind](s, ctx, d, t)
}

// errNotNow gives a policy's restart back: it is decided again when the
// installation is done.
var errNotNow = uiErr("Not restarted: the computer was installing updates.")

// errCreatorGone ends queued work whose creator may no longer do it.
var errCreatorGone = uiErr("Not run: the user who started it can no longer manage this device.")

// errPolicyGone ends queued work of a policy that no longer applies to the
// device (it was moved, or the policy was changed or removed).
var errScheduleGone = uiErr("Not run: the schedule no longer covers this device.")

var errPolicyGone = uiErr("Not run: the policy that asked for it no longer applies to this device.")

// policyStill reports whether the policy that queued a task still asks for
// it. Tasks of people always may run.
func (s *Server) policyStill(ctx context.Context, t *store.DeviceTask, id int64) (bool, error) {
	name, ok := policyName(t.CreatedBy)
	if !ok && t.PolicyID == nil {
		return true, nil
	}
	pr, err := s.cachedPolicies(ctx)
	if err != nil {
		return false, err
	}
	var l *policyLevel
	asks := false
	switch t.Kind {
	case "apps.update":
		var a *AppUpdatePolicy
		a, l = pr.appUpdates(id)
		asks = a != nil && (a.Winget || a.Choco)
	case "power":
		var u PatchPolicy
		u, l = pr.updates(id, defaultPatchPolicy())
		asks = u.restartMode() == RestartDeadline || u.restartMode() == RestartAuto && u.InWindow // (lateRestart)
	case "patch.install":
		var u PatchPolicy
		u, l = pr.updates(id, defaultPatchPolicy())
		asks = u.Mode != PatchAutoOff
	case "bitlocker.enable":
		var b *BitLockerPolicy
		b, l = pr.bitlocker(id)
		asks = b != nil && b.Require
	case "winget", "choco":
		var a struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(t.Args, &a)
		var sw *SoftwarePolicy
		sw, l = pr.software(id)
		asks = sw != nil && slices.ContainsFunc(sw.Required, func(r RequiredApp) bool { return r.Source == t.Kind && r.ID == a.ID })
	case "blocked.remove":
		var a blockedTask
		_ = json.Unmarshal(t.Args, &a)
		var sw *SoftwarePolicy
		sw, l = pr.software(id)
		asks = sw != nil && slices.ContainsFunc(sw.Blocked, func(b BlockedApp) bool { return b.Remove && b.Match == a.Match })
	default:
		return true, nil
	}
	return asks && samePolicy(l, t.PolicyID, name), nil
}

// samePolicy reports whether a level comes from the policy that queued the
// work: by its ID, or by the name when it was queued before 0.30 (names are
// unique per customer only).
func samePolicy(l *policyLevel, id *int64, name string) bool {
	if l == nil {
		return false
	}
	if id != nil {
		return l.Policy.ID == *id
	}
	return l.Policy.Name == name
}

type policyKey struct{}

// withPolicy marks the work queued with ctx as work of a policy.
func withPolicy(ctx context.Context, p *store.Policy) context.Context {
	return context.WithValue(ctx, policyKey{}, p.ID)
}

// policyFrom is the policy of withPolicy (nil: none).
func policyFrom(ctx context.Context) *int64 {
	if id, ok := ctx.Value(policyKey{}).(int64); ok {
		return &id
	}
	return nil
}

// scheduleStill reports whether the schedule of a waiting run is on and
// still covers the device (it may have been moved or lost its tag since).
func (s *Server) scheduleStill(ctx context.Context, jr store.JobRun) (bool, error) {
	return s.store.ScheduleCovers(ctx, *jr.ScheduleID, jr.DeviceID)
}

// policyJobStill is policyStill for a job of a policy: a script of its
// automations or the installation of a required program from the library.
func (s *Server) policyJobStill(ctx context.Context, jr store.JobRun) (bool, error) {
	name, ok := policyName(jr.CreatedBy)
	if !ok && jr.PolicyID == nil {
		return true, nil
	}
	pr, err := s.cachedPolicies(ctx)
	if err != nil {
		return false, err
	}
	var l *policyLevel
	asks := false
	if jr.Shell == "package" {
		var sw *SoftwarePolicy
		sw, l = pr.software(jr.DeviceID)
		if sw != nil {
			if asks, err = s.requiresPackage(ctx, sw, jr.Body); err != nil {
				return false, err
			}
		}
	} else {
		var au *AutomationPolicy
		au, l = pr.automations(jr.DeviceID)
		asks = au != nil && jr.ScriptID != nil && slices.ContainsFunc(au.Runs, func(a Automation) bool { return a.ScriptID == *jr.ScriptID })
	}
	return asks && samePolicy(l, jr.PolicyID, name), nil
}

// requiresPackage reports whether a policy still requires the library
// package of a job.
func (s *Server) requiresPackage(ctx context.Context, sw *SoftwarePolicy, body string) (bool, error) {
	var p proto.PackageInstall
	if json.Unmarshal([]byte(body), &p) != nil {
		return false, nil
	}
	for _, a := range sw.Required {
		id, err := strconv.ParseInt(a.ID, 10, 64)
		if a.Source != "library" || err != nil {
			continue
		}
		x, err := s.store.SoftwarePackage(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			continue
		}
		if err != nil {
			return false, err
		}
		if x.SHA256 == p.SHA256 {
			return true, nil
		}
	}
	return false, nil
}

// errTokenGone ends queued work of an API token that was deleted since.
var errTokenGone = uiErr(store.TokenGoneText)

// apiTokenID is the API token of the request (nil: none, a console page).
func apiTokenID(ctx context.Context) *int64 {
	if t := apiTokenFrom(ctx); t != nil {
		id := t.ID
		return &id
	}
	return nil
}

// workTokenStill reports whether work queued by an API token may still run:
// deleting a token (it leaked) also stops what it queued for devices that
// were offline. An expired token's work still runs.
func (s *Server) workTokenStill(ctx context.Context, id *int64) (bool, error) {
	if id == nil {
		return true, nil
	}
	return s.store.TokenExists(ctx, *id)
}

// policyName is the policy in the creator of work ("policy <name>"). An
// older account may be called "policy" too: its API work is
// `policy (API token "name")`.
func policyName(by string) (string, bool) {
	n, ok := strings.CutPrefix(by, "policy ")
	if !ok || strings.HasPrefix(n, `(API token "`) {
		return "", false
	}
	return n, true
}

// creatorMayRun reports whether the user who queued work for device d may
// still have it run: not when the account is gone, disabled or read-only,
// or no longer sees the device's customer. Work of the server itself
// (automatic updates, policies) always may.
func (s *Server) creatorMayRun(ctx context.Context, by string, d *store.Device) (bool, error) {
	if _, ok := policyName(by); ok || by == "system" {
		return true, nil
	}
	// Through the API: `alice (API token "name")` (usernames have no spaces).
	name, _, _ := strings.Cut(by, " (API token ")
	u, err := s.store.UserByName(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	// A directory account whose sign-in method is switched off counts as
	// gone, like its sessions and tokens.
	return !u.Disabled && u.CanWrite() && u.SeesCustomer(d.CustomerID) && !s.signInOff(ctx, u), nil
}

// awaitTask waits a little for a task to end and returns its state.
func (s *Server) awaitTask(ctx context.Context, id int64, max time.Duration) *store.DeviceTask {
	deadline := time.Now().Add(max)
	for {
		t, err := s.store.Task(ctx, id)
		if err != nil || !t.Active() || time.Now().After(deadline) || ctx.Err() != nil {
			return t
		}
		time.Sleep(150 * time.Millisecond)
	}
}

func taskText(lang, key string, args []string) string {
	a := make([]any, len(args))
	for i, x := range args {
		a[i] = x
	}
	return translate(lang, key, a...)
}

// startTask queues a task from a page and answers: with the task's own page
// when it ended quickly, otherwise with the device's activity.
func (s *Server) startTask(w http.ResponseWriter, r *http.Request, d *store.Device, kind, title string, titleArgs []string, args any) {
	t, err := s.queueTask(r.Context(), d, s.issuer(r), kind, title, titleArgs, args)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	activity := s.deviceURL(d, "/activity")
	wait := taskWait
	if s.TaskWait > 0 {
		wait = s.TaskWait
	}
	t = s.awaitTask(r.Context(), t.ID, wait)
	lang := s.lang(r, userFrom(r))
	if t == nil {
		s.redirect(w, r, activity, "")
		return
	}
	name := taskText(lang, t.Title, t.TitleArgs)
	result := name + ": " + taskText(lang, t.Result, t.ResultArgs)
	switch {
	case t.Status == "queued" && !s.Connected(d.ID):
		s.redirect(w, r, activity, translate(lang, "%s is offline; the task waits until it connects (up to 24 hours).", d.Hostname))
	case t.Active():
		s.redirect(w, r, activity, translate(lang, "%s is still running; this page shows when it is done.", name))
	case t.Link != "":
		s.redirect(w, r, t.Link, result)
	default:
		s.redirect(w, r, activity, result)
	}
}

// ---- the activity page

type activityData struct {
	D       *store.Device
	Tasks   []store.DeviceTask
	Jobs    []store.PendingJobRun
	Running int
	Queued  int
}

// tasksFor leaves out what the device did for a former customer (work that
// still waits stays: it can be cancelled), and makes the tasks on domain
// accounts neutral for read-only users.
func tasksFor(list []store.DeviceTask, d *store.Device, u *store.User) []store.DeviceTask {
	list = slices.DeleteFunc(list, func(t store.DeviceTask) bool { return !t.Active() && d.HiddenFrom(u, t.CreatedAt) })
	if !u.CanWrite() {
		for i := range list {
			neutralTask(&list[i])
		}
	}
	return list
}

func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request) {
	d := s.deviceFor(w, r)
	if d == nil {
		return
	}
	tasks, err := s.store.DeviceTasks(r.Context(), d.ID, 50)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	tasks = tasksFor(tasks, d, userFrom(r))
	jobs, err := s.store.PendingJobRuns(r.Context(), d.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	ad := &activityData{D: d, Tasks: tasks, Jobs: jobs, Queued: len(jobs)}
	for _, t := range tasks {
		switch t.Status {
		case "running":
			ad.Running++
		case "queued", store.StatusPending:
			ad.Queued++
		}
	}
	s.render(w, r, http.StatusOK, "activity", &Page{Title: d.Hostname, Nav: "devices", Data: ad})
}

func (s *Server) handleTaskCancel(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	back := s.deviceURL(d, "/activity")
	id, ok := pathID(r, "tid")
	t, err := s.store.Task(r.Context(), id)
	if ok && s.dbFailed(w, r, err) {
		return
	}
	if !ok || err != nil || t.DeviceID != d.ID {
		s.redirect(w, r, back, "Unknown action.")
		return
	}
	lang := s.lang(r, userFrom(r))
	name := taskText(lang, t.Title, t.TitleArgs)
	if done, err := s.store.CancelQueuedTask(r.Context(), t.ID, s.issuer(r)); err != nil {
		s.serverError(w, r, err)
		return
	} else if done {
		s.audit(r, "task.cancel", deviceTarget(d), "cancelled waiting task #%d (%s) on %q", t.ID, taskText("en", t.Title, t.TitleArgs), d.Hostname)
		s.redirect(w, r, back, translate(lang, "%s was cancelled.", name))
		return
	}
	if !s.tasks.cancel(t.ID) {
		s.redirect(w, r, back, translate(lang, "%s has already ended.", name))
		return
	}
	s.audit(r, "task.cancel", deviceTarget(d), "stopped running task #%d (%s) on %q", t.ID, taskText("en", t.Title, t.TitleArgs), d.Hostname)
	s.redirect(w, r, back, translate(lang, "%s is being stopped.", name))
}

func (s *Server) handleJobRunCancel(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	back := s.deviceURL(d, "/activity")
	jid, ok := pathID(r, "jid")
	if !ok {
		s.redirect(w, r, back, "Unknown action.")
		return
	}
	done, err := s.store.CancelJobRun(r.Context(), jid, d.ID)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if !done {
		s.redirect(w, r, back, "The job has already started or ended on this device.")
		return
	}
	s.audit(r, "task.cancel", deviceTarget(d), "cancelled job #%d on %q", jid, d.Hostname)
	s.redirect(w, r, back, "Cancelled.")
}

// ---- kinds of tasks

func init() {
	taskKinds["script"] = taskScript
	taskKinds["winget"] = taskWinget
	taskKinds["choco"] = taskChoco
	taskKinds["uninstall"] = taskUninstall
	taskKinds["patch.scan"] = taskPatchScan
	taskKinds["patch.install"] = taskPatchInstall
	taskKinds["agent.update"] = taskAgentUpdate
	taskKinds["power"] = taskPower
}

func taskArgs(t *store.DeviceTask, v any) error {
	if err := json.Unmarshal(t.Args, v); err != nil {
		return errors.New("bad task")
	}
	return nil
}

func (s *Server) taskAudit(ctx context.Context, t *store.DeviceTask, d *store.Device, action, format string, args ...any) {
	_ = s.store.Audit(context.WithoutCancel(ctx), t.CreatedBy, "", action, deviceTarget(d), fmt.Sprintf(format, args...))
}

// scriptTask is a script typed on the device's Scripts tab.
type scriptTask struct {
	Shell   string `json:"shell"`
	Script  string `json:"script"`
	Timeout int    `json:"timeout"`
	// RunAs proto.RunAsUser: as the signed-in user (API only); User
	// optionally names which one.
	RunAs string `json:"run_as,omitempty"`
	User  string `json:"user,omitempty"`
	// TokenID is the API token that queued a RunAs task: it must still
	// exist, be valid and allow it when the task runs.
	TokenID int64 `json:"token_id,omitempty"`
}

// linkRun stores which script run a task made (for the API's run_id).
func (s *Server) linkRun(ctx context.Context, taskID, runID int64) {
	if err := s.store.SetTaskRun(context.WithoutCancel(ctx), taskID, runID); err != nil {
		s.log.Warn("tasks: cannot link the script run", "task", taskID, "run", runID, "err", err)
	}
}

func taskScript(s *Server, ctx context.Context, d *store.Device, t *store.DeviceTask) (taskOutcome, error) {
	var a scriptTask
	if err := taskArgs(t, &a); err != nil {
		return taskOutcome{}, err
	}
	cmd := proto.ScriptRun{Shell: a.Shell, Script: a.Script, Timeout: a.Timeout}
	if a.RunAs != "" {
		// The setting may have been switched off while the task waited.
		if a.RunAs != proto.RunAsUser || !s.security(ctx).ScriptsAsUser {
			s.taskAudit(ctx, t, d, "script.run", "script as user %s on %q refused: scripts as the signed-in user are switched off", runAsWho(a.User), d.Hostname)
			return outcome(false, s.deviceURL(d, "/activity"), "Scripts as the signed-in user are switched off."), nil
		}
		if msg := s.runAsTokenStill(ctx, a.TokenID); msg != "" {
			s.taskAudit(ctx, t, d, "script.run", "script as user %s on %q refused: %s", runAsWho(a.User), d.Hostname, msg)
			return outcome(false, s.deviceURL(d, "/activity"), "The API token that started this script as the signed-in user was deleted, has expired or may no longer do it."), nil
		}
		cmd.RunAs, cmd.User = a.RunAs, a.User
	}
	run, as, err := s.runScriptCmd(ctx, d, t.CreatedBy, cmd, nil)
	if err != nil {
		return taskOutcome{}, err
	}
	s.linkRun(ctx, t.ID, run.ID)
	if a.RunAs != "" {
		who := runAsWho(a.User)
		if as != "" {
			who = as
		}
		s.taskAudit(ctx, t, d, "script.run", "script as user %s: %s", who, scriptAudit(d, run))
	} else {
		s.taskAudit(ctx, t, d, "script.run", "%s", scriptAudit(d, run))
	}
	link := s.deviceURL(d, "/scripts/"+strconv.FormatInt(run.ID, 10))
	switch {
	case run.Error != "":
		return outcome(false, link, run.Error), nil
	case run.TimedOut:
		return outcome(false, link, "time limit reached"), nil
	}
	return outcome(*run.ExitCode == 0, link, "exit code %s", *run.ExitCode), nil
}

// wingetTask installs, updates or uninstalls with winget.
type wingetTask struct {
	proto.Winget
	Back string `json:"back"`
}

func taskWinget(s *Server, ctx context.Context, d *store.Device, t *store.DeviceTask) (taskOutcome, error) {
	var a wingetTask
	if err := taskArgs(t, &a); err != nil {
		return taskOutcome{}, err
	}
	var res proto.WingetResult
	err := s.call(ctx, d.ID, t.CreatedBy, proto.KindWinget, a.Winget, &res, 27*time.Minute)
	what := a.ID
	if a.ID == proto.WingetAll {
		what = "all packages"
	}
	if err != nil {
		s.taskAudit(ctx, t, d, "software."+a.Action, "winget %s %s on %q failed: %v", a.Action, what, d.Hostname, err)
		return taskOutcome{}, err
	}
	code := fmt.Sprintf("0x%X", uint32(res.ExitCode)) // #nosec G115 -- exit codes are 32-bit
	s.taskAudit(ctx, t, d, "software."+a.Action, "winget %s %s on %q: exit code %s\n%s", a.Action, what, d.Hostname, code, clip(res.Output, auditOutput))
	if res.ExitCode != 0 {
		return outcome(false, a.Back, "winget ended with code %s; the audit log has its output.", code), nil
	}
	s.requestInventory(ctx, d.ID) // the installed programs changed
	return outcome(true, a.Back, "done"), nil
}

// chocoTask installs or updates with Chocolatey.
type chocoTask struct {
	proto.Choco
	Back string `json:"back"`
}

func taskChoco(s *Server, ctx context.Context, d *store.Device, t *store.DeviceTask) (taskOutcome, error) {
	var a chocoTask
	if err := taskArgs(t, &a); err != nil {
		return taskOutcome{}, err
	}
	if !s.softwareSettings(ctx).Chocolatey {
		return taskOutcome{}, uiErr("Chocolatey is off.")
	}
	var res proto.WingetResult
	err := s.call(ctx, d.ID, t.CreatedBy, proto.KindChoco, a.Choco, &res, 27*time.Minute)
	what := a.ID
	if a.ID == proto.WingetAll {
		what = "all packages"
	}
	if err != nil {
		s.taskAudit(ctx, t, d, "software."+a.Action, "choco %s %s on %q failed: %v", a.Action, what, d.Hostname, err)
		return taskOutcome{}, err
	}
	s.taskAudit(ctx, t, d, "software."+a.Action, "choco %s %s on %q: exit code %d\n%s", a.Action, what, d.Hostname, res.ExitCode, clip(res.Output, auditOutput))
	if res.ExitCode != 0 {
		return outcome(false, a.Back, "Chocolatey ended with code %s; the audit log has its output.", res.ExitCode), nil
	}
	s.requestInventory(ctx, d.ID)
	return outcome(true, a.Back, "done"), nil
}

// uninstallTask removes an installed program silently.
type uninstallTask struct {
	Key  string `json:"key"`
	Name string `json:"name"`
	Back string `json:"back"`
}

func taskUninstall(s *Server, ctx context.Context, d *store.Device, t *store.DeviceTask) (taskOutcome, error) {
	var a uninstallTask
	if err := taskArgs(t, &a); err != nil {
		return taskOutcome{}, err
	}
	var res proto.UninstallResult
	err := s.call(ctx, d.ID, t.CreatedBy, proto.KindUninstall, proto.Uninstall{Key: a.Key}, &res, 27*time.Minute)
	if err != nil {
		s.taskAudit(ctx, t, d, "software.uninstall", "uninstall %s (%s) on %q failed: %v", clip(a.Name, 200), a.Key, d.Hostname, err)
		return taskOutcome{}, err
	}
	s.taskAudit(ctx, t, d, "software.uninstall", "uninstalled %s (%s, %s) on %q: exit code %d", res.Name, a.Key, res.Method, d.Hostname, res.ExitCode)
	s.requestInventory(ctx, d.ID)
	return outcome(true, a.Back, "done"), nil
}

// patchWait waits until the device's update report shows the end of a scan
// or an installation.
func (s *Server) patchWait(ctx context.Context, d *store.Device, ended func(r *proto.PatchReport) bool, limit time.Duration) (*proto.PatchReport, error) {
	deadline := time.Now().Add(limit)
	for {
		rep, _, err := s.store.PatchReport(ctx, d.ID)
		if err == nil && rep != nil && ended(rep) {
			return rep, nil
		}
		if time.Now().After(deadline) {
			return nil, errors.New("the device did not report the end in time")
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// patchTag names a request to the agent, so that its report can be matched
// whatever the clock of the computer says ("" for an agent that does not
// return it).
func patchTag(d *store.Device, t *store.DeviceTask) string {
	if tooOldFor(d, proto.PatchTagVersion) {
		return ""
	}
	return "task-" + strconv.FormatInt(t.ID, 10) + "-" + auth.RandomToken(6)
}

func taskPatchScan(s *Server, ctx context.Context, d *store.Device, t *store.DeviceTask) (taskOutcome, error) {
	before := time.Time{}
	if rep, _, err := s.store.PatchReport(ctx, d.ID); err == nil && rep != nil {
		before = rep.ScannedAt
	}
	tag := patchTag(d, t)
	if err := s.call(ctx, d.ID, t.CreatedBy, proto.KindPatchScan, proto.PatchScan{Tag: tag}, nil, actionTimeout); err != nil {
		return taskOutcome{}, err
	}
	s.taskAudit(ctx, t, d, "patch.scan", "search for Windows updates on %q", d.Hostname)
	link := s.deviceURL(d, "/updates")
	rep, err := s.patchWait(ctx, d, func(r *proto.PatchReport) bool {
		if tag != "" {
			return r.State == proto.PatchIdle && r.ScanTag == tag
		}
		return r.State == proto.PatchIdle && (r.ScannedAt.After(before) || r.ScanError != "")
	}, 35*time.Minute)
	if errors.Is(context.Cause(ctx), errTaskCancelled) {
		s.cancelPatchJob(d)
	}
	if err != nil {
		return taskOutcome{Link: link}, err
	}
	if rep.ScanError != "" && (rep.ScannedAt.Equal(before) || tag == "" && rep.ScannedAt.Before(before)) {
		return outcome(false, link, rep.ScanError), nil
	}
	return outcome(true, link, "%s updates missing", len(rep.Updates)), nil
}

// patchInstallTask installs Windows updates (the agent installs in the
// background and reports the end with its update state).
type patchInstallTask struct {
	proto.PatchInstall
	Titles []string `json:"titles"`
}

func taskPatchInstall(s *Server, ctx context.Context, d *store.Device, t *store.DeviceTask) (taskOutcome, error) {
	var a patchInstallTask
	if err := taskArgs(t, &a); err != nil {
		return taskOutcome{}, err
	}
	var before time.Time
	if rep, _, err := s.store.PatchReport(ctx, d.ID); err == nil && rep != nil && rep.Install != nil {
		before = rep.Install.Started
	}
	a.Tag = patchTag(d, t)
	if tooOldFor(d, "0.31.0") {
		a.RebootBefore = nil // older agents refuse what they do not know
	}
	if err := s.call(ctx, d.ID, t.CreatedBy, proto.KindPatchInstall, a.PatchInstall, nil, actionTimeout); err != nil {
		return taskOutcome{}, err
	}
	link := s.deviceURL(d, "/updates")
	s.taskAudit(ctx, t, d, "patch.install", "install %d Windows updates on %q (restart if needed: %v): %s", len(a.IDs), d.Hostname, a.Reboot, strings.Join(a.Titles, "; "))
	rep, err := s.patchWait(ctx, d, func(r *proto.PatchReport) bool {
		if a.Tag != "" {
			return r.Install != nil && r.Install.Tag == a.Tag && !r.Install.Finished.IsZero()
		}
		return r.Install != nil && r.Install.Started.After(before) && !r.Install.Finished.IsZero()
	}, 4*time.Hour+10*time.Minute)
	if errors.Is(context.Cause(ctx), errTaskCancelled) {
		s.cancelPatchJob(d)
		return taskOutcome{Link: link}, nil
	}
	if err != nil {
		return taskOutcome{Link: link}, err
	}
	run := rep.Install
	if run.Error != "" {
		return outcome(false, link, run.Error), nil
	}
	if len(run.Results) == 0 {
		return outcome(true, link, "nothing to install (already installed or no longer offered)"), nil
	}
	ok, failed := 0, 0
	for _, x := range run.Results {
		if x.Result == 2 || x.Result == 3 {
			ok++
		} else {
			failed++
		}
	}
	if run.RebootRequired {
		return outcome(failed == 0, link, "%s installed, %s failed; a restart completes the installation", ok, failed), nil
	}
	return outcome(failed == 0, link, "%s installed, %s failed", ok, failed), nil
}

// cancelPatchJob asks the agent to stop its Windows Update scan or
// installation.
func (s *Server) cancelPatchJob(d *store.Device) {
	ctx, cancel := context.WithTimeout(context.Background(), actionTimeout)
	defer cancel()
	if err := s.call(ctx, d.ID, "system", proto.KindPatchCancel, nil, nil, actionTimeout); err != nil {
		s.log.Warn("cannot stop the Windows Update job", "device", d.ID, "err", err)
	}
}

func taskAgentUpdate(s *Server, ctx context.Context, d *store.Device, t *store.DeviceTask) (taskOutcome, error) {
	pkg := s.packageFor(s.devicePlatform(ctx, d))
	if pkg == nil {
		return taskOutcome{}, errors.New("there is no agent installer with a known version for this device on the server")
	}
	if err := s.updateDevice(ctx, d, t.CreatedBy); err != nil {
		s.taskAudit(ctx, t, d, "agent.update", "update of %q failed: %v", d.Hostname, err)
		return taskOutcome{}, err
	}
	s.taskAudit(ctx, t, d, "agent.update", "update of %q from %s to %s started", d.Hostname, d.AgentVersion, pkg.Version)
	// Done when the agent reconnects with the new version.
	deadline := time.Now().Add(15 * time.Minute)
	for time.Now().Before(deadline) {
		// The old agent is back and says why.
		if u, err := s.store.UpdateTry(ctx, d.ID); err == nil && u != nil && u.Reason != "" && s.Connected(d.ID) {
			s.taskAudit(ctx, t, d, "agent.update", "update of %q to %s undone: %s %s", d.Hostname, u.Version, u.Reason, u.Detail)
			if u.Reason == proto.UpdateBlocked {
				return outcome(false, s.deviceURL(d, ""), "Windows blocked the new agent (Smart App Control or an application control policy); version %s runs again", d.AgentVersion), nil
			}
			if u.Detail == "" {
				return outcome(false, s.deviceURL(d, ""), "the update was undone; version %s runs again", d.AgentVersion), nil
			}
			return outcome(false, s.deviceURL(d, ""), "the update was undone; version %s runs again: %s", d.AgentVersion, u.Detail), nil
		}
		if x, err := s.store.Device(ctx, d.ID); err == nil && x.AgentVersion == pkg.Version && s.Connected(d.ID) {
			return outcome(true, s.deviceURL(d, ""), "agent %s is running", pkg.Version), nil
		}
		select {
		case <-ctx.Done():
			return taskOutcome{}, ctx.Err()
		case <-time.After(3 * time.Second):
		}
	}
	return taskOutcome{}, errors.New("the agent did not come back with the new version in 15 minutes")
}

func taskPower(s *Server, ctx context.Context, d *store.Device, t *store.DeviceTask) (taskOutcome, error) {
	var a proto.Power
	if err := taskArgs(t, &a); err != nil {
		return taskOutcome{}, err
	}
	if _, ok := policyName(t.CreatedBy); a.Action == "restart" && (ok || t.PolicyID != nil) {
		// It may have waited for the device a day or longer.
		if d.BootTime != nil && d.BootTime.After(t.CreatedAt) {
			return outcome(true, "", "Not restarted: the computer has started since this restart was ordered."), nil
		}
		if s.installingUpdates(d.ID) {
			return taskOutcome{}, errNotNow
		}
	}
	if err := s.call(ctx, d.ID, t.CreatedBy, proto.KindPower, a, nil, actionTimeout); err != nil {
		s.taskAudit(ctx, t, d, "power."+a.Action, "%s of %q failed: %v", a.Action, d.Hostname, err)
		return taskOutcome{}, err
	}
	s.taskAudit(ctx, t, d, "power."+a.Action, "%s of %q (in %d s)", a.Action, d.Hostname, a.Delay)
	switch a.Action {
	case "restart":
		return outcome(true, "", "The computer restarts in %s seconds.", a.Delay), nil
	case "shutdown":
		return outcome(true, "", "The computer shuts down in %s seconds.", a.Delay), nil
	}
	return outcome(true, "", "The scheduled restart or shutdown was cancelled."), nil
}
