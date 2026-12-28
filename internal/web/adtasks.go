package web

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Active Directory accounts on a domain controller: find, create, disable,
// enable, unlock, new password, remove from groups, move. An administrator
// switches it on per domain controller. The agent refuses administrative,
// built-in and service accounts by itself, whoever asks. Through the API,
// a new account, disabling, a new password and code that runs on a domain controller wait
// for an administrator (approvals.go).

// adKinds are the task kinds and their action on the agent.
var adKinds = map[string]string{
	"ad.user.create":         proto.ADCreate,
	"ad.user.disable":        proto.ADDisable,
	"ad.user.enable":         proto.ADEnable,
	"ad.user.unlock":         proto.ADUnlock,
	"ad.user.reset_password": proto.ADReset,
	"ad.user.remove_groups":  proto.ADRemoveGroups,
	"ad.user.move_ou":        proto.ADMove,
}

var adTitles = map[string]string{
	"ad.user.create":         "Create the domain account %s",
	"ad.user.disable":        "Disable the domain account %s",
	"ad.user.enable":         "Enable the domain account %s",
	"ad.user.unlock":         "Unlock the domain account %s",
	"ad.user.reset_password": "New password for the domain account %s",
	"ad.user.remove_groups":  "Remove the domain account %s from its groups",
	"ad.user.move_ou":        "Move the domain account %s to another unit",
}

func init() {
	for k := range adKinds {
		taskKinds[k] = taskAD
	}
}

const (
	sealADPassword = "ad.password"
	// adPasswordLife is how long a first password waits to be shown.
	adPasswordLife = 24 * time.Hour
	adTimeout      = 2*time.Minute + 15*time.Second
	// adReadTimeout: a page or an API client waits for these.
	adReadTimeout = 45 * time.Second
	// adDisablesPerHour is how many accounts one API token may disable or take
	// out of their groups in an hour: more looks like an attack or a mistake.
	adDisablesPerHour = 20
	// adCreatesPerHour is how many new accounts all API tokens together may
	// ask for in an hour, per domain.
	adCreatesPerHour = 10
)

var (
	errADNotDC   = uiErr("This computer is not a domain controller.")
	errADOff     = uiErr("The Active Directory actions are switched off for this domain controller.")
	errADAgent   = uiErr("Update the agent to 0.28 or newer to manage domain accounts.")
	errADCopy    = uiErr("Update the agent to 0.32 or newer to copy groups or to give a new user more than 10 groups.")
	errADExists  = uiErr("an account with this user name or user principal name exists already")
	errADProtect = uiErr("This is an administrative, built-in or service account; RMMZit changes nothing on it.")
)

// isDC reports a domain controller. Agents before 0.28 do not say; then the
// services of a domain controller in the inventory (Kerberos and LDAP of
// lsass) count, so an old agent does not avoid the approval.
func isDC(d *store.Device) bool {
	if d.DomainController != nil {
		return *d.DomainController
	}
	if d.Inventory == nil || !d.IsWindows() {
		return false
	}
	has := func(port int) bool {
		return slices.ContainsFunc(d.Inventory.ListeningPorts, func(p proto.ListenPort) bool {
			return int(p.Port) == port && strings.HasPrefix(strings.ToLower(p.Process), "lsass")
		})
	}
	return has(88) && has(389)
}

// mayBeDC is isDC for the approval: a Windows Server whose agent says
// nothing about it (older than 0.26, or no inventory yet) counts too.
func mayBeDC(d *store.Device) bool {
	if isDC(d) {
		return true
	}
	return d.DomainController == nil && strings.Contains(d.OS, "Server") && d.IsWindows() && (d.Inventory == nil || d.Inventory.ListeningPorts == nil)
}

// adReady is why the Active Directory actions cannot be used on d, or nil.
func adReady(d *store.Device) error {
	switch {
	case !isDC(d):
		return errADNotDC
	case d.DomainController == nil || tooOldFor(d, proto.ADVersion):
		return errADAgent
	case !d.ADEnabled:
		return errADOff
	}
	return nil
}

// adCall asks the agent.
func (s *Server) adCall(ctx context.Context, d *store.Device, by string, q proto.ADRequest) (*proto.ADResult, error) {
	if err := q.Valid(); err != nil {
		return nil, err
	}
	timeout := adTimeout
	if q.Action == proto.ADFind || q.Action == proto.ADGet || q.Action == proto.ADOUs {
		timeout = adReadTimeout
	}
	var res proto.ADResult
	if err := s.call(ctx, d.ID, by, proto.KindAD, q, &res, timeout); err != nil {
		return nil, err
	}
	return &res, nil
}

// adTask is the argument of an Active Directory task. Account is the name
// the title shows; what counts is the GUID.
type adTask struct {
	proto.ADRequest
	Account string `json:"account"`
	// A new account through the API: its domain (for the limit), the account
	// whose groups it gets, and those of its groups it does not get. They are
	// looked up when it is asked for; what is approved does not change.
	Domain  string          `json:"domain,omitempty"`
	CopyOf  string          `json:"copy_of,omitempty"`
	LeftOut []proto.ADGroup `json:"left_out,omitempty"`
}

// text describes a new account for the audit log.
func (a *adTask) text() string {
	t := fmt.Sprintf("%s, %s", strings.TrimSpace(a.GivenName+" "+a.Surname), a.UPN)
	if a.Mail != "" {
		t += ", " + a.Mail
	}
	t += "; unit " + a.OU + "; groups: " + orDefault(strings.Join(a.Groups, ", "), "none")
	if a.CopyOf != "" {
		t += "; same groups as " + a.CopyOf
	}
	if len(a.LeftOut) > 0 {
		t += "; not copied: " + strings.Join(leftOutText(a.LeftOut), ", ")
	}
	return t
}

// groupData is what an API client reads about the groups of a new account.
func (a *adTask) groupData() map[string]any {
	left := a.LeftOut
	if left == nil {
		left = []proto.ADGroup{}
	}
	return map[string]any{"groups": nonNilList(a.Groups), "left_out_groups": left}
}

func leftOutText(l []proto.ADGroup) (out []string) {
	for _, g := range l {
		out = append(out, g.Name+" ("+g.Why+")")
	}
	return out
}

// adNeutral are the titles for people who may only read: who the task is
// about is for those who may start one.
var adNeutral = map[string]string{
	"ad.user.create":         "Create a domain account",
	"ad.user.disable":        "Disable a domain account",
	"ad.user.enable":         "Enable a domain account",
	"ad.user.unlock":         "Unlock a domain account",
	"ad.user.reset_password": "New password for a domain account",
	"ad.user.remove_groups":  "Remove a domain account from its groups",
	"ad.user.move_ou":        "Move a domain account to another unit",
}

// neutralTask takes names out of a task on a domain account.
func neutralTask(t *store.DeviceTask) {
	title := adNeutral[t.Kind]
	if title == "" {
		return
	}
	t.Title, t.TitleArgs, t.Note, t.Link = title, nil, "", ""
	if t.Result != "" {
		t.Result, t.ResultArgs = "Technicians and administrators see the details.", nil
	}
}

// adTaskFor checks a request, asks the agent who the account is and returns
// the task's title and argument. Protected accounts are refused at once.
func (s *Server) adTaskFor(ctx context.Context, d *store.Device, by, kind string, q proto.ADRequest) (string, adTask, error) {
	if err := adReady(d); err != nil {
		return "", adTask{}, err
	}
	q.Action = adKinds[kind]
	if err := q.Valid(); err != nil {
		return "", adTask{}, err
	}
	t := adTask{ADRequest: q, Account: q.SAM}
	if kind != "ad.user.create" {
		res, err := s.adCall(ctx, d, by, proto.ADRequest{Action: proto.ADGet, GUID: q.GUID})
		if err != nil {
			return "", adTask{}, err
		}
		if res.User == nil || res.User.Privileged {
			return "", adTask{}, errADProtect
		}
		t.Account = adName(res.User)
	}
	return adTitles[kind], t, nil
}

// adName is how titles and the audit log name an account.
func adName(u *proto.ADUser) string {
	n := clipText(oneLine(u.SAM, 100), 100)
	if d := oneLine(u.DisplayName, 100); d != "" && d != n {
		n += " (" + d + ")"
	}
	return n
}

func taskAD(s *Server, ctx context.Context, d *store.Device, t *store.DeviceTask) (taskOutcome, error) {
	var a adTask
	if err := taskArgs(t, &a); err != nil {
		return taskOutcome{}, err
	}
	title := taskText("en", t.Title, t.TitleArgs)
	approved := ""
	if t.ApprovedBy != "" {
		approved = ", approved by " + t.ApprovedBy
	}
	if t.Note != "" {
		approved += ", note: " + t.Note
	}
	fail := func(err error) (taskOutcome, error) {
		s.taskAudit(ctx, t, d, t.Kind, "%s on %q failed (task #%d%s): %v", title, d.Hostname, t.ID, approved, err)
		return taskOutcome{}, err
	}
	// Switched off since the task was queued.
	if err := adReady(d); err != nil {
		return fail(err)
	}
	if t.TokenID != nil {
		if ok, err := s.store.TokenManagesAD(ctx, *t.TokenID, t.Kind == "ad.user.create"); err != nil {
			return fail(err)
		} else if !ok {
			return fail(fmt.Errorf("the FullZit connection may no longer manage domain %s", "accounts"))
		}
	}
	res, err := s.adCall(ctx, d, t.CreatedBy, a.ADRequest)
	if err != nil {
		return fail(err)
	}
	link := s.deviceURL(d, "/ad")
	data := map[string]any{"already": res.Already}
	if res.User != nil {
		data["user"] = res.User
	}
	if t.Kind == "ad.user.create" {
		maps.Copy(data, a.groupData())
	}
	out := outcome(true, link, "Done.")
	switch {
	case t.Kind == "ad.user.remove_groups":
		data["removed_groups"], data["failed_groups"] = nonNilList(res.Removed), nonNilList(res.Failed)
		out = outcome(len(res.Failed) == 0, link, "Removed from %s groups: %s", len(res.Removed), clipText(strings.Join(res.Removed, ", "), 1500))
		if len(res.Failed) > 0 {
			out = outcome(false, link, "Removed from %s groups: %s. Not removed from: %s", len(res.Removed), clipText(strings.Join(res.Removed, ", "), 1500), clipText(strings.Join(res.Failed, ", "), 500))
		}
	case res.Already:
		out = outcome(true, link, "Nothing had to be changed.")
	case res.Password != "":
		account := a.Account
		if res.User != nil {
			account = adName(res.User)
		}
		// Kept sealed for the page that shows it once; it is not in the
		// result, the audit log or an answer of the API.
		if err := s.store.SaveADPassword(context.WithoutCancel(ctx), t.ID, account, s.store.SealSecret(sealADPassword, res.Password), adPasswordLife); err != nil {
			return fail(uiErr("the password was set but could not be kept; set a new one"))
		}
		out = outcome(true, link, "Done. The password is shown once on the Active Directory page of the device.")
		if len(res.Failed) > 0 {
			data["failed_groups"] = res.Failed
			out = outcome(true, link, "Done, but not added to: %s. The password is shown once on the Active Directory page of the device.", clipText(strings.Join(res.Failed, ", "), 500))
		}
	}
	if err := s.store.SetTaskData(context.WithoutCancel(ctx), t.ID, data); err != nil {
		s.log.Warn("tasks: cannot keep the data", "task", t.ID, "err", err)
	}
	s.taskAudit(ctx, t, d, t.Kind, "%s on %q (task #%d%s): %s", title, d.Hostname, t.ID, approved, taskText("en", out.Result, out.Args))
	return out, nil
}

func nonNilList(l []string) []string {
	if l == nil {
		return []string{}
	}
	return l
}

// ---- the page of a domain controller

type adData struct {
	D         *store.Device
	Off       bool
	Err       string
	Q         string
	Domain    string
	Users     []proto.ADUser
	More      bool
	Searched  bool
	OUs       []proto.ADOU
	Passwords []store.ADPassword
	Shown     *shownPassword
	New       proto.ADRequest // the form of a new account, as it was sent
	NewGroups string
}

type shownPassword struct{ Account, Password string }

func (s *Server) handleAD(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	s.showAD(w, r, http.StatusOK, d, &adData{}, "")
}

func (s *Server) showAD(w http.ResponseWriter, r *http.Request, status int, d *store.Device, ad *adData, errMsg string) {
	if !isDC(d) {
		s.notFound(w, r)
		return
	}
	ad.D, ad.Q = d, strings.TrimSpace(r.FormValue("q"))
	lang := s.lang(r, userFrom(r))
	switch err := adReady(d); {
	case errors.Is(err, errADOff):
		ad.Off = true
	case err != nil:
		ad.Err = translate(lang, err.Error())
	case ad.Shown == nil:
		u := userFrom(r)
		list, err := s.store.ADPasswords(r.Context(), d.ID)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		for _, p := range list {
			if s.mayShowPassword(u, p.CreatedBy) {
				ad.Passwords = append(ad.Passwords, p)
			}
		}
		if ad.Q != "" {
			res, err := s.adCall(r.Context(), d, s.issuer(r), proto.ADRequest{Action: proto.ADFind, Query: ad.Q})
			if err != nil {
				ad.Err = translate(lang, err.Error())
			} else {
				ad.Users, ad.More, ad.Domain, ad.Searched = res.Users, res.More, res.Domain, true
				s.audit(r, "ad.find", deviceTarget(d), "searched the domain accounts for %q on %q: %d found", clipText(ad.Q, 100), d.Hostname, len(res.Users))
			}
		}
		if res, err := s.adCall(r.Context(), d, s.issuer(r), proto.ADRequest{Action: proto.ADOUs}); err == nil {
			ad.OUs, ad.Domain = res.OUs, res.Domain
		} else if ad.Err == "" {
			ad.Err = translate(lang, err.Error())
		}
	}
	s.render(w, r, status, "ad", &Page{Title: d.Hostname, Nav: "devices", Data: ad, Error: errMsg})
}

// mayShowPassword: administrators, and the person who asked for it.
func (s *Server) mayShowPassword(u *store.User, createdBy string) bool {
	return u.IsAdmin() || strings.EqualFold(createdBy, u.Username)
}

func (s *Server) handleADAction(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	kind := "ad.user." + r.FormValue("action")
	if adKinds[kind] == "" {
		s.redirect(w, r, s.deviceURL(d, "/ad"), "Unknown action.")
		return
	}
	q := proto.ADRequest{GUID: r.FormValue("guid"), OU: r.FormValue("ou")}
	if kind == "ad.user.create" {
		q = proto.ADRequest{SAM: strings.TrimSpace(r.FormValue("sam")), UPN: strings.TrimSpace(r.FormValue("upn")), GivenName: strings.TrimSpace(r.FormValue("given_name")),
			Surname: strings.TrimSpace(r.FormValue("surname")), Mail: strings.TrimSpace(r.FormValue("mail")), OU: r.FormValue("ou"), Groups: serviceLines(r.FormValue("groups"))}
	}
	title, a, err := s.adTaskFor(r.Context(), d, s.issuer(r), kind, q)
	if err != nil {
		ad := &adData{}
		if kind == "ad.user.create" {
			ad.New, ad.NewGroups = q, r.FormValue("groups")
		}
		s.showAD(w, r, http.StatusBadRequest, d, ad, s.errText(r, err))
		return
	}
	s.startTask(w, r, d, kind, title, []string{a.Account}, a)
}

// handleADSwitch switches the Active Directory actions of a domain
// controller on or off: administrators only, on with their own code or
// password.
func (s *Server) handleADSwitch(w http.ResponseWriter, r *http.Request) {
	d := s.deviceFor(w, r)
	if d == nil {
		return
	}
	u, on := userFrom(r), r.FormValue("on") == "1"
	back := s.deviceURL(d, "/ad")
	if !isDC(d) {
		s.redirectErr(w, r, back, errADNotDC)
		return
	}
	if on {
		wrong := errWrongCode
		if !u.TOTPEnabled {
			wrong = errWrongPassword
		}
		if !s.stepUp(w, r, "Active Directory actions", wrong, func() (stepResult, error) {
			return s.checkOwnFactor(r, u, r.FormValue("confirm"))
		}, func(err error) { s.redirectErr(w, r, back, err) }) {
			return
		}
	}
	if err := s.store.SetADEnabled(r.Context(), d.ID, on); err != nil {
		s.serverError(w, r, err)
		return
	}
	state := "off"
	if on {
		state = "on"
	}
	s.audit(r, "ad.switch", deviceTarget(d), "Active Directory actions on %q switched %s", d.Hostname, state)
	s.redirect(w, r, back, "Saved.")
}

// handleADPassword shows a first password once.
func (s *Server) handleADPassword(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	u := userFrom(r)
	back := s.deviceURL(d, "/ad")
	id, ok := pathID(r, "tid")
	t, err := s.store.Task(r.Context(), id)
	if !ok || err != nil || t.DeviceID != d.ID || !s.mayShowPassword(u, t.CreatedBy) {
		s.redirect(w, r, back, "Unknown action.")
		return
	}
	if !s.stepUp(w, r, "first password of a domain account", errWrongConfirm, func() (stepResult, error) {
		return s.checkConfirm(r, u, r.FormValue("password"))
	}, func(err error) { s.redirectErr(w, r, back, err) }) {
		return
	}
	account, sealed, err := s.store.TakeADPassword(r.Context(), t.ID)
	if errors.Is(err, store.ErrNotFound) {
		s.redirect(w, r, back, "The password was shown already or is too old. Set a new one.")
		return
	}
	var pw string
	if err == nil {
		pw, err = s.store.OpenSecret(sealADPassword, sealed)
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "ad.password", deviceTarget(d), "showed the first password of the domain account %s (task #%d)", account, t.ID)
	s.showAD(w, r, http.StatusOK, d, &adData{Shown: &shownPassword{Account: account, Password: pw}}, "")
}

// ---- API

// apiADUsers finds domain accounts: exact email address, UPN or user name.
func (s *Server) apiADUsers(r *http.Request, u *store.User) (int, any, error) {
	d, err := s.apiDeviceFor(r, u)
	if err != nil {
		return 0, nil, err
	}
	if t := apiTokenFrom(r.Context()); t != nil && t.ConnectionKind == store.ConnAction && !t.ManageAD && !t.CreateAD {
		return 0, nil, apiErr(http.StatusForbidden, "this FullZit connection may not manage domain accounts")
	}
	if err := adReady(d); err != nil {
		return 0, nil, apiErr(http.StatusConflict, "%s", err.Error())
	}
	q := proto.ADRequest{Action: proto.ADFind, Query: strings.TrimSpace(r.URL.Query().Get("q")), Exact: true}
	if err := q.Valid(); err != nil {
		return 0, nil, apiErr(http.StatusBadRequest, "%s", err.Error())
	}
	res, err := s.adCall(r.Context(), d, u.Username, q)
	if err != nil {
		return 0, nil, adAPIError(err)
	}
	s.audit(r, "ad.find", deviceTarget(d), "searched the domain accounts for %q on %q: %d found (API)", clipText(q.Query, 100), d.Hostname, len(res.Users))
	users := res.Users
	if users == nil {
		users = []proto.ADUser{}
	}
	return http.StatusOK, map[string]any{"device_id": d.ID, "domain": res.Domain, "users": users}, nil
}

func adAPIError(err error) error {
	if errors.Is(err, ErrOffline) {
		return apiErr(http.StatusConflict, "the domain controller is offline")
	}
	return apiErr(http.StatusUnprocessableEntity, "%s", err.Error())
}

// adLimited are the kinds one API token may queue only adDisablesPerHour
// times an hour.
var adLimited = []string{"ad.user.disable", "ad.user.remove_groups"}

// adOverLimit refuses more of adLimited than the hour allows.
func (s *Server) adOverLimit(ctx context.Context, d *store.Device, by string) error {
	t := apiTokenFrom(ctx)
	if t == nil {
		return nil
	}
	n, err := s.store.TasksSince(ctx, t.ID, adLimited, s.now().Add(-time.Hour))
	if err != nil {
		return err
	}
	if n >= adDisablesPerHour {
		s.adFlood(ctx, d, t, by)
		return apiErr(http.StatusTooManyRequests, "at most %d domain accounts an hour can be disabled or taken out of their groups with one token", adDisablesPerHour)
	}
	return nil
}

// apiADTask checks an Active Directory task of the API.
func (s *Server) apiADTask(ctx context.Context, d *store.Device, by string, q apiTaskRequest) (string, []string, any, error) {
	if slices.Contains(adLimited, q.Kind) { // before the domain controller is asked; counted again when it is queued
		if err := s.adOverLimit(ctx, d, by); err != nil {
			return "", nil, nil, err
		}
	}
	title, a, err := s.adTaskFor(ctx, d, by, q.Kind, proto.ADRequest{GUID: q.GUID, SAM: q.SAM, UPN: q.UPN, GivenName: q.GivenName, Surname: q.Surname, Mail: q.Mail, Groups: q.Groups, OU: q.OU})
	if err == nil && q.Kind == "ad.user.create" {
		err = s.adCreateFor(ctx, d, by, &a, q.GroupsFrom)
	}
	switch {
	case errors.Is(err, errADNotDC), errors.Is(err, errADAgent), errors.Is(err, errADOff), errors.Is(err, errADCopy):
		return "", nil, nil, apiErr(http.StatusConflict, "%s", err.Error())
	case errors.Is(err, errADProtect):
		return "", nil, nil, apiErr(http.StatusForbidden, "%s", err.Error())
	case err != nil:
		return "", nil, nil, adAPIError(err)
	}
	return title, []string{a.Account}, a, nil
}

// adCreateFor looks at a new account of the API before it waits for an
// administrator: whether it can be made at all, and which groups of the
// account from it gets. The agent checks everything again when it runs.
func (s *Server) adCreateFor(ctx context.Context, d *store.Device, by string, a *adTask, from string) error {
	a.GUID = ""
	if tooOldFor(d, proto.ADCheckVersion) {
		if from != "" || len(a.Groups) > proto.MaxADGroupsOld {
			return errADCopy
		}
		res, err := s.adCall(ctx, d, by, proto.ADRequest{Action: proto.ADFind, Query: a.SAM, Exact: true})
		if err != nil {
			return err
		}
		for _, u := range res.Users {
			if strings.EqualFold(u.SAM, a.SAM) {
				return errADExists
			}
		}
		a.Domain = res.Domain
		return nil
	}
	q := a.ADRequest
	q.Action, q.GUID = proto.ADCheck, from
	if from != "" {
		src, err := s.adCall(ctx, d, by, proto.ADRequest{Action: proto.ADGet, GUID: from})
		if err != nil {
			return err
		}
		if src.User == nil || src.User.Privileged {
			return uiErr("the groups of an administrative, built-in or service account are not given to a new user")
		}
		a.CopyOf = adName(src.User)
	}
	res, err := s.adCall(ctx, d, by, q)
	if err != nil {
		return err
	}
	a.Domain = res.Domain
	for _, g := range res.Groups {
		has := slices.ContainsFunc(a.Groups, func(x string) bool { return strings.EqualFold(x, g.Name) })
		switch {
		case has:
		case g.Why != "":
			a.LeftOut = append(a.LeftOut, proto.ADGroup{Name: clipText(oneLine(g.Name, 256), 256), Why: clipText(oneLine(g.Why, 100), 100)})
		case !proto.ValidADGroup(g.Name):
			a.LeftOut = append(a.LeftOut, proto.ADGroup{Name: clipText(oneLine(g.Name, 256), 256), Why: "cannot be copied"})
		default:
			a.Groups = append(a.Groups, g.Name)
		}
	}
	a.LeftOut = a.LeftOut[:min(len(a.LeftOut), 500)]
	return a.Valid() // the number of groups
}

// adCreateKey names a domain of a customer in adLimit.
func adCreateKey(d *store.Device, domain string) string {
	return strconv.FormatInt(d.CustomerID, 10) + " " + strings.ToLower(domain)
}

// adCreateOverLimit refuses more new accounts of a domain than the hour
// allows.
func (s *Server) adCreateOverLimit(ctx context.Context, d *store.Device, domain, by string) error {
	n, err := s.store.ADCreatesSince(ctx, d.CustomerID, domain, s.now().Add(-time.Hour))
	if err != nil {
		return err
	}
	if n >= adCreatesPerHour {
		if ok, err := s.store.MarkOnce(ctx, "adcreates:"+strconv.FormatInt(d.ID, 10), s.now().Truncate(time.Hour)); err == nil && ok {
			_ = s.store.Audit(ctx, by, "", "ad.flood", deviceTarget(d), fmt.Sprintf("more than %d new domain accounts an hour asked for on %q; refused", adCreatesPerHour, d.Hostname))
		}
		return apiErr(http.StatusTooManyRequests, "at most %d new domain accounts an hour can be asked for in one domain", adCreatesPerHour)
	}
	return nil
}

// adFlood tells the administrators, at most once an hour, that a token
// wants to disable more accounts than it may.
func (s *Server) adFlood(ctx context.Context, d *store.Device, t *store.APIToken, by string) {
	ctx = context.WithoutCancel(ctx)
	if ok, err := s.store.MarkOnce(ctx, "adflood:"+strconv.FormatInt(t.ID, 10), s.now().Truncate(time.Hour)); err != nil || !ok {
		return
	}
	_ = s.store.Audit(ctx, by, "", "ad.flood", deviceTarget(d), fmt.Sprintf("more than %d domain accounts an hour asked to be disabled or taken out of their groups on %q; refused", adDisablesPerHour, d.Hostname))
	go s.mailAdmins(ctx, "RMMZit: many domain accounts asked to be changed", // #nosec G118 -- outlives the request; own timeout
		fmt.Sprintf("%s asked to disable or take out of their groups more than %d domain accounts within an hour on %s. RMMZit refuses more. Check this API token.\n", by, adDisablesPerHour, d.Hostname))
}

// taskData is what a task found out, for the API.
func taskData(t *store.DeviceTask) json.RawMessage {
	if len(t.Data) == 0 {
		return nil
	}
	return t.Data
}
