package web

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// REST API for scripts and other tools, on the console port:
//
//	Authorization: Bearer czt_…
//
// A token acts as its user (the user's customers) with a role no higher than
// the user's. Browser sessions do not work here, so the API needs no CSRF
// protection; every change is audited with the token's name.

type apiFunc func(r *http.Request, u *store.User) (int, any, error)

// apiError is an error with an HTTP status for the client.
type apiError struct {
	code int
	msg  string
}

func (e *apiError) Error() string { return e.msg }

func apiErr(code int, format string, args ...any) error {
	return &apiError{code: code, msg: fmt.Sprintf(format, args...)}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	writeRawJSON(w, code, encodeJSON(v))
}

// encodeJSON is the JSON text of an answer (as writeJSON sends it).
func encodeJSON(v any) []byte {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
	return b.Bytes()
}

func writeRawJSON(w http.ResponseWriter, code int, body []byte) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_, _ = w.Write(body) // #nosec G705 -- JSON made by this API, served as application/json
}

// apiToken checks the address block and the Authorization header: the
// token's user (with the token's role) and the token. On false the answer
// was sent.
func (s *Server) apiToken(w http.ResponseWriter, r *http.Request) (*store.User, *store.APIToken, bool) {
	ip := clientIP(r)
	if !s.apiNotBlocked(w, r) {
		return nil, nil, false
	}
	secret, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	secret = strings.TrimSpace(secret)
	u, tok, err := s.store.TokenUser(r.Context(), secret)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		// The database could not check the token: not a wrong token, so
		// not counted toward the address block.
		s.log.Error("API: cannot check the token", "err", err)
		w.Header().Set("Retry-After", "30")
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "the server cannot check the token right now"})
		return nil, nil, false
	}
	if err != nil && s.trustedAPIClient(r) {
		// Not counted toward the address block (apiclients.go), but
		// held back by a small rate limit of its own.
		if ok, wait := s.guard.apiClientFail(ip); !ok {
			w.Header().Set("Retry-After", strconv.Itoa(int((wait+time.Second-1)/time.Second)))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many calls with a wrong API token from this address; try again later"})
			return nil, nil, false
		}
		reason, msg := "invalid_token", "missing, invalid or revoked API token"
		if s.store.TokenExpired(r.Context(), secret) {
			reason, msg = "expired_token", "the API token has expired"
		}
		w.Header().Set("WWW-Authenticate", `Bearer error="`+reason+`"`)
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": msg})
		return nil, nil, false
	}
	if err != nil {
		s.guard.fail(r.Context(), ip, "", "API token")
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing, invalid or expired API token"})
		return nil, nil, false
	}
	if u.RefusedAt != nil && u.Source != "local" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "the directory no longer allows the token's account"})
		return nil, nil, false
	}
	if s.signInOff(r.Context(), u) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "the sign-in method of the token's account is switched off"})
		return nil, nil, false
	}
	if !tokenFromHere(r, tok.SourceAddress) {
		s.noteForeignUse(r.Context(), u, tok, ip)
		writeJSON(w, http.StatusForbidden, map[string]string{"error": "this token works only from the addresses it was made for"})
		return nil, nil, false
	}
	return u, tok, true
}

// apiNotBlocked answers 429 to an address blocked for failed sign-ins.
func (s *Server) apiNotBlocked(w http.ResponseWriter, r *http.Request) bool {
	if until := s.guard.blocked(r.Context(), clientIP(r)); !until.IsZero() {
		w.Header().Set("Retry-After", strconv.Itoa(int(time.Until(until).Seconds())+1))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many failed sign-ins from this address"})
		return false
	}
	return true
}

// apiAuth checks the token and the role, then runs h.
func (s *Server) apiAuth(role string, h apiFunc) http.HandlerFunc {
	return s.apiRoute(role, false, h)
}

// apiRoute is apiAuth; idem: the call takes an Idempotency-Key.
func (s *Server) apiRoute(role string, idem bool, h apiFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		u, tok, ok := s.apiToken(w, r)
		if !ok {
			return
		}
		if s.held(r.Context()) {
			// Tokens deleted since the backup are back with it.
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"error": "this console was restored from a backup; an administrator must confirm it in the console first"})
			return
		}
		if (role == store.RoleAdmin && !u.IsAdmin()) || (role == store.RoleTechnician && !u.CanWrite()) {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "the token's role does not allow this"})
			return
		}
		if tok.ConnectionKind == store.ConnAction && !connectCalls[r.Pattern] {
			writeJSON(w, http.StatusForbidden, map[string]string{"error": "the action token of a FullZit connection cannot do this"})
			return
		}
		u.Username = u.Username + " (API token " + strconv.Quote(tok.Name) + ")"
		ctx := context.WithValue(r.Context(), ctxUser, u)
		r = r.WithContext(context.WithValue(ctx, ctxAPITokenKey{}, tok))
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
		if key := r.Header.Get("Idempotency-Key"); idem && key != "" {
			s.apiIdempotent(w, r, u, tok, key, h)
			return
		}
		code, v := s.apiAnswer(r, u, h)
		writeJSON(w, code, v)
	}
}

// apiAnswer runs h and turns an error into its status and JSON.
func (s *Server) apiAnswer(r *http.Request, u *store.User, h apiFunc) (int, any) {
	code, v, err := h(r, u)
	if err == nil {
		return code, v
	}
	var ae *apiError
	switch {
	case errors.As(err, &ae):
		return ae.code, map[string]string{"error": ae.msg}
	case errors.Is(err, store.ErrNotFound):
		return http.StatusNotFound, map[string]string{"error": "not found"}
	case errors.Is(err, store.ErrDeviceLocked):
		return http.StatusConflict, map[string]string{"error": errLocked.Error()}
	}
	s.log.Error("api", "path", r.URL.Path, "err", err)
	return http.StatusInternalServerError, map[string]string{"error": "internal error"}
}

// validIdemKey: 1–200 printable ASCII characters.
func validIdemKey(k string) bool {
	if k == "" || len(k) > 200 {
		return false
	}
	for i := 0; i < len(k); i++ {
		if k[i] < 0x20 || k[i] > 0x7e {
			return false
		}
	}
	return true
}

// apiIdempotent runs a call sent with an Idempotency-Key: a repeat with the
// same key from the same token within 24 hours gets the first answer again
// (and does nothing), the same key with another request 422, and a repeat
// while the first call still runs 409. Server errors (5xx) are not kept,
// so a retry runs the call again.
func (s *Server) apiIdempotent(w http.ResponseWriter, r *http.Request, u *store.User, tok *store.APIToken, key string, h apiFunc) {
	if !validIdemKey(key) {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the Idempotency-Key must be 1–200 printable ASCII characters"})
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad JSON: " + err.Error()})
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(body))
	sum := sha256.New()
	sum.Write([]byte(r.Method + "\n" + r.URL.Path + "?" + r.URL.RawQuery + "\n"))
	sum.Write(body)
	ctx := context.WithoutCancel(r.Context())
	prev, err := s.store.ReserveIdempotency(ctx, tok.ID, key, sum.Sum(nil))
	switch {
	case errors.Is(err, store.ErrNotFound): // the first call failed just now and freed the key
		prev = &store.Idempotent{SameRequest: true, Pending: true}
	case err != nil:
		s.log.Error("api idempotency", "path", r.URL.Path, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	if prev != nil {
		switch {
		case !prev.SameRequest:
			writeJSON(w, http.StatusUnprocessableEntity, map[string]string{"error": "this Idempotency-Key was used for another request"})
		case prev.Pending:
			w.Header().Set("Retry-After", "1")
			writeJSON(w, http.StatusConflict, map[string]string{"error": "a request with this Idempotency-Key is still running"})
		default:
			w.Header().Set("Idempotent-Replayed", "true")
			writeRawJSON(w, prev.Status, prev.Body)
		}
		return
	}
	kept := false
	defer func() {
		if !kept {
			_ = s.store.ReleaseIdempotency(ctx, tok.ID, key)
		}
	}()
	code, v := s.apiAnswer(r, u, h)
	out := encodeJSON(v)
	if code < 500 {
		if err := s.store.FinishIdempotency(ctx, tok.ID, key, code, out); err != nil {
			s.log.Warn("api idempotency: cannot keep the answer", "path", r.URL.Path, "err", err)
		} else {
			kept = true
		}
	}
	writeRawJSON(w, code, out)
}

// apiVersion is the version of /api/v1: it grows by additions only (new
// calls and fields), listed in apiFeatures.
const apiVersion = 1

// apiFeatures are the optional parts of the API this version has; other
// products (FullZit) use only what is listed here.
var apiFeatures = []string{"devices.isolate", "devices.recent_users", "devices.security_state", "lan.passage", "devices.seen_from", "devices.stopped_services", "connect.v1", "ad.users", "ad.users.create", "tasks.approval", "patches.read", "scripts.output", "scripts.run_as_user", "services.control", "software.read", "tasks.idempotency", "vulns.read"}

// apiZitInfo answers GET /api/v1/zit/info: without a token the product,
// version and features; with a valid token also the instance ID and the
// token's name, role and end. A wrong token answers 401 like every call.
func (s *Server) apiZitInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	out := map[string]any{"product": "rmmzit", "version": s.Version, "api_version": apiVersion, "features": apiFeatures}
	if r.Header.Get("Authorization") == "" {
		if s.apiNotBlocked(w, r) {
			writeJSON(w, http.StatusOK, out)
		}
		return
	}
	u, tok, ok := s.apiToken(w, r)
	if !ok {
		return
	}
	id, err := s.store.InstanceID(r.Context())
	if err != nil {
		s.log.Error("api", "path", r.URL.Path, "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	out["instance_id"] = id
	out["token"] = map[string]any{"name": tok.Name, "role": u.Role, "expires_at": tok.ExpiresAt, "run_as_user": tok.RunAsUser}
	writeJSON(w, http.StatusOK, out)
}

// apiBody decodes a JSON request body strictly. A NUL character (\u0000)
// is refused: PostgreSQL cannot store it in text.
func apiBody(r *http.Request, v any) error {
	data, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
	if err != nil {
		return apiErr(http.StatusBadRequest, "bad JSON: %v", err)
	}
	if bytes.Contains(data, []byte(`\u0000`)) || bytes.IndexByte(data, 0) >= 0 {
		return apiErr(http.StatusBadRequest, "a value holds a NUL character")
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return apiErr(http.StatusBadRequest, "bad JSON: %v", err)
	}
	return nil
}

func apiID(r *http.Request, name string) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue(name), 10, 64)
	if err != nil || id <= 0 {
		return 0, apiErr(http.StatusBadRequest, "bad %s", name)
	}
	return id, nil
}

// APIHandler serves /api/v1 (mounted on the console listener).
func (s *Server) APIHandler() http.Handler {
	mux := http.NewServeMux()
	read := func(p string, h apiFunc) { mux.HandleFunc(p, s.apiAuth(store.RoleReadOnly, h)) }
	write := func(p string, h apiFunc) { mux.HandleFunc(p, s.apiAuth(store.RoleTechnician, h)) }
	admin := func(p string, h apiFunc) { mux.HandleFunc(p, s.apiAuth(store.RoleAdmin, h)) }
	// writeIdem: a technician call that takes an Idempotency-Key.
	writeIdem := func(p string, h apiFunc) { mux.HandleFunc(p, s.apiRoute(store.RoleTechnician, true, h)) }

	// Works without a token too (the version and features only).
	mux.HandleFunc("GET /api/v1/zit/info", s.apiZitInfo)
	mux.HandleFunc("GET /api/v1/connect", s.apiConnectInfo)
	mux.HandleFunc("POST /api/v1/connect/token", s.apiConnectToken)
	read("DELETE /api/v1/connect", s.apiConnectEnd)
	read("GET /api/v1/me", s.apiMe)
	read("GET /api/v1/customers", s.apiCustomers)
	read("GET /api/v1/customers/{id}/sites", s.apiSites)
	read("GET /api/v1/devices", s.apiDevices)
	read("GET /api/v1/devices/{id}", s.apiDevice)
	read("GET /api/v1/devices/{id}/patches", s.apiDevicePatches)
	read("GET /api/v1/devices/{id}/tasks", s.apiDeviceTasks)
	write("GET /api/v1/devices/{id}/ad/users", s.apiADUsers)
	writeIdem("POST /api/v1/devices/{id}/tasks", s.apiTaskCreate)
	write("PUT /api/v1/devices/{id}/fields", s.apiDeviceFields)
	write("PUT /api/v1/devices/{id}/name", s.apiDeviceName)
	read("GET /api/v1/tasks/{id}", s.apiTask)
	write("POST /api/v1/tasks/{id}/cancel", s.apiTaskCancel)
	read("GET /api/v1/alerts", s.apiAlerts)
	read("GET /api/v1/vulnerabilities", s.apiVulns)
	read("GET /api/v1/software", s.apiSoftware)
	writeIdem("POST /api/v1/software/{id}/install", s.apiSoftwareInstall)
	write("GET /api/v1/script-runs/{id}", s.apiScriptRun)
	write("GET /api/v1/jobs/{id}", s.apiJob)
	write("POST /api/v1/devices/{id}/passages", s.apiPassageCreate)
	write("GET /api/v1/passages/{id}", s.apiPassage)
	write("DELETE /api/v1/passages/{id}", s.apiPassageEnd)
	mux.HandleFunc("GET /api/v1/passages/{id}/stream", s.handlePassageStream)
	admin("GET /api/v1/policies", s.apiPolicies)
	admin("POST /api/v1/policies/{id}/assign", s.apiPolicyAssign)
	admin("POST /api/v1/policies/unassign", s.apiPolicyUnassign)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "no such API call; see /docs/api"})
	})
	return mux
}

// ---- JSON shapes

// apiSeenFrom is the network address a device's agent connects from, as the
// server sees it (behind NAT: the address of the router).
type apiSeenFrom struct {
	Address string     `json:"address"`
	FirstAt *time.Time `json:"first_at,omitempty"` // since when, without a change in between
	LastAt  *time.Time `json:"last_at,omitempty"`
}

type apiDeviceJSON struct {
	ID           int64             `json:"id"`
	Name         string            `json:"name"`     // as the console shows it: the display name, or the hostname
	Hostname     string            `json:"hostname"` // as the agent reports it
	CustomerID   int64             `json:"customer_id"`
	Customer     string            `json:"customer"`
	SiteID       int64             `json:"site_id"`
	Site         string            `json:"site"`
	OS           string            `json:"os"`
	OSVersion    string            `json:"os_version,omitempty"`
	AgentVersion string            `json:"agent_version,omitempty"`
	Online       bool              `json:"online"`
	LastSeen     *time.Time        `json:"last_seen,omitempty"`
	SeenFrom     *apiSeenFrom      `json:"seen_from,omitempty"`
	Locked       bool              `json:"locked"`
	LockedBy     string            `json:"locked_by,omitempty"`
	LockedAt     *time.Time        `json:"locked_at,omitempty"`
	Isolated     bool              `json:"isolated"`
	IsolatedAt   *time.Time        `json:"isolated_at,omitempty"`
	BootTime     *time.Time        `json:"boot_time,omitempty"`      // the last start of the computer, as the agent reports it
	Uptime       int64             `json:"uptime_seconds,omitempty"` // seconds since BootTime; only while online
	CustomFields map[string]string `json:"custom_fields,omitempty"`
	// DomainController: absent for agents before 0.28; ADEnabled: domain
	// accounts can be managed there.
	DomainController *bool `json:"domain_controller,omitempty"`
	ADEnabled        bool  `json:"ad_enabled,omitempty"`
}

func (s *Server) deviceJSON(d *store.Device) apiDeviceJSON {
	j := apiDeviceJSON{ID: d.ID, Name: d.Hostname, Hostname: d.RealHostname, CustomerID: d.CustomerID, Customer: d.Customer, SiteID: d.SiteID, Site: d.Site,
		OS: d.OS, OSVersion: d.OSVersion, AgentVersion: d.AgentVersion, Online: s.Connected(d.ID), LastSeen: d.LastSeenAt,
		Locked: d.Locked(), LockedBy: d.LockedBy, LockedAt: d.LockedAt, Isolated: d.Isolated, IsolatedAt: d.IsolatedAt, BootTime: d.BootTime,
		DomainController: d.DomainController, ADEnabled: d.ADEnabled}
	if d.RemoteIP != "" {
		j.SeenFrom = &apiSeenFrom{Address: d.RemoteIP, FirstAt: d.RemoteIPSince, LastAt: d.LastSeenAt}
		if d.LastSeenAt == nil { // enrolled, not connected yet
			j.SeenFrom.LastAt = &d.EnrolledAt
		}
	}
	if j.Online && d.BootTime != nil && !d.BootTime.IsZero() {
		j.Uptime = max(0, int64(s.now().Sub(*d.BootTime)/time.Second))
	}
	return j
}

type apiTaskJSON struct {
	ID       int64  `json:"id"`
	DeviceID int64  `json:"device_id"`
	Kind     string `json:"kind"`
	Title    string `json:"title"`
	Status   string `json:"status"` // pending_approval, queued, running, done, failed, cancelled, expired, refused
	Note     string `json:"note,omitempty"`
	// ApprovalID: the task waits for an administrator, or did (it is the
	// task's own ID).
	ApprovalID *int64          `json:"approval_id,omitempty"`
	ApprovedBy string          `json:"approved_by,omitempty"`
	ApprovedAt *time.Time      `json:"approved_at,omitempty"`
	Data       json.RawMessage `json:"data,omitempty"` // ad.user.*: the account after the change, removed_groups …
	Result     string          `json:"result,omitempty"`
	CreatedBy  string          `json:"created_by"`
	CreatedAt  time.Time       `json:"created_at"`
	StartedAt  *time.Time      `json:"started_at,omitempty"`
	FinishedAt *time.Time      `json:"finished_at,omitempty"`
	JobID      *int64          `json:"job_id,omitempty"`
	RunID      *int64          `json:"run_id,omitempty"` // the script run (GET /api/v1/script-runs/{id})
	// Services: the list of a service task with action list (never for
	// other tasks; empty until it has ended).
	Services []proto.Service `json:"services,omitzero"`
}

// taskJSON is a task for user u. What a task found out (names of domain
// accounts) is for those who may start such tasks, not for read-only tokens.
func taskJSON(t *store.DeviceTask, u *store.User) apiTaskJSON {
	if !u.CanWrite() {
		c := *t
		neutralTask(&c)
		t = &c
	}
	j := apiTaskJSON{ID: t.ID, DeviceID: t.DeviceID, Kind: t.Kind, Title: taskText("en", t.Title, t.TitleArgs), Status: t.Status,
		Result: taskText("en", t.Result, t.ResultArgs), CreatedBy: t.CreatedBy, CreatedAt: t.CreatedAt, StartedAt: t.StartedAt, FinishedAt: t.FinishedAt, JobID: t.JobID, RunID: t.RunID,
		Note: t.Note, ApprovedBy: t.ApprovedBy, ApprovedAt: t.ApprovedAt}
	if u.CanWrite() {
		j.Data = taskData(t)
	}
	if t.Status == store.StatusPending || t.Status == store.StatusRefused || t.ApprovedBy != "" {
		j.ApprovalID = &t.ID
	}
	if isServiceList(t) {
		j.Services = []proto.Service{} // always present for a list task, also before it ends
		if list := taskServices(t); list != nil {
			j.Result = translate("en", "%d services listed", len(list))
			if u.CanWrite() { // as on the page of the services
				j.Services = list
			}
		}
	}
	return j
}

// ---- calls

func (s *Server) apiMe(r *http.Request, u *store.User) (int, any, error) {
	return http.StatusOK, map[string]any{"username": u.Username, "role": u.Role, "all_customers": u.AllCustomers || u.IsAdmin(), "customers": u.CustomerIDs, "version": s.Version}, nil
}

func (s *Server) apiCustomers(r *http.Request, u *store.User) (int, any, error) {
	list, err := s.store.Customers(r.Context(), u)
	if err != nil {
		return 0, nil, err
	}
	out := []map[string]any{}
	for _, c := range list {
		out = append(out, map[string]any{"id": c.ID, "name": c.Name})
	}
	return http.StatusOK, out, nil
}

func (s *Server) apiSites(r *http.Request, u *store.User) (int, any, error) {
	id, err := apiID(r, "id")
	if err != nil {
		return 0, nil, err
	}
	if !u.SeesCustomer(id) {
		return 0, nil, store.ErrNotFound
	}
	list, err := s.store.Sites(r.Context(), id)
	if err != nil {
		return 0, nil, err
	}
	out := []map[string]any{}
	for _, x := range list {
		out = append(out, map[string]any{"id": x.ID, "name": x.Name, "customer_id": x.CustomerID})
	}
	return http.StatusOK, out, nil
}

func (s *Server) apiDevices(r *http.Request, u *store.User) (int, any, error) {
	f := store.DeviceFilter{Query: r.URL.Query().Get("q"), Limit: 2000}
	f.CustomerID, _ = strconv.ParseInt(r.URL.Query().Get("customer"), 10, 64)
	f.SiteID, _ = strconv.ParseInt(r.URL.Query().Get("site"), 10, 64)
	list, err := s.store.Devices(r.Context(), u, f)
	if err != nil {
		return 0, nil, err
	}
	out := []apiDeviceJSON{}
	fields, err := s.store.AllFieldValues(r.Context(), "device")
	if err != nil {
		return 0, nil, err
	}
	for _, d := range list {
		j := s.deviceJSON(d)
		j.CustomFields = fields[d.ID]
		out = append(out, j)
	}
	return http.StatusOK, out, nil
}

// apiDeviceFor loads a device the user may see.
func (s *Server) apiDeviceFor(r *http.Request, u *store.User) (*store.Device, error) {
	id, err := apiID(r, "id")
	if err != nil {
		return nil, err
	}
	d, err := s.store.Device(r.Context(), id)
	if err != nil {
		return nil, err
	}
	if !u.SeesCustomer(d.CustomerID) {
		return nil, store.ErrNotFound
	}
	return d, nil
}

func (s *Server) apiDevice(r *http.Request, u *store.User) (int, any, error) {
	d, err := s.apiDeviceFor(r, u)
	if err != nil {
		return 0, nil, err
	}
	j := s.deviceJSON(d)
	if fields, err := s.store.AllFieldValues(r.Context(), "device"); err == nil {
		j.CustomFields = fields[d.ID]
	}
	users, err := s.store.RecentUsers(r.Context(), d.ID)
	if err != nil {
		return 0, nil, err
	}
	out := map[string]any{"device": j, "inventory": d.Inventory, "recent_users": users}
	sec, err := s.store.SecurityState(r.Context(), d.ID)
	if err != nil {
		return 0, nil, err
	}
	if sec != nil { // every five minutes; the inventory is up to 12 hours old
		live := map[string]any{"checked_at": sec.CheckedAt, "pending_reboot": sec.PendingReboot}
		if d.IsWindows() {
			live["defender_present"], live["defender_rt"] = sec.DefenderPresent, sec.DefenderRealTime
		}
		out["security"] = live
	}
	stopped, at, err := s.store.StoppedServices(r.Context(), d.ID)
	if err != nil {
		return 0, nil, err
	}
	if at != nil { // agents from 0.28; the inventory's list is up to 12 hours old
		type service struct {
			Name  string    `json:"name"`
			Since time.Time `json:"since"`
		}
		list := []service{}
		for _, n := range slices.Sorted(maps.Keys(stopped)) {
			list = append(list, service{Name: n, Since: stopped[n]})
		}
		out["stopped_services"] = map[string]any{"checked_at": at, "services": list}
	}
	return http.StatusOK, out, nil
}

// apiDevicePatches is the device's last Windows Update report as the agent
// sent it (missing updates, history, restart state; no secrets). report is
// null when the device has not reported yet.
func (s *Server) apiDevicePatches(r *http.Request, u *store.User) (int, any, error) {
	d, err := s.apiDeviceFor(r, u)
	if err != nil {
		return 0, nil, err
	}
	rep, at, err := s.store.PatchReport(r.Context(), d.ID)
	if err != nil {
		return 0, nil, err
	}
	out := map[string]any{"device_id": d.ID, "report": rep, "updated_at": nil}
	if rep != nil {
		out["updated_at"] = at
	}
	return http.StatusOK, out, nil
}

func (s *Server) apiDeviceTasks(r *http.Request, u *store.User) (int, any, error) {
	d, err := s.apiDeviceFor(r, u)
	if err != nil {
		return 0, nil, err
	}
	list, err := s.store.DeviceTasks(r.Context(), d.ID, 100)
	if err != nil {
		return 0, nil, err
	}
	out := []apiTaskJSON{}
	list = tasksFor(list, d, u)
	for i := range list {
		out = append(out, taskJSON(&list[i], u))
	}
	return http.StatusOK, out, nil
}

// apiTaskRequest starts a task on a device.
type apiTaskRequest struct {
	Kind    string   `json:"kind"`              // script, patch.scan, patch.install, winget, choco, power, agent.update, bitlocker.keys, isolate, release, service
	Shell   string   `json:"shell,omitempty"`   // script: powershell, cmd, bash, sh
	Script  string   `json:"script,omitempty"`  // script
	Timeout int      `json:"timeout,omitempty"` // script: seconds (default 300)
	RunAs   string   `json:"run_as,omitempty"`  // script: system (default) or user (the signed-in user of a Windows device)
	User    string   `json:"user,omitempty"`    // script with run_as user: which signed-in user (name or DOMAIN\name)
	Action  string   `json:"action,omitempty"`  // winget/choco: install, upgrade, uninstall; power: restart, shutdown, cancel; service: list, start, stop, restart
	Name    string   `json:"name,omitempty"`    // service: the service name (Windows) or systemd unit (Linux)
	ID      string   `json:"id,omitempty"`      // winget or Chocolatey package ID
	Updates []string `json:"updates,omitempty"` // patch.install: update IDs (empty: all missing security updates)
	Reboot  bool     `json:"reboot,omitempty"`  // patch.install
	Delay   int      `json:"delay,omitempty"`   // power: seconds
	Message string   `json:"message,omitempty"` // power, isolate
	Note    string   `json:"note,omitempty"`    // why, for people and the audit log

	// ad.user.*: the account, or the new one (create).
	GUID      string   `json:"guid,omitempty"`
	SAM       string   `json:"sam_account_name,omitempty"`
	UPN       string   `json:"upn,omitempty"`
	GivenName string   `json:"given_name,omitempty"`
	Surname   string   `json:"surname,omitempty"`
	Mail      string   `json:"mail,omitempty"`
	Groups    []string `json:"groups,omitempty"`
	OU        string   `json:"ou,omitempty"` // create, move_ou: distinguished name
	// GroupsFrom (create): the GUID of an account whose ordinary groups the
	// new one gets too.
	GroupsFrom string `json:"groups_from,omitempty"`
}

func (s *Server) apiTaskCreate(r *http.Request, u *store.User) (int, any, error) {
	d, err := s.apiDeviceFor(r, u)
	if err != nil {
		return 0, nil, err
	}
	var q apiTaskRequest
	if err := apiBody(r, &q); err != nil {
		return 0, nil, err
	}
	if t := apiTokenFrom(r.Context()); t != nil && t.ConnectionKind == store.ConnAction && !connectKinds[q.Kind] && (!t.ManageAD || !connectADKinds[q.Kind]) && (!t.CreateAD || q.Kind != "ad.user.create") {
		return 0, nil, apiErr(http.StatusForbidden, "the action token of a FullZit connection cannot queue this kind of task")
	}
	var kind, title string
	var titleArgs []string
	var args any
	if q.GroupsFrom != "" && q.Kind != "ad.user.create" {
		err = apiErr(http.StatusBadRequest, "groups_from belongs to the kind ad.user.create")
	} else if adKinds[q.Kind] != "" {
		kind = q.Kind
		title, titleArgs, args, err = s.apiADTask(r.Context(), d, u.Username, q)
	} else if q.GUID != "" || q.SAM != "" || q.UPN != "" || q.OU != "" || len(q.Groups) > 0 {
		err = apiErr(http.StatusBadRequest, "guid, sam_account_name, upn, groups and ou belong to the kinds ad.user.*")
	} else {
		kind, title, titleArgs, args, err = s.apiTaskArgs(r.Context(), d, q)
	}
	if err != nil {
		return 0, nil, err
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return 0, nil, err
	}
	wait := needsApproval(d, kind, raw)
	if tok := apiTokenFrom(r.Context()); wait && tok != nil {
		n, err := s.store.PendingOfToken(r.Context(), tok.ID)
		if err != nil {
			return 0, nil, err
		}
		if n >= maxPending {
			return 0, nil, apiErr(http.StatusTooManyRequests, "%d tasks of this token wait for an administrator already", n)
		}
	}
	note := cleanNote(q.Note)
	if tok := apiTokenFrom(r.Context()); tok != nil && slices.Contains(adLimited, kind) {
		// Counting and queuing go together: calls at the same time must not
		// all be counted before the first one is queued.
		mu, _ := s.adLimit.LoadOrStore(tok.ID, &sync.Mutex{})
		mu.(*sync.Mutex).Lock()
		defer mu.(*sync.Mutex).Unlock()
		if err := s.adOverLimit(r.Context(), d, u.Username); err != nil {
			return 0, nil, err
		}
	}
	if a, ok := args.(adTask); ok && kind == "ad.user.create" {
		mu, _ := s.adLimit.LoadOrStore(adCreateKey(d, a.Domain), &sync.Mutex{}) // as above, for all tokens together
		mu.(*sync.Mutex).Lock()
		defer mu.(*sync.Mutex).Unlock()
		if err := s.adCreateOverLimit(r.Context(), d, a.Domain, u.Username); err != nil {
			return 0, nil, err
		}
	}
	t, err := s.queueTaskWith(r.Context(), d, u.Username, kind, title, titleArgs, args, note, wait, time.Time{})
	if err != nil {
		return 0, nil, err
	}
	if wait {
		detail := ""
		if a, ok := args.(adTask); ok && kind == "ad.user.create" {
			detail = " (" + a.text() + ")"
			// What the caller must know before somebody approves it.
			if t.Data, err = json.Marshal(a.groupData()); err == nil {
				err = s.store.SetTaskData(r.Context(), t.ID, t.Data)
			}
			if err != nil {
				s.log.Warn("tasks: cannot keep the data", "task", t.ID, "err", err)
			}
		}
		s.audit(r, "approval.ask", deviceTarget(d), "%s on %q (task #%d, API)%s waits for an administrator; note: %s", taskText("en", title, titleArgs), d.Hostname, t.ID, detail, orDefault(note, "-"))
		return http.StatusAccepted, taskJSON(t, u), nil
	}
	if q.Kind == "script" && q.RunAs == proto.RunAsUser {
		s.audit(r, "task.queue", deviceTarget(d), "%s on %q (task #%d, API): script as user %s", taskText("en", title, titleArgs), d.Hostname, t.ID, runAsWho(q.User))
	} else {
		s.audit(r, "task.queue", deviceTarget(d), "%s on %q (task #%d, API)", taskText("en", title, titleArgs), d.Hostname, t.ID)
	}
	return http.StatusAccepted, taskJSON(t, u), nil
}

func (s *Server) apiTaskArgs(ctx context.Context, d *store.Device, q apiTaskRequest) (string, string, []string, any, error) {
	bad := func(msg string) (string, string, []string, any, error) {
		return "", "", nil, nil, apiErr(http.StatusBadRequest, "%s", msg)
	}
	back := s.deviceURL(d, "/software")
	if q.Kind != "script" && (q.RunAs != "" || q.User != "") {
		return bad("run_as and user belong to kind script")
	}
	switch q.Kind {
	case "script":
		if q.Timeout == 0 {
			q.Timeout = 300
		}
		if msg := checkScript(q.Shell, q.Script, q.Timeout); msg != "" {
			return bad(msg)
		}
		runAs, err := s.checkRunAs(ctx, d, q.RunAs, q.User)
		if err != nil {
			return "", "", nil, nil, err
		}
		if runAs == proto.RunAsUser {
			if q.Shell != "powershell" && q.Shell != "cmd" {
				return bad("scripts as the signed-in user use powershell or cmd")
			}
			return "script", "Run a %s script as the signed-in user", []string{shellName(q.Shell)},
				scriptTask{Shell: q.Shell, Script: q.Script, Timeout: q.Timeout, RunAs: runAs, User: q.User, TokenID: apiTokenFrom(ctx).ID}, nil
		}
		return "script", "Run a %s script", []string{shellName(q.Shell)}, scriptTask{Shell: q.Shell, Script: q.Script, Timeout: q.Timeout}, nil
	case "patch.scan":
		return "patch.scan", "Search for updates", nil, struct{}{}, nil
	case "patch.install":
		rep, _, err := s.store.PatchReport(ctx, d.ID)
		if err != nil || rep == nil {
			return bad("the device has not reported Windows updates yet")
		}
		known := map[string]proto.PatchUpdate{}
		for _, x := range rep.Updates {
			known[strings.ToLower(x.ID)] = x
		}
		var ids, titles []string
		if len(q.Updates) == 0 {
			for _, x := range rep.Updates {
				if x.Security() && !x.Upgrade() {
					ids, titles = append(ids, x.ID), append(titles, x.Title)
				}
			}
		}
		for _, id := range q.Updates {
			x, ok := known[strings.ToLower(id)]
			if !ok {
				return bad("update " + id + " is not missing on this device")
			}
			ids, titles = append(ids, x.ID), append(titles, x.Title)
		}
		if len(ids) == 0 || len(ids) > proto.MaxPatchInstall {
			return bad("no updates to install")
		}
		in := proto.PatchInstall{IDs: ids, Reboot: q.Reboot, By: "API"}
		return "patch.install", "Install %s updates", []string{strconv.Itoa(len(ids))}, patchInstallTask{PatchInstall: in, Titles: titles}, nil
	case "winget":
		a := proto.Winget{Action: q.Action, ID: q.ID}
		if (a.Action != proto.WingetInstall && a.Action != proto.WingetUpgrade && a.Action != proto.WingetUninstall) || !proto.ValidWingetID(a.ID) {
			return bad("winget needs action install, upgrade or uninstall and a package id")
		}
		title := map[string]string{proto.WingetInstall: "Install %s (winget)", proto.WingetUpgrade: "Update %s (winget)", proto.WingetUninstall: "Uninstall %s (winget)"}[a.Action]
		return "winget", title, []string{a.ID}, wingetTask{Winget: a, Back: back}, nil
	case "choco":
		if !s.softwareSettings(ctx).Chocolatey {
			return bad("Chocolatey is off")
		}
		if (q.Action != proto.ChocoInstall && q.Action != proto.ChocoUpgrade) || !proto.ValidChocoID(q.ID) {
			return bad("choco needs action install or upgrade and a package id")
		}
		title := "Install %s (Chocolatey)"
		if q.Action == proto.ChocoUpgrade {
			title = "Update %s (Chocolatey)"
		}
		return "choco", title, []string{q.ID}, chocoTask{Choco: proto.Choco{Action: q.Action, ID: q.ID}, Back: back}, nil
	case "power":
		a := proto.Power{Action: q.Action, Delay: q.Delay, Message: q.Message}
		if (a.Action != "restart" && a.Action != "shutdown" && a.Action != "cancel") || a.Delay < 0 || a.Delay > 3600 || len(a.Message) > 500 {
			return bad("power needs action restart, shutdown or cancel and a delay of 0–3600 seconds")
		}
		switch a.Action {
		case "restart":
			return "power", "Restart in %s seconds", []string{strconv.Itoa(a.Delay)}, a, nil
		case "shutdown":
			return "power", "Shut down in %s seconds", []string{strconv.Itoa(a.Delay)}, a, nil
		}
		return "power", "Cancel the scheduled restart or shutdown", nil, proto.Power{Action: "cancel"}, nil
	case "agent.update":
		pkg := s.packageFor(s.devicePlatform(ctx, d))
		if pkg == nil {
			return bad("there is no agent installer with a known version for this device on the server")
		}
		return "agent.update", "Update the agent to %s", []string{pkg.Version}, struct{}{}, nil
	case "bitlocker.keys":
		return "bitlocker.keys", "Read the BitLocker recovery keys", nil, struct{}{}, nil
	case "isolate", "release":
		title, args, err := isolateTask(d, q.Kind, q.Message)
		if err != nil {
			return bad(err.Error())
		}
		return q.Kind, title, nil, args, nil
	case "service":
		title, titleArgs, args, err := serviceTaskFor(d, q.Action, q.Name)
		if err != nil {
			return bad(err.Error())
		}
		return "service", title, titleArgs, args, nil
	}
	return bad("unknown kind; use script, patch.scan, patch.install, winget, choco, power, agent.update, bitlocker.keys, isolate, release, service or one of the kinds ad.user.*")
}

func (s *Server) apiTaskFor(r *http.Request, u *store.User) (*store.DeviceTask, *store.Device, error) {
	id, err := apiID(r, "id")
	if err != nil {
		return nil, nil, err
	}
	t, err := s.store.Task(r.Context(), id)
	if err != nil {
		return nil, nil, err
	}
	if err := ownWork(r.Context(), t.TokenID); err != nil {
		return nil, nil, err
	}
	d, err := s.store.Device(r.Context(), t.DeviceID)
	if err != nil || !u.SeesCustomer(d.CustomerID) || !t.Active() && !ownToken(r.Context(), t.TokenID) && d.HiddenFrom(u, t.CreatedAt) {
		return nil, nil, store.ErrNotFound
	}
	return t, d, nil
}

func (s *Server) apiTask(r *http.Request, u *store.User) (int, any, error) {
	t, _, err := s.apiTaskFor(r, u)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, taskJSON(t, u), nil
}

func (s *Server) apiTaskCancel(r *http.Request, u *store.User) (int, any, error) {
	t, d, err := s.apiTaskFor(r, u)
	if err != nil {
		return 0, nil, err
	}
	if done, err := s.store.CancelQueuedTask(r.Context(), t.ID, u.Username); err != nil {
		return 0, nil, err
	} else if !done && !s.tasks.cancel(t.ID) {
		return 0, nil, apiErr(http.StatusConflict, "the task has already ended")
	}
	s.audit(r, "task.cancel", deviceTarget(d), "cancelled task #%d (%s) on %q (API)", t.ID, taskText("en", t.Title, t.TitleArgs), d.Hostname)
	if t, err = s.store.Task(r.Context(), t.ID); err != nil {
		return 0, nil, err
	}
	return http.StatusAccepted, taskJSON(t, u), nil
}

// apiMaxOutput is the most script output one answer carries.
const apiMaxOutput = 1 << 20

// capOutput cuts s to at most n bytes on a character boundary; it reports
// whether it cut.
func capOutput(s string, n int) (string, bool) {
	if len(s) <= n {
		return s, false
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n], true
}

// apiScriptRun is the outcome and output of a script run (never the
// script). Every read is audited.
func (s *Server) apiScriptRun(r *http.Request, u *store.User) (int, any, error) {
	id, err := apiID(r, "id")
	if err != nil {
		return 0, nil, err
	}
	run, err := s.store.ScriptRunByID(r.Context(), id)
	if err != nil {
		return 0, nil, err
	}
	by, err := s.store.ScriptRunToken(r.Context(), id)
	if err != nil {
		return 0, nil, err
	}
	if err := ownWork(r.Context(), by); err != nil {
		return 0, nil, err
	}
	d, err := s.store.Device(r.Context(), run.DeviceID)
	if err != nil || !u.SeesCustomer(d.CustomerID) || !ownToken(r.Context(), by) && d.HiddenFrom(u, run.StartedAt) {
		return 0, nil, store.ErrNotFound
	}
	out, cut := capOutput(run.Output, apiMaxOutput)
	s.audit(r, "script.output", deviceTarget(d), "script output read via API: run #%d on %q", run.ID, d.Hostname)
	ans := map[string]any{"id": run.ID, "device_id": run.DeviceID, "shell": run.Shell, "started_at": run.StartedAt,
		"duration_ms": run.Duration.Milliseconds(), "exit_code": run.ExitCode, "timed_out": run.TimedOut, "truncated": run.Truncated || cut,
		"output": out, "error": run.Error, "run_as": proto.RunAsSystem}
	if run.RunAs == proto.RunAsUser {
		// The account the agent used (empty when the script did not run).
		ans["run_as"], ans["run_as_account"] = proto.RunAsUser, run.RunAsAccount
	}
	return http.StatusOK, ans, nil
}

func (s *Server) apiAlerts(r *http.Request, u *store.User) (int, any, error) {
	f := store.AlertFilter{Open: r.URL.Query().Get("state") != "all", Limit: 1000}
	f.DeviceID, _ = strconv.ParseInt(r.URL.Query().Get("device"), 10, 64)
	list, err := s.store.Alerts(r.Context(), u, f)
	if err != nil {
		return 0, nil, err
	}
	out := []map[string]any{}
	for _, a := range list {
		out = append(out, map[string]any{"id": a.ID, "device_id": a.DeviceID, "hostname": a.Hostname, "customer": a.Customer, "site": a.Site,
			"kind": a.Kind, "key": a.Key, "severity": a.Severity, "message": a.Message, "opened_at": a.OpenedAt, "resolved_at": a.ResolvedAt, "acknowledged_by": a.AckedBy})
	}
	return http.StatusOK, out, nil
}

func (s *Server) apiSoftware(r *http.Request, u *store.User) (int, any, error) {
	list, err := s.store.SoftwarePackages(r.Context())
	if err != nil {
		return 0, nil, err
	}
	out := []map[string]any{}
	for _, p := range list {
		out = append(out, map[string]any{"id": p.ID, "name": p.Name, "version": p.Version, "file": p.FileName, "kind": p.Kind, "size": p.Size, "sha256": p.SHA256})
	}
	return http.StatusOK, out, nil
}

func (s *Server) apiSoftwareInstall(r *http.Request, u *store.User) (int, any, error) {
	id, err := apiID(r, "id")
	if err != nil {
		return 0, nil, err
	}
	p, err := s.store.SoftwarePackage(r.Context(), id)
	if err != nil {
		return 0, nil, err
	}
	var q struct {
		Devices   []int64 `json:"devices"`
		Sites     []int64 `json:"sites"`
		Customers []int64 `json:"customers"`
	}
	if err := apiBody(r, &q); err != nil {
		return 0, nil, err
	}
	ids, err := s.windowsTargets(r.Context(), u, store.ScriptTarget{Devices: q.Devices, Sites: q.Sites, Customers: q.Customers})
	if err != nil {
		return 0, nil, err
	}
	if len(ids) == 0 {
		return 0, nil, apiErr(http.StatusBadRequest, "no Windows devices among the targets")
	}
	j, err := s.packageJob(r.Context(), u.Username, p, ids)
	if err != nil {
		return 0, nil, err
	}
	s.audit(r, "job.create", "job:"+strconv.FormatInt(j.ID, 10), "install software package %q %s on %d devices (API)", p.Name, p.Version, len(ids))
	go s.DispatchJobs(context.Background()) // #nosec G118 -- the job runs after the answer
	return http.StatusAccepted, map[string]any{"job_id": j.ID, "devices": len(ids)}, nil
}

func (s *Server) apiJob(r *http.Request, u *store.User) (int, any, error) {
	id, err := apiID(r, "id")
	if err != nil {
		return 0, nil, err
	}
	j, err := s.store.Job(r.Context(), id)
	if err != nil {
		return 0, nil, err
	}
	if err := ownWork(r.Context(), j.TokenID); err != nil {
		return 0, nil, err
	}
	devs, err := s.store.JobDevices(r.Context(), id)
	if err != nil {
		return 0, nil, err
	}
	out := []map[string]any{}
	for _, d := range devs {
		if !u.SeesCustomer(d.CustomerID) || d.Before && !u.IsAdmin() && !ownToken(r.Context(), j.TokenID) {
			continue
		}
		out = append(out, map[string]any{"device_id": d.DeviceID, "hostname": d.Hostname, "status": d.Status, "exit_code": d.ExitCode, "error": d.Error})
	}
	if len(out) == 0 && !u.IsAdmin() {
		return 0, nil, store.ErrNotFound
	}
	return http.StatusOK, map[string]any{"id": j.ID, "name": j.Name, "created_by": j.CreatedBy, "created_at": j.CreatedAt, "expires_at": j.ExpiresAt, "devices": out}, nil
}

func (s *Server) apiPolicies(r *http.Request, u *store.User) (int, any, error) {
	list, err := s.store.Policies(r.Context())
	if err != nil {
		return 0, nil, err
	}
	as, err := s.store.Assignments(r.Context())
	if err != nil {
		return 0, nil, err
	}
	out := []map[string]any{}
	for _, p := range list {
		targets := []string{}
		for _, a := range as {
			if a.PolicyID == p.ID {
				targets = append(targets, a.TargetType+":"+strconv.FormatInt(a.TargetID, 10))
			}
		}
		out = append(out, map[string]any{"id": p.ID, "name": p.Name, "description": p.Description, "settings": p.Settings, "assigned_to": targets})
	}
	return http.StatusOK, out, nil
}

func (s *Server) apiPolicyAssign(r *http.Request, u *store.User) (int, any, error) {
	id, err := apiID(r, "id")
	if err != nil {
		return 0, nil, err
	}
	p, err := s.store.Policy(r.Context(), id)
	if err != nil {
		return 0, nil, err
	}
	var q struct {
		Target string `json:"target"`
	}
	if err := apiBody(r, &q); err != nil {
		return 0, nil, err
	}
	kind, tid, ok := parseTargetRef(q.Target)
	may, err := s.mayAssign(r.Context(), u, p, kind, tid)
	if err != nil {
		return 0, nil, err
	}
	if !ok || !may {
		return 0, nil, apiErr(http.StatusBadRequest, "target must be customer:ID, site:ID or device:ID")
	}
	if err := s.store.Assign(r.Context(), kind, tid, p.ID, u.Username); err != nil {
		return 0, nil, err
	}
	s.audit(r, "policy.assign", kind+":"+strconv.FormatInt(tid, 10), "assigned policy %q to %s #%d (API)", p.Name, kind, tid)
	return http.StatusOK, map[string]any{"policy_id": p.ID, "target": q.Target}, nil
}

func (s *Server) apiPolicyUnassign(r *http.Request, u *store.User) (int, any, error) {
	var q struct {
		Target string `json:"target"`
	}
	if err := apiBody(r, &q); err != nil {
		return 0, nil, err
	}
	kind, tid, ok := parseTargetRef(q.Target)
	if !ok {
		return 0, nil, apiErr(http.StatusBadRequest, "target must be customer:ID, site:ID or device:ID")
	}
	if err := s.store.Unassign(r.Context(), kind, tid, 0); err != nil {
		return 0, nil, err
	}
	s.audit(r, "policy.unassign", kind+":"+strconv.FormatInt(tid, 10), "removed the policy of %s #%d (API)", kind, tid)
	return http.StatusOK, map[string]any{"target": q.Target}, nil
}
