package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Passages into a customer's network: FullZit reaches one device there (a
// router to set up), one address and one port, through the agent of a
// computer beside it. RMMZit carries bytes only; it neither reads nor keeps
// them.
//
// Whoever had FullZit's token could reach management pages in the network
// that way, so a lot must be true at the same time, checked when a passage
// is asked for, for each connection and every few seconds while one is open
// (passageRefusal):
//   - an administrator switched passages on, for the console and, until a
//     chosen time, for the site;
//   - the connection to FullZit has the right, and its token works only from
//     FullZit's address;
//   - the target is the default gateway of the computer (the agent looks), or
//     an administrator approved this very address for this passage;
//   - the computer is no domain controller, not locked and not isolated.

const (
	settingLan       = "lan_passages"
	settingsLanPath  = "/settings/passages"
	maxLanPorts      = 20
	maxLanPerClient  = 2 // passages of a customer that wait or are open
	lanApprovalLife  = 4 * time.Hour
	lanStartTimeout  = 30 * time.Second
	maxLanSiteHours  = 72
	lanListed        = 100
	errLanNoSuchText = "This passage is not open any more."
)

// lanRecheck is how often an open connection is checked (tests shorten it).
var lanRecheck = 3 * time.Second

// lanPorts are always possible: SSH, HTTP, HTTPS.
var lanPorts = []int{22, 80, 443, 8443}

// LanSettings are the switch of the console and more ports.
type LanSettings struct {
	Enabled bool  `json:"enabled"`
	Ports   []int `json:"ports,omitempty"`
}

func (s *Server) lanSettings(ctx context.Context) (LanSettings, error) {
	var x LanSettings
	err := s.store.GetSetting(ctx, settingLan, &x)
	return x, err
}

// refusal is why a passage must not be (or go on); the text is for the API
// and the audit log.
type refusal struct{ text string }

func (r *refusal) Error() string { return r.text }

// passageRefusal checks everything that must be true for a passage besides
// its own state. A *refusal says why not; another error is the server's.
func (s *Server) passageRefusal(ctx context.Context, p *store.LanPassage) error {
	x, err := s.lanSettings(ctx)
	if err != nil {
		return err
	}
	if !x.Enabled {
		return &refusal{"passages into networks are switched off (Settings → Network passages)"}
	}
	if !slices.Contains(lanPorts, p.Port) && !slices.Contains(x.Ports, p.Port) {
		return &refusal{"the port is not allowed (Settings → Network passages)"}
	}
	if ok, err := s.store.LanTokenStill(ctx, p.TokenID); err != nil {
		return err
	} else if !ok {
		return &refusal{"the connection to FullZit may not open passages (any more), or is not tied to an address"}
	}
	d, err := s.store.Device(ctx, p.DeviceID)
	if errors.Is(err, store.ErrNotFound) {
		return &refusal{"the device was removed"}
	}
	if err != nil {
		return err
	}
	switch {
	case d.SiteID != p.SiteID:
		return &refusal{"the device was moved to another site"}
	case mayBeDC(d):
		return &refusal{"never through a domain controller"}
	case d.Locked():
		return &refusal{"the device is locked"}
	case d.Isolated:
		return &refusal{"the device is isolated"}
	case tooOldFor(d, proto.LanPassageVersion):
		return &refusal{"update the agent of this device to 0.30 or newer"}
	}
	if until, err := s.store.SiteLanUntil(ctx, d.SiteID); err != nil {
		return err
	} else if until == nil {
		return &refusal{"passages are not switched on for this site (site page → Network passages)"}
	}
	return nil
}

// apiLanToken is the token of a FullZit connection with the right.
func apiLanToken(r *http.Request) (*store.APIToken, error) {
	t := apiTokenFrom(r.Context())
	if t == nil || t.ConnectionKind != store.ConnAction || !t.LanPassage {
		return nil, apiErr(http.StatusForbidden, "only a FullZit connection with the right to reach devices in networks can do this")
	}
	if t.SourceAddress == "" {
		return nil, apiErr(http.StatusForbidden, "this connection is not tied to an address (Settings → FullZit connections)")
	}
	return t, nil
}

func passageJSON(p *store.LanPassage) map[string]any {
	return map[string]any{"id": p.ID, "device_id": p.DeviceID, "address": p.Address, "port": p.Port, "reason": p.Reason, "status": p.Status,
		"created_at": p.CreatedAt, "expires_at": p.ExpiresAt, "ended_at": p.EndedAt, "end_reason": p.EndReason, "approved_by": p.ApprovedBy,
		"connections": p.Connections, "bytes_to_device": p.BytesTo, "bytes_from_device": p.BytesFrom}
}

func lanTarget(p *store.LanPassage) string {
	if strings.Contains(p.Address, ":") {
		return "[" + p.Address + "]:" + strconv.Itoa(p.Port)
	}
	return p.Address + ":" + strconv.Itoa(p.Port)
}

func passageTarget(p *store.LanPassage) string { return "device:" + strconv.FormatInt(p.DeviceID, 10) }

// apiPassageCreate asks for a passage: open at once to the default gateway
// of the computer, waiting for an administrator for any other address.
func (s *Server) apiPassageCreate(r *http.Request, u *store.User) (int, any, error) {
	tok, err := apiLanToken(r)
	if err != nil {
		return 0, nil, err
	}
	d, err := s.apiDeviceFor(r, u)
	if err != nil {
		return 0, nil, err
	}
	var q struct {
		Address string `json:"address"`
		Port    int    `json:"port"`
		Minutes int    `json:"minutes"`
		Reason  string `json:"reason"`
	}
	if err := apiBody(r, &q); err != nil {
		return 0, nil, err
	}
	a, err := proto.CheckLanTarget(q.Address, q.Port)
	if err != nil {
		return 0, nil, apiErr(http.StatusBadRequest, "%s", err.Error())
	}
	reason := cleanNote(q.Reason)
	if q.Minutes < 1 || q.Minutes > proto.MaxLanMinutes || reason == "" {
		return 0, nil, apiErr(http.StatusBadRequest, "minutes must be 1 to %d and reason must not be empty", proto.MaxLanMinutes)
	}
	p := &store.LanPassage{DeviceID: d.ID, SiteID: d.SiteID, CustomerID: d.CustomerID, TokenID: tok.ID, CreatedBy: u.Username, Address: a.String(), Port: q.Port, Minutes: q.Minutes, Reason: reason,
		Status: store.StatusPending, ExpiresAt: s.now().Add(lanApprovalLife)}
	what := fmt.Sprintf("passage through %q to %s for %d minutes (%s)", d.Hostname, lanTarget(p), p.Minutes, reason)
	if err := s.passageRefusal(r.Context(), p); err != nil {
		var no *refusal
		if errors.As(err, &no) {
			s.audit(r, "passage.refuse", passageTarget(p), "%s refused: %s", what, no.text)
			return 0, nil, apiErr(http.StatusConflict, "%s", no.text)
		}
		return 0, nil, err
	}
	if isGateway(d, p.Address) {
		p.Status, p.ExpiresAt = store.PassageOpen, s.now().Add(time.Duration(p.Minutes)*time.Minute)
	}
	if err := s.store.AddPassage(r.Context(), p, maxLanPerClient); errors.Is(err, store.ErrTooMany) {
		return 0, nil, apiErr(http.StatusTooManyRequests, "this customer has %d passages already; end one first", maxLanPerClient)
	} else if err != nil {
		return 0, nil, err
	}
	if p.Status == store.PassageOpen {
		s.audit(r, "passage.open", passageTarget(p), "opened passage #%d: %s", p.ID, what)
		return http.StatusCreated, passageJSON(p), nil
	}
	s.audit(r, "passage.ask", passageTarget(p), "asked for passage #%d: %s; it waits for an administrator", p.ID, what)
	go s.notePassage(context.WithoutCancel(r.Context()), d, p) // #nosec G118 -- outlives the request; own timeout
	return http.StatusAccepted, passageJSON(p), nil
}

// isGateway: the inventory names the address as a default gateway. The
// agent checks it again with its live routes.
func isGateway(d *store.Device, addr string) bool {
	if d.Inventory == nil {
		return false
	}
	return slices.ContainsFunc(d.Inventory.Network, func(n proto.NetAdapter) bool { return slices.Contains(n.Gateways, addr) })
}

func (s *Server) notePassage(ctx context.Context, d *store.Device, p *store.LanPassage) {
	if ok, err := s.store.MarkOnce(ctx, "passage.mail", s.now().Truncate(5*time.Minute)); err != nil || !ok {
		return
	}
	s.mailAdmins(ctx, "RMMZit: a request waits for your approval",
		fmt.Sprintf("%s asks for a passage into the network of %s (%s), through %s:\n\n%s for %d minutes\nReason: %s\n\nIt waits for an administrator in RMMZit → Approvals, for up to 4 hours.\n",
			showControls(p.CreatedBy), showControls(d.Customer), showControls(d.Site), approvalDevice(d), lanTarget(p), p.Minutes, showControls(p.Reason)))
}

// apiPassageFor is a passage of the calling connection.
func (s *Server) apiPassageFor(r *http.Request, u *store.User) (*store.LanPassage, error) {
	tok, err := apiLanToken(r)
	if err != nil {
		return nil, err
	}
	id, err := apiID(r, "id")
	if err != nil {
		return nil, err
	}
	p, err := s.store.Passage(r.Context(), id)
	if err != nil {
		return nil, err
	}
	if p.TokenID != tok.ID || !u.SeesCustomer(p.CustomerID) {
		return nil, store.ErrNotFound
	}
	return p, nil
}

func (s *Server) apiPassage(r *http.Request, u *store.User) (int, any, error) {
	p, err := s.apiPassageFor(r, u)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, passageJSON(p), nil
}

func (s *Server) apiPassageEnd(r *http.Request, u *store.User) (int, any, error) {
	p, err := s.apiPassageFor(r, u)
	if err != nil {
		return 0, nil, err
	}
	if err := s.endPassage(r.Context(), p, u.Username, clientIP(r), store.PassageEnded, "ended by "+u.Username); err != nil {
		return 0, nil, err
	}
	if p, err = s.store.Passage(r.Context(), p.ID); err != nil {
		return 0, nil, err
	}
	return http.StatusOK, passageJSON(p), nil
}

// endPassage ends a passage with its open connections.
func (s *Server) endPassage(ctx context.Context, p *store.LanPassage, by, ip, status, reason string) error {
	done, err := s.store.EndPassage(ctx, p.ID, status, reason)
	s.lans.stop(p.ID)
	if err != nil || !done {
		return err
	}
	s.lans.drained(p.ID, 3*time.Second)
	action := "passage.end"
	if status == store.PassageRefused {
		action = "passage.refuse"
	}
	if x, err := s.store.Passage(ctx, p.ID); err == nil {
		p = x
	}
	return s.store.Audit(context.WithoutCancel(ctx), by, ip, action, passageTarget(p),
		fmt.Sprintf("passage #%d through %q to %s: %s; %d connections, %s to the device, %s from it", p.ID, p.Device, lanTarget(p), reason, p.Connections,
			formatBytes(uint64(max(p.BytesTo, 0))), formatBytes(uint64(max(p.BytesFrom, 0))))) // #nosec G115 -- not negative
}

// RunPassages ends the passages whose time is over or that must not go on
// (every half minute; open connections look themselves more often).
func (s *Server) RunPassages(ctx context.Context) {
	if err := s.store.PurgePassages(ctx); err != nil {
		s.log.Warn("passages: cannot delete old ones", "err", err)
	}
	list, err := s.store.PassagesOver(ctx)
	if err != nil {
		s.log.Warn("passages: cannot load", "err", err)
		return
	}
	for i := range list {
		reason := "its time was over"
		if list[i].Status == store.StatusPending {
			reason = "no administrator answered"
		}
		_ = s.endPassage(ctx, &list[i], "system", "", store.PassageEnded, reason)
	}
	active, err := s.store.Passages(ctx, 0, 1000)
	if err != nil {
		return
	}
	for i := range active {
		if active[i].Active() {
			_ = s.passageStill(ctx, active[i].ID)
		}
	}
}

// passageStill reports why connections of a passage must end (nil: they may
// go on). A passage that must not be any more is ended for good.
func (s *Server) passageStill(ctx context.Context, id int64) error {
	p, err := s.store.Passage(ctx, id)
	if err != nil {
		return err
	}
	if !p.Active() || !p.ExpiresAt.After(s.now()) {
		return &refusal{"the passage is not open"}
	}
	err = s.passageRefusal(ctx, p)
	var no *refusal
	if errors.As(err, &no) {
		_ = s.endPassage(ctx, p, "system", "", store.PassageEnded, no.text)
	}
	return err
}

// streamTokenStill reports why an open connection must end because of its
// token: renewed (a new secret), tied to other addresses since, or of an
// account whose sign-in method was switched off.
func (s *Server) streamTokenStill(ctx context.Context, r *http.Request, tok *store.APIToken) error {
	now, err := s.store.APITokenByID(ctx, tok.ID)
	if err != nil {
		return err
	}
	if !now.CreatedAt.Equal(tok.CreatedAt) || !tokenFromHere(r, now.SourceAddress) {
		return &refusal{"the token was changed"}
	}
	u, err := s.store.UserByID(ctx, now.UserID)
	if err != nil {
		return err
	}
	if s.signInOff(ctx, u) {
		return &refusal{"the sign-in method of the account is switched off"}
	}
	return nil
}

// ---- connections

// lanHub counts the open connections of passages and ends them.
type lanHub struct {
	mu    sync.Mutex
	conns map[int64]map[*lanConn]bool
}

type lanConn struct{ cancel context.CancelFunc }

// drained waits until the connections of a passage are gone and have
// counted their traffic (at most limit).
func (h *lanHub) drained(id int64, limit time.Duration) {
	for end := time.Now().Add(limit); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		h.mu.Lock()
		n := len(h.conns[id])
		h.mu.Unlock()
		if n == 0 {
			return
		}
	}
}

// add takes a place for a connection (nil: all are taken).
func (h *lanHub) add(id int64, cancel context.CancelFunc) *lanConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.conns[id]) >= proto.MaxLanConns {
		return nil
	}
	if h.conns == nil {
		h.conns = map[int64]map[*lanConn]bool{}
	}
	if h.conns[id] == nil {
		h.conns[id] = map[*lanConn]bool{}
	}
	c := &lanConn{cancel: cancel}
	h.conns[id][c] = true
	return c
}

func (h *lanHub) remove(id int64, c *lanConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.conns[id], c)
	if len(h.conns[id]) == 0 {
		delete(h.conns, id)
	}
}

// stop ends the open connections of a passage.
func (h *lanHub) stop(id int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for c := range h.conns[id] {
		c.cancel()
	}
}

// handlePassageStream is one TCP connection through a passage, as a
// WebSocket with binary messages. Everything is checked and the device has
// answered before the WebSocket is accepted, so a refusal is a plain HTTP
// answer.
func (s *Server) handlePassageStream(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	u, tok, ok := s.apiToken(w, r)
	if !ok {
		return
	}
	refuse := func(code int, msg string) { writeJSON(w, code, map[string]string{"error": msg}) }
	r = r.WithContext(context.WithValue(r.Context(), ctxAPITokenKey{}, tok))
	if !u.CanWrite() {
		refuse(http.StatusForbidden, "the token's role does not allow this")
		return
	}
	p, err := s.apiPassageFor(r, u)
	if err != nil {
		code, v := s.apiAnswer(r, u, func(*http.Request, *store.User) (int, any, error) { return 0, nil, err })
		writeJSON(w, code, v)
		return
	}
	if p.Status != store.PassageOpen {
		refuse(http.StatusConflict, "the passage is not open (status "+p.Status+")")
		return
	}
	if err := s.passageStill(r.Context(), p.ID); err != nil {
		var no *refusal
		if errors.As(err, &no) {
			refuse(http.StatusConflict, no.text)
			return
		}
		s.log.Error("api", "path", r.URL.Path, "err", err)
		refuse(http.StatusInternalServerError, "internal error")
		return
	}
	ctx, cancel := context.WithDeadline(context.WithoutCancel(r.Context()), time.Now().Add(p.ExpiresAt.Sub(s.now())))
	defer cancel()
	place := s.lans.add(p.ID, cancel)
	if place == nil {
		refuse(http.StatusTooManyRequests, "at most "+strconv.Itoa(proto.MaxLanConns)+" connections at a time")
		return
	}
	defer s.lans.remove(p.ID, place)

	sess := &rdSession{id: auth.RandomToken(12), token: auth.RandomToken(32), deviceID: p.DeviceID, technician: u.Username, stream: make(chan *websocket.Conn, 1), done: make(chan struct{})}
	s.rd.add(sess)
	defer func() {
		s.rd.end(sess)
		close(sess.done)
	}()
	open := proto.LanOpen{Session: sess.id, Token: sess.token, Address: p.Address, Port: p.Port, Until: p.ExpiresAt, Approved: p.Approved}
	if err := s.call(ctx, p.DeviceID, p.CreatedBy, proto.KindLanOpen, open, nil, lanStartTimeout); err != nil {
		code := http.StatusBadGateway
		if errors.Is(err, ErrOffline) {
			code = http.StatusServiceUnavailable
		}
		refuse(code, err.Error())
		return
	}
	var agent *websocket.Conn
	select {
	case agent = <-sess.stream:
	case <-time.After(lanStartTimeout):
		refuse(http.StatusGatewayTimeout, "the agent did not connect the stream")
		return
	case <-ctx.Done():
		refuse(http.StatusConflict, "the passage has ended")
		return
	}
	defer agent.CloseNow()
	client, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer client.CloseNow()
	client.SetReadLimit(proto.LanChunk)
	agent.SetReadLimit(proto.LanChunk)
	if n, err := s.store.CountPassage(ctx, p.ID, 1, 0, 0); err == nil && n == 1 {
		s.auditAs(r, p.CreatedBy, "passage.connect", passageTarget(p), "first connection of passage #%d through %q to %s", p.ID, p.Device, lanTarget(p))
	}
	go func() { // ends with the switch, the token, the time …
		t := time.NewTicker(lanRecheck)
		defer t.Stop()
		failed := 0
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				var no *refusal
				err := s.passageStill(ctx, p.ID)
				if err == nil {
					err = s.streamTokenStill(ctx, r, tok)
				}
				if err == nil {
					failed = 0
					continue
				}
				// A passing database error keeps the connection, a lasting
				// one does not: nobody could switch it off.
				if failed++; failed >= 5 || errors.As(err, &no) || errors.Is(err, store.ErrNotFound) {
					cancel()
					return
				}
			}
		}
	}()
	// While one side takes its time nobody reads the other one's answers to
	// pings: only a connection that carries nothing is pinged.
	var writing atomic.Int32
	var last atomic.Int64
	carrying := func() bool {
		return writing.Load() > 0 || time.Since(time.Unix(0, last.Load())) < 90*time.Second
	}
	keepAlive(ctx, client, carrying)
	keepAlive(ctx, agent, carrying)
	var to, from atomic.Int64
	ended := make(chan struct{}, 2)
	copyMessages := func(dst, src *websocket.Conn, n *atomic.Int64) {
		defer func() { ended <- struct{}{} }()
		for {
			typ, b, err := src.Read(ctx)
			if err != nil || typ != websocket.MessageBinary {
				return
			}
			wctx, wcancel := context.WithTimeout(ctx, 2*time.Minute)
			writing.Add(1)
			err = dst.Write(wctx, websocket.MessageBinary, b)
			last.Store(time.Now().UnixNano())
			writing.Add(-1)
			wcancel()
			if err != nil {
				return
			}
			n.Add(int64(len(b)))
		}
	}
	go copyMessages(agent, client, &to)
	go copyMessages(client, agent, &from)
	select {
	case <-ended:
	case <-ctx.Done():
	}
	stopped := ctx.Err() != nil
	// Counted before the goodbye, which may take seconds: whoever ends the
	// passage waits for the numbers (drained).
	if _, err := s.store.CountPassage(context.WithoutCancel(ctx), p.ID, 0, to.Load(), from.Load()); err != nil {
		s.log.Warn("passage: cannot count", "passage", p.ID, "err", err)
	}
	s.lans.remove(p.ID, place)
	code, why := websocket.StatusNormalClosure, "the connection ended"
	if stopped {
		code, why = websocket.StatusPolicyViolation, "the passage has ended"
	}
	_ = client.Close(code, why)
	cancel()
}
