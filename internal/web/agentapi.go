package web

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/wsmsg"
)

// Agent channel timing.
const (
	heartbeatSeconds = 60
	inventoryHours   = 12
	// An agent that sent nothing for this long is dropped.
	agentReadTimeout = 3 * heartbeatSeconds * time.Second
	// Messages read but not handled yet, per channel: the read loop goes on
	// (and so answers and receives pings) while a message is being stored. Past
	// either limit it waits, and the server sends no pings meanwhile.
	agentQueue      = 64
	agentQueueBytes = proto.MaxMessageSize
	// A message that takes longer to handle than slowMessage is logged; after
	// messageTimeout it is given up (a hanging database must not hold the
	// channel for ever).
	slowMessage    = 5 * time.Second
	messageTimeout = 2 * time.Minute
	// A message to an agent is given up when nothing moves for sendIdle, or
	// after sendMax. For lateAfterSend after a part of a large one went out,
	// a pong may be late: it comes after what the network still holds. As
	// long may a gap be in a large message that arrives.
	sendIdle      = 30 * time.Second
	sendMax       = 5 * time.Minute
	lateAfterSend = time.Minute
	// A lost inventory is asked for again at most this often per device.
	inventoryAgain = time.Hour
)

// The server pings each agent this often; a channel whose pong does not
// come within agentPingReadTimeout is closed, so a lost agent shows offline
// in at most pingEvery + agentPingReadTimeout (~75 s) instead of after
// agentReadTimeout (variables for tests).
// The timeout is set to 45s to give at least a 2× margin over the client's
// 20s ping wait (internal/agent/client.go:299), so one dropped/late ping
// does not trigger a spurious disconnect on slow or congested networks.
// See issue #46.
var (
	pingEvery            = 30 * time.Second
	agentPingReadTimeout = 45 * time.Second
)

// keepAlive pings ws in the background until ctx ends and closes it when a pong is missing
// (then it calls onMiss first, if given). The pongs are read by the
// connection's read loop. No ping while alive (may be nil) says the
// connection is in use, and a late pong is no loss then: on a slow line it
// comes after the data of a large message, and an agent before 0.27 cannot
// answer at all while it sends one.
func keepAlive(ctx context.Context, ws *websocket.Conn, alive func() bool, onMiss ...func()) {
	go pingLoop(ctx, ws, pingEvery, agentPingReadTimeout, alive, onMiss...)
}

func pingLoop(ctx context.Context, ws *websocket.Conn, every, wait time.Duration, alive func() bool, onMiss ...func()) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if alive != nil && alive() {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, wait)
		err := ws.Ping(pctx)
		cancel()
		if err != nil && ctx.Err() == nil {
			if alive != nil && alive() {
				continue
			}
			// Not when the connection was closed for another reason.
			if errors.Is(err, context.DeadlineExceeded) {
				for _, f := range onMiss {
					f()
				}
			}
			_ = ws.CloseNow()
			return
		}
	}
}

// hub keeps the open agent channels.
type hub struct {
	mu    sync.Mutex
	conns map[int64]*agentConn
	// calls are the commands waiting for a result, per device: they outlive
	// a channel, so a result sent after a reconnect still finds its call.
	calls map[int64]*callSet
	// wake is closed (and replaced) when a channel is added.
	wake chan struct{}
	// lostInv are the devices whose inventory arrived but was not stored,
	// askedInv when it was last asked for again.
	lostInv  map[int64]bool
	askedInv map[int64]time.Time
	// budgets are the message budgets of the devices: a new connection goes
	// on with what the last one left.
	budgets map[int64]*msgBudget
}

// callSet maps the IDs of a device's commands to the calls waiting for them.
type callSet struct {
	mu sync.Mutex
	m  map[string]chan proto.Result
	// stops are the commands stopped from the console that the agent may
	// still run (proto.KeepsResult) because the stop did not reach it: they
	// are stopped when the agent comes back and lists them in Hello.Resume.
	stops map[string]pendingStop
}

// pendingStop is a stop that did not reach the agent yet.
type pendingStop struct {
	id, issuer string
	until      time.Time // the agent ends the command by then anyway
}

// maxPendingStops is the most stops a device keeps (the oldest goes).
const maxPendingStops = proto.MaxResume

func newCallSet() *callSet { return &callSet{m: map[string]chan proto.Result{}} }

// addStop records a stop that may not reach the agent now.
func (cs *callSet) addStop(p pendingStop, now time.Time) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.stops == nil {
		cs.stops = map[string]pendingStop{}
	}
	for id, x := range cs.stops {
		if now.After(x.until) {
			delete(cs.stops, id)
		}
	}
	for len(cs.stops) >= maxPendingStops {
		oldest := ""
		for id, x := range cs.stops {
			if oldest == "" || x.until.Before(cs.stops[oldest].until) {
				oldest = id
			}
		}
		delete(cs.stops, oldest)
	}
	cs.stops[p.id] = p
}

// dropStop forgets a stop that reached the agent.
func (cs *callSet) dropStop(id string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	delete(cs.stops, id)
}

// takeStops returns and forgets the pending stops of the given commands
// (Hello.Resume) that are not past their time.
func (cs *callSet) takeStops(ids []string, now time.Time) []pendingStop {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	var out []pendingStop
	for _, id := range ids[:min(len(ids), proto.MaxResume)] {
		if x, ok := cs.stops[id]; ok {
			delete(cs.stops, id)
			if !now.After(x.until) {
				out = append(out, x)
			}
		}
	}
	return out
}

func (cs *callSet) add(id string, ch chan proto.Result) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	cs.m[id] = ch
}

func (cs *callSet) remove(id string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	delete(cs.m, id)
}

// busy reports whether a call waits for a result of the device.
func (cs *callSet) busy() bool {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return len(cs.m) > 0
}

func (cs *callSet) get(id string) chan proto.Result {
	if cs == nil {
		return nil
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return cs.m[id]
}

type agentConn struct {
	deviceID int64
	agentID  string
	ws       *websocket.Conn
	// ctx ends with the channel.
	ctx    context.Context
	cancel context.CancelFunc
	// gone: the connection ended; what was read before is still handled,
	// but the device is offline.
	gone atomic.Bool
	// sent notes the parts of large messages to the agent.
	sent wsmsg.Progress

	calls *callSet
	// hello is closed when the agent's hello was handled; resume then holds
	// the commands it still runs or kept a result of (Hello.Resume).
	hello  chan struct{}
	resume map[string]bool

	*msgBudget
	// Handling goroutine only (no lock): what the message being handled
	// cost, and the last metrics sample.
	charged    float64
	helloed    bool // the agent's hello was handled
	warned     time.Time
	slowLogged time.Time
	lastSample time.Time
	at         time.Time // when the message being handled was read
}

// errNoAnswer: the device is connected, but the time for the answer is up.
var errNoAnswer = errors.New("the device did not answer in time")

// ErrOffline is returned for commands to a device without a channel.
var ErrOffline = errors.New("the device is offline")

// errInterrupted: the channel dropped while a command that outlives it ran,
// and the agent that came back neither runs it nor kept its result (an
// older agent, or the agent restarted), or it did not come back in time. The
// command may still have run to its end on the device: only its result is
// missing.
var errInterrupted = errors.New("the device disconnected while the command ran; its result did not arrive")

// call sends a signed command and waits for its result. When the channel
// ends first, a command that ends with it fails with ErrOffline at once;
// one that outlives it (proto.KeepsResult) waits for the agent to come
// back and send the result.
func (s *Server) call(ctx context.Context, deviceID int64, issuer, kind string, args, out any, timeout time.Duration) error {
	c := s.hub.get(deviceID)
	if c == nil {
		return ErrOffline
	}
	if s.CommandKey == nil {
		return errors.New("the server has no command key")
	}
	raw, err := json.Marshal(args)
	if err != nil {
		return err
	}
	now := s.now()
	cmd := proto.Command{ID: auth.RandomToken(12), AgentID: c.agentID, Kind: kind, Args: raw, IssuedAt: now, Expires: now.Add(timeout), Issuer: issuer}
	sc, err := proto.Sign(s.CommandKey, cmd)
	if err != nil {
		return err
	}
	ch := make(chan proto.Result, 1)
	c.calls.add(cmd.ID, ch)
	defer c.calls.remove(cmd.ID)
	if err := c.send(ctx, proto.TypeCommand, sc); err != nil {
		return ErrOffline
	}
	return s.await(ctx, c, issuer, cmd, ch, out, timeout)
}

// await waits on ch for the result of cmd, sent on channel c.
func (s *Server) await(ctx context.Context, c *agentConn, issuer string, cmd proto.Command, ch chan proto.Result, out any, timeout time.Duration) error {
	deviceID, kind := c.deviceID, cmd.Kind
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	dropped := false // the channel the command went out on ended
	for {
		select {
		case res := <-ch:
			return result(res, out)
		case <-c.ctx.Done():
			// The result may have come right before the channel ended (an
			// agent that restarts or updates itself answers, then goes).
			if res, ok := ready(ch); ok {
				return result(res, out)
			}
			dropped = true
			if !proto.KeepsResult(kind, cmd.Args) {
				return ErrOffline
			}
			nc, err := s.hub.resumed(tctx, c, cmd.ID)
			if err == nil {
				c, dropped = nc, false // the agent still runs it: wait on the new channel
				continue
			}
			if tctx.Err() == nil {
				// A late result may have come with the new channel.
				if res, ok := ready(ch); ok {
					return result(res, out)
				}
				return errInterrupted
			}
		case <-tctx.Done():
		}
		// The time is up, or the call was cancelled.
		if errors.Is(context.Cause(ctx), errTaskCancelled) {
			// The task was cancelled: the agent stops the command too.
			var until time.Time // the command ends with the channel
			if proto.KeepsResult(kind, cmd.Args) {
				until = cmd.Expires.Add(proto.MaxCommandAge)
			}
			go s.cancelCommand(deviceID, issuer, cmd.ID, until) // #nosec G118 -- outlives the cancelled call; own timeout
			return context.Cause(ctx)
		}
		// A result that came at the last moment wins.
		if res, ok := ready(ch); ok {
			return result(res, out)
		}
		if dropped || c.ctx.Err() != nil {
			if proto.KeepsResult(kind, cmd.Args) {
				return errInterrupted
			}
			return ErrOffline
		}
		if s.hub.get(deviceID) != c {
			return ErrOffline
		}
		return errNoAnswer
	}
}

// ready returns a result already in ch, without waiting.
func ready(ch chan proto.Result) (proto.Result, bool) {
	select {
	case res := <-ch:
		return res, true
	default:
		return proto.Result{}, false
	}
}

// result is the outcome of a command from its result.
func result(res proto.Result, out any) error {
	if res.Error != "" {
		return &AgentError{Msg: res.Error}
	}
	if out != nil && len(res.Data) > 0 {
		return json.Unmarshal(res.Data, out)
	}
	return nil
}

// resumed waits for the next channel of old's device and its hello, and
// returns it when the agent still runs command id or kept its result;
// errInterrupted when it does neither, ctx's error when ctx ends first.
func (h *hub) resumed(ctx context.Context, old *agentConn, id string) (*agentConn, error) {
	for {
		h.mu.Lock()
		nc, wake := h.conns[old.deviceID], h.wake
		h.mu.Unlock()
		if nc != nil && nc != old {
			select {
			case <-nc.hello:
				if nc.resume[id] {
					return nc, nil
				}
				return nil, errInterrupted
			case <-nc.ctx.Done():
				old = nc // gone before its hello: wait for the next one
				continue
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		select {
		case <-wake:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}

// cancelCommand asks an agent to stop a command it still runs. A command
// that outlives the channel (until set: when the agent ends it anyway) is
// stopped when the agent comes back if the stop does not reach it now.
func (s *Server) cancelCommand(deviceID int64, issuer, id string, until time.Time) {
	calls := s.hub.callsOf(deviceID)
	if !until.IsZero() {
		// Recorded before the stop is sent: the agent may come back while
		// it fails.
		calls.addStop(pendingStop{id: id, issuer: issuer, until: until}, s.now())
	}
	ctx, cancel := context.WithTimeout(context.Background(), actionTimeout)
	defer cancel()
	err := s.call(ctx, deviceID, issuer, proto.KindCancel, proto.Cancel{ID: id}, nil, actionTimeout)
	var agentErr *AgentError
	if err == nil || errors.As(err, &agentErr) { // the stop reached the agent
		calls.dropStop(id)
	}
	switch {
	case err == nil:
	case agentErr == nil && !until.IsZero():
		s.log.Info("cannot stop a command on the agent now; it is stopped when the device is back", "device", deviceID, "err", err)
	default:
		s.log.Warn("cannot stop a command on the agent", "device", deviceID, "err", err)
	}
}

// stopResumed stops the commands a returning agent still runs that were
// stopped from the console while it was away.
func (s *Server) stopResumed(c *agentConn, resume []string) {
	for _, p := range c.calls.takeStops(resume, s.now()) {
		go s.cancelCommand(c.deviceID, p.issuer, p.id, p.until) // #nosec G118 -- outlives the agent's message; own timeout
	}
}

// AgentError is an error reported by the agent (file not found, access denied …).
type AgentError struct{ Msg string }

func (e *AgentError) Error() string { return e.Msg }

// deliver hands a result to the call waiting for it; false: none waits (or
// it has its result already).
func (c *agentConn) deliver(res proto.Result) bool {
	if ch := c.calls.get(res.ID); ch != nil {
		select {
		case ch <- res:
			return true
		default:
		}
	}
	return false
}

// resumeFrom records the commands a connecting agent says it still runs or
// kept the result of (Hello.Resume), lets the calls waiting for the device
// see them, and returns those the server still waits for (Welcome.Want).
func (c *agentConn) resumeFrom(ids []string) []string {
	c.resume = map[string]bool{}
	var want []string
	for _, id := range ids[:min(len(ids), proto.MaxResume)] {
		c.resume[id] = true
		if c.calls.get(id) != nil {
			want = append(want, id)
		}
	}
	if c.hello != nil {
		close(c.hello)
	}
	return want
}

func newHub() *hub {
	return &hub{conns: map[int64]*agentConn{}, calls: map[int64]*callSet{}, wake: make(chan struct{}),
		lostInv: map[int64]bool{}, askedInv: map[int64]time.Time{}}
}

// callsOf is the call set of a device (one per device, kept for the
// server's lifetime: a few bytes per device).
func (h *hub) callsOf(id int64) *callSet {
	h.mu.Lock()
	defer h.mu.Unlock()
	cs := h.calls[id]
	if cs == nil {
		cs = newCallSet()
		h.calls[id] = cs
	}
	return cs
}

// add registers a channel and closes an older one of the same device.
func (h *hub) add(c *agentConn) {
	h.mu.Lock()
	old := h.conns[c.deviceID]
	h.conns[c.deviceID] = c
	close(h.wake) // calls waiting for the device to come back
	h.wake = make(chan struct{})
	h.mu.Unlock()
	if old != nil {
		old.cancel()
		_ = old.ws.Close(websocket.StatusPolicyViolation, "replaced by a newer connection")
	}
}

// remove forgets the channel if it is still the current one.
func (h *hub) remove(c *agentConn) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conns[c.deviceID] == c {
		delete(h.conns, c.deviceID)
		return true
	}
	return false
}

// get is the open channel of a device, or nil.
func (h *hub) get(id int64) *agentConn {
	if c := h.registered(id); c != nil && !c.gone.Load() {
		return c
	}
	return nil
}

// registered is the last channel of a device, also when its connection
// ended and only the messages read before are still handled.
func (h *hub) registered(id int64) *agentConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns[id]
}

// inventoryLost records that an inventory a device sent was not stored;
// notAsked: the request for it did not go out.
func (h *hub) inventoryLost(id int64, notAsked bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.lostInv[id] = true
	if notAsked {
		delete(h.askedInv, id)
	}
}

// takeLostInventory reports whether to ask a device for its inventory again
// now (at most once per inventoryAgain: one that can never be stored must
// not make the device collect it all the time).
func (h *hub) takeLostInventory(id int64, now time.Time) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if at, ok := h.askedInv[id]; !h.lostInv[id] || (ok && now.Sub(at) < inventoryAgain) {
		return false
	}
	delete(h.lostInv, id)
	h.askedInv[id] = now
	return true
}

// Connected reports whether a device has an open channel.
func (s *Server) Connected(id int64) bool { return s.hub.get(id) != nil }

// disconnect closes the channel of a device (it was deleted).
func (s *Server) disconnect(id int64) {
	if c := s.hub.registered(id); c != nil {
		c.cancel()
		_ = c.ws.Close(websocket.StatusPolicyViolation, "device removed")
	}
}

// send sends a message to the agent.
func (c *agentConn) send(ctx context.Context, typ string, v any) error {
	return sendNoting(ctx, c.ws, typ, v, &c.sent)
}

func send(ctx context.Context, ws *websocket.Conn, typ string, v any) error {
	return sendNoting(ctx, ws, typ, v, nil)
}

func sendNoting(ctx context.Context, ws *websocket.Conn, typ string, v any, p *wsmsg.Progress) error {

	env := proto.Envelope{Type: typ}
	if v != nil {
		raw, err := json.Marshal(v)
		if err != nil {
			return err
		}
		env.Data = raw
	}
	b, err := json.Marshal(env)
	if err != nil {
		return err
	}
	wctx, cancel := context.WithTimeout(ctx, sendMax)
	defer cancel()
	return wsmsg.Write(wctx, ws, b, p, sendIdle)
}

// requestInventory asks a connected agent for a fresh inventory.
func (s *Server) requestInventory(ctx context.Context, id int64) bool {
	c := s.hub.get(id)
	return c != nil && c.send(ctx, proto.TypeInventoryRequest, nil) == nil
}

// askLostInventory asks for the inventory again when one the device sent was
// not stored.
func (s *Server) askLostInventory(ctx context.Context, c *agentConn) {
	if c.gone.Load() || !s.hub.takeLostInventory(c.deviceID, s.now()) {
		return
	}
	if c.send(ctx, proto.TypeInventoryRequest, nil) != nil {
		s.hub.inventoryLost(c.deviceID, true) // not asked: again at the next chance
	}
}

func agentError(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(proto.Error{Error: msg})
}

// peerKey is the ed25519 key of the agent's TLS client certificate. The
// TLS handshake proved that the agent holds the private key.
func peerKey(r *http.Request) ed25519.PublicKey {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil
	}
	k, _ := r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)
	return k
}

func (s *Server) handleAgentEnroll(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if until := s.guard.blockedIn(r.Context(), scopeAgent, ip); !until.IsZero() {
		agentError(w, http.StatusTooManyRequests, "too many failed enrollments from this address")
		return
	}
	pub := peerKey(r)
	if pub == nil {
		agentError(w, http.StatusUnauthorized, "an ed25519 client certificate is required")
		return
	}
	var req proto.EnrollRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, proto.MaxEnrollBody)).Decode(&req); err != nil {
		agentError(w, http.StatusBadRequest, "bad request")
		return
	}
	if req.Protocol != proto.Version {
		agentError(w, http.StatusBadRequest, "unsupported protocol version")
		return
	}
	d, err := s.store.EnrollDevice(r.Context(), req.Token, pub, req.Hostname, req.Name, req.OS, req.AgentVersion, ip)
	switch {
	case errors.Is(err, store.ErrTokenInvalid):
		s.guard.failIn(r.Context(), scopeAgent, ip, "", "enrollment token")
		s.log.Warn("agent enrollment refused", "ip", ip, "hostname", req.Hostname)
		agentError(w, http.StatusForbidden, "the enrollment token is invalid, expired or used up")
		return
	case errors.Is(err, store.ErrConflict):
		agentError(w, http.StatusConflict, "this agent key is already enrolled")
		return
	case err != nil:
		s.log.Error("enrollment failed", "err", err)
		agentError(w, http.StatusInternalServerError, "internal error")
		return
	}
	s.auditAs(r, "agent", "device.enroll", "device:"+strconv.FormatInt(d.ID, 10), "%q enrolled into site %q of %q (agent %s, %s)", d.Hostname, d.Site, d.Customer, req.AgentVersion, req.OS)
	s.log.Info("device enrolled", "device", d.ID, "hostname", d.Hostname, "site", d.Site, "ip", ip)
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(proto.EnrollResponse{AgentID: d.AgentID, DeviceID: d.ID, Customer: d.Customer, Site: d.Site, CommandKey: s.commandPub()})
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	pub := peerKey(r)
	if pub == nil {
		agentError(w, http.StatusUnauthorized, "an ed25519 client certificate is required")
		return
	}
	d, err := s.store.DeviceByKey(r.Context(), pub)
	if errors.Is(err, store.ErrNotFound) {
		agentError(w, http.StatusUnauthorized, "unknown agent; enroll it again")
		return
	}
	if err != nil {
		agentError(w, http.StatusInternalServerError, "internal error")
		return
	}
	// Connecting costs too: a loop of new connections must not get around
	// the message budget. The agent tries again after its usual pause.
	budget := s.hub.budgetOf(d.ID)
	if !budget.enter(s.now()) {
		agentError(w, http.StatusTooManyRequests, "too many connections of this device; try again later")
		return
	}
	// No context takeover: a kept compression context costs 1.2 MB per agent;
	// the server seldom writes to an agent, so a pooled compressor is enough.
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionNoContextTakeover})
	if err != nil {
		return
	}
	ws.SetReadLimit(proto.MaxMessageSize)
	ctx, cancel := context.WithCancel(context.Background())
	c := &agentConn{deviceID: d.ID, agentID: d.AgentID, ws: ws, ctx: ctx, cancel: cancel, calls: s.hub.callsOf(d.ID), hello: make(chan struct{}), msgBudget: budget}
	s.hub.add(c)
	ip := clientIP(r)
	q := newMsgQueue()
	defer func() {
		cancel()
		// What was read but not handled is lost (the agent connected again
		// meanwhile, or sent something invalid); an inventory comes only
		// twice a day, so it is asked for again.
		_ = ws.CloseNow()
		for m := range q.ch {
			if bytes.HasPrefix(m.data, inventoryPrefix) {
				s.hub.inventoryLost(d.ID, false)
			}
		}
		if s.hub.remove(c) {
			_ = s.store.AgentDisconnected(context.Background(), d.ID)
		}
		_ = ws.CloseNow()
	}()
	s.log.Info("agent connected", "device", d.ID, "hostname", d.Hostname, "ip", ip)
	var pingMissed atomic.Bool
	moved := new(wsmsg.Progress)
	late := agentPingReadTimeout
	alive := func() bool {
		return moved.Within(late) || moved.InMessage(lateAfterSend) || c.sent.Within(lateAfterSend) || q.full.Load()
	}
	keepAlive(ctx, ws, alive, func() { pingMissed.Store(true) })
	go func() {
		for {
			typ, data, err := wsmsg.Read(ctx, ws, moved, agentReadTimeout)
			if err != nil {
				c.gone.Store(true) // offline from now on; commands do not go here
				_ = ws.CloseNow()
				q.end(err)
				return
			}
			if !q.put(ctx, readMsg{typ: typ, data: data, at: s.now()}) {
				if bytes.HasPrefix(data, inventoryPrefix) {
					s.hub.inventoryLost(d.ID, false)
				}
				q.end(ctx.Err())
				return
			}
		}
	}()
	for {
		// What was read before the channel ended is still handled (an agent
		// that restarts sends its last result and goes), unless the channel
		// was cancelled: replaced by a newer one, or the device removed.
		m, ok := q.next(ctx)
		if !ok {
			// The reason of a cancelled channel is the cancellation.
			reason := "context canceled"
			if ctx.Err() == nil {
				reason = q.err.Error()
			}
			if pingMissed.Load() {
				// The server closed the channel itself: nothing came back in
				// time (a network that drops the packets, or a third party
				// that ended the connection toward the agent only).
				reason = "no answer to the server's ping within " + agentPingReadTimeout.String() + " (" + reason + ")"
			}
			s.log.Info("agent disconnected", "device", d.ID, "hostname", d.Hostname, "reason", reason)
			return
		}
		if !s.handleRead(ctx, c, d, ip, m) {
			return
		}
	}
}

// inventoryPrefix starts every inventory an agent sends.
var inventoryPrefix = []byte(`{"t":"inventory"`)

// handleRead handles one message of an agent; false: the channel was closed
// because of it.
func (s *Server) handleRead(ctx context.Context, c *agentConn, d *store.Device, ip string, m readMsg) bool {
	// Charged by size before decoding: a large message costs work even when
	// it is dropped (a result the server waits for is refunded). The budget
	// counts from when the message was read, not from when its turn came.
	now, freeID := m.at, ""
	if !c.admit(now, len(m.data)) {
		// Only a text frame can be the awaited result.
		if m.typ == websocket.MessageText {
			freeID = c.awaitedID(m.data)
		}
		if freeID == "" {
			c.dropped(s, d, now, "")
			return true
		}
	}
	if m.typ != websocket.MessageText {
		return true
	}
	var env proto.Envelope
	if err := json.Unmarshal(m.data, &env); err != nil {
		_ = c.ws.Close(websocket.StatusUnsupportedData, "bad message")
		return false
	}
	// Let in only as an awaited result: the prefix was checked, but JSON
	// takes the last of duplicate keys, so the decoded type must agree.
	if freeID != "" && !isResultFor(env, freeID) {
		_ = c.ws.Close(websocket.StatusPolicyViolation, "bad message")
		return false
	}
	if extra := typeCost(env.Type); extra > 0 && !c.take(now, extra) {
		c.dropped(s, d, now, env.Type)
		return true
	}
	c.at = m.at
	start := time.Now()
	mctx, cancel := context.WithTimeout(ctx, messageTimeout)
	err := s.agentMessage(mctx, c, d, ip, env)
	cancel()
	if err != nil {
		s.log.Warn("agent message failed", "device", d.ID, "type", env.Type, "err", err)
		if env.Type == proto.TypeInventory {
			s.hub.inventoryLost(d.ID, false)
		}
	}
	// A slow database or disk: named here, so it does not stay hidden.
	if took := time.Since(start); took > slowMessage && time.Since(c.slowLogged) > time.Minute {
		c.slowLogged = time.Now()
		s.log.Warn("storing an agent message was slow", "device", d.ID, "hostname", d.Hostname, "type", env.Type, "bytes", len(m.data), "took", took.Round(100*time.Millisecond).String())
	}
	return true
}

// readMsg is a message read from an agent, not handled yet.
type readMsg struct {
	typ  websocket.MessageType
	data []byte
	at   time.Time
}

// msgQueue holds the messages between the goroutine that reads the channel
// and the one that handles them, in order, limited in number and size.
type msgQueue struct {
	ch chan readMsg
	// bytes is the size of the messages waiting; freed tells the reader
	// that it became less.
	bytes atomic.Int64
	freed chan struct{}
	// full: the reader waits for room, so it reads no pongs either.
	full atomic.Bool
	err  error // why reading ended; set before ch is closed
}

func newMsgQueue() *msgQueue {
	return &msgQueue{ch: make(chan readMsg, agentQueue), freed: make(chan struct{}, 1)}
}

// put adds a message when there is room for it; the next one is read only
// after that (false: ctx ended).
func (q *msgQueue) put(ctx context.Context, m readMsg) bool {
	size := int64(cap(m.data))
	defer q.full.Store(false)
	for n := q.bytes.Load(); n > 0 && n+size > agentQueueBytes; n = q.bytes.Load() {
		q.full.Store(true)
		select {
		case <-q.freed:
		case <-ctx.Done():
			return false
		}
	}
	q.bytes.Add(size)
	select {
	case q.ch <- m:
		return true
	default:
	}
	q.full.Store(true)
	select {
	case q.ch <- m:
		return true
	case <-ctx.Done():
		return false
	}
}

// end tells the handling side that nothing more comes.
func (q *msgQueue) end(err error) {
	q.err = err
	close(q.ch)
}

// next is the oldest waiting message (false: none is left and reading
// ended, or ctx ended).
func (q *msgQueue) next(ctx context.Context) (readMsg, bool) {
	if ctx.Err() != nil {
		return readMsg{}, false
	}
	select {
	case m, ok := <-q.ch:
		if ok {
			q.bytes.Add(-int64(cap(m.data)))
			select {
			case q.freed <- struct{}{}:
			default:
			}
		}
		return m, ok
	case <-ctx.Done():
		return readMsg{}, false
	}
}

// agentMsg is one decoded agent message: Type and the field of that type.
type agentMsg struct {
	Type      string
	Hello     *proto.Hello
	Heartbeat *proto.Heartbeat
	Result    *proto.Result
	Patch     *proto.PatchReport
	Inventory *proto.Inventory
}

// Limits of what one agent message may hold (the rest is dropped).
const (
	maxAgentDisks    = 64
	maxStoppedAuto   = 500
	maxAgentSoftware = 5000
	maxFirewalls     = 16 // Windows has three profiles
	maxArrays        = 64
	maxAgentName     = 200 // bytes of a name (profile, disk, array)
)

// cleanFirewall keeps up to maxFirewalls profiles with names of a sane
// length: the name becomes the key of an alert.
func cleanFirewall(in []proto.Firewall) []proto.Firewall {
	if len(in) > maxFirewalls {
		in = in[:maxFirewalls]
	}
	for i := range in {
		in[i].Profile = store.CleanAlertText(in[i].Profile, maxAgentName)
	}
	return in
}

// cleanDiskHealth applies the limits to a disk health report.
func cleanDiskHealth(h *proto.DiskHealth) {
	c := func(s *string) { *s = store.CleanAlertText(*s, maxAgentName) }
	if len(h.Disks) > maxAgentDisks {
		h.Disks = h.Disks[:maxAgentDisks]
	}
	for i := range h.Disks {
		d := &h.Disks[i]
		c(&d.Model)
		c(&d.Serial)
		c(&d.Media)
		c(&d.Bus)
		c(&d.Health)
		c(&d.Status)
	}
	if len(h.Arrays) > maxArrays {
		h.Arrays = h.Arrays[:maxArrays]
	}
	for i := range h.Arrays {
		a := &h.Arrays[i]
		c(&a.Name)
		c(&a.Level)
		c(&a.Health)
		c(&a.State)
	}
	if len(h.Errors) > maxAgentDisks {
		h.Errors = h.Errors[:maxAgentDisks]
	}
	for i := range h.Errors {
		h.Errors[i] = store.CleanAlertText(h.Errors[i], 1000)
	}
}

// decodeAgentMessage decodes the data of an agent message and applies the
// limits; it touches nothing (fuzzed in FuzzDecodeAgentMessage).
func decodeAgentMessage(env proto.Envelope) (agentMsg, error) {
	m := agentMsg{Type: env.Type}
	env.Data = withoutNUL(env.Data)
	var err error
	switch env.Type {
	case proto.TypeHello:
		m.Hello = new(proto.Hello)
		err = json.Unmarshal(env.Data, m.Hello)
	case proto.TypeHeartbeat:
		m.Heartbeat = new(proto.Heartbeat)
		if err = json.Unmarshal(env.Data, m.Heartbeat); err == nil && m.Heartbeat.Metrics != nil {
			mt := m.Heartbeat.Metrics
			mt.Disks = cleanDisks(mt.Disks)
			if len(mt.StoppedAuto) > maxStoppedAuto {
				mt.StoppedAuto = mt.StoppedAuto[:maxStoppedAuto]
			}
			if len(mt.StoppedServices) > proto.MaxInventoryStopped {
				mt.StoppedServices = mt.StoppedServices[:proto.MaxInventoryStopped]
			}
			if mt.Security != nil {
				mt.Security.Firewall = cleanFirewall(mt.Security.Firewall)
			}
		}
	case proto.TypeResult:
		m.Result = new(proto.Result)
		err = json.Unmarshal(env.Data, m.Result)
	case proto.TypePatchReport:
		m.Patch = new(proto.PatchReport)
		err = json.Unmarshal(env.Data, m.Patch)
	case proto.TypeInventory:
		m.Inventory = new(proto.Inventory)
		if err = json.Unmarshal(env.Data, m.Inventory); err == nil {
			inv := m.Inventory
			inv.Firewall = cleanFirewall(inv.Firewall)
			if len(inv.Software) > maxAgentSoftware {
				inv.Software = inv.Software[:maxAgentSoftware]
			}
			if len(inv.ListeningPorts) > proto.MaxListeningPorts {
				inv.ListeningPorts = inv.ListeningPorts[:proto.MaxListeningPorts]
			}
			if len(inv.StoppedAuto) > proto.MaxInventoryStopped {
				inv.StoppedAuto = inv.StoppedAuto[:proto.MaxInventoryStopped]
			}
		}
	default:
		return m, errors.New("unknown message type " + strconv.Quote(env.Type))
	}
	return m, err
}

// maxDriveName is the length of a drive name the disk history keeps.
const maxDriveName = 100

// cleanDisks keeps up to maxAgentDisks drives, each name once (clipped as
// the disk history stores it), with sizes the database can hold.
func cleanDisks(in []proto.Disk) []proto.Disk {
	out := in[:0]
	seen := map[string]bool{}
	for _, x := range in {
		if len(out) == maxAgentDisks {
			break
		}
		if r := []rune(x.Drive); len(r) > maxDriveName {
			x.Drive = string(r[:maxDriveName])
		}
		if seen[x.Drive] {
			continue
		}
		seen[x.Drive] = true
		x.Size, x.Free = min(x.Size, math.MaxInt64), min(x.Free, math.MaxInt64)
		out = append(out, x)
	}
	return out
}

func (s *Server) agentMessage(ctx context.Context, c *agentConn, d *store.Device, ip string, env proto.Envelope) error {
	m, err := decodeAgentMessage(env)
	if err != nil {
		return err
	}
	at := c.at // when it was read: storing it may come later
	if at.IsZero() {
		at = s.now()
	}
	switch {
	case m.Hello != nil:
		// An agent says hello once per connection; more only from a broken
		// or hostile agent (each would start an update check and dispatch).
		if c.helloed {
			return nil
		}
		c.helloed = true
		h := m.Hello
		want := c.resumeFrom(h.Resume)
		err := s.store.AgentSeenAt(ctx, d.ID, h, ip, at)
		if err == nil {
			err = s.agentIsolation(ctx, d, h.Isolation)
		}
		if err != nil {
			// Without the welcome the agent would not send the results the
			// server waits for: it says hello again on a new connection.
			c.cancel()
			_ = c.ws.Close(websocket.StatusTryAgainLater, "try again")
			return err
		}
		if err := c.send(ctx, proto.TypeWelcome, proto.Welcome{DeviceID: d.ID, HeartbeatSeconds: heartbeatSeconds, InventoryHours: inventoryHours, CommandKey: s.commandPub(), Want: want}); err != nil {
			return err
		}
		s.stopResumed(c, h.Resume)
		s.askLostInventory(ctx, c)
		s.noteTry(ctx, d.ID, h)
		go s.autoUpdate(d, h.AgentVersion) // #nosec G118 -- outlives the agent's message; own timeouts inside
		// Only this device's waiting work: after a server restart hundreds
		// of agents connect within seconds.
		go func() { // #nosec G118 -- background work, not tied to this message
			ids := []int64{d.ID}
			s.dispatchJobs(context.Background(), ids)
			s.dispatchTasks(context.Background(), ids)
		}()
		return nil
	case m.Heartbeat != nil:
		hb := m.Heartbeat
		if err := s.store.AgentHeartbeatAt(ctx, d.ID, *hb, at); err != nil {
			return err
		}
		if err := s.agentIsolation(ctx, d, hb.Isolation); err != nil {
			return err
		}
		s.askLostInventory(ctx, c)
		// At most one metrics sample every 30 seconds (heartbeats come every
		// minute; more only from a broken or hostile agent).
		if hb.Metrics != nil && at.Sub(c.lastSample) >= 30*time.Second {
			c.lastSample = at
			return s.store.SaveMetricsAt(ctx, d.ID, hb.Metrics, at)
		}
		return nil
	case m.Result != nil:
		if c.deliver(*m.Result) {
			c.refund(c.charged) // the server asked for it
		}
		return nil
	case m.Patch != nil:
		return s.savePatchReport(ctx, d, m.Patch)
	case m.Inventory != nil:
		if err := s.store.AgentSeenAt(ctx, d.ID, nil, ip, at); err != nil {
			return err
		}
		return s.store.SaveInventory(ctx, d.ID, m.Inventory)
	}
	return nil
}

func (s *Server) commandPub() []byte {
	if s.CommandKey == nil {
		return nil
	}
	return s.CommandKey.Public().(ed25519.PublicKey)
}

// Message budget of one device (a token bucket): a compromised or
// broken agent must not flood the server or the database. Every message
// costs 1 plus 1 per 256 KB, taken before it is decoded; the report types
// that write much (inventory, Windows Update report) 9 more. A healthy
// agent sends a heartbeat a minute and the odd report; a result the server
// waits for (file chunks, script output) is refunded, so only results
// nobody asked for count.
const (
	agentBurst  = 100.0
	agentRefill = 2.0 // tokens per second
	// connectCost is what a new connection costs; connectRoom must be left
	// after it for the hello.
	connectCost = 5.0
	connectRoom = 5.0
)

// msgBudget is shared by the connections of a device: the end of an old one
// may still be handled while the new one is open.
type msgBudget struct {
	mu       sync.Mutex
	tokens   float64
	refilled time.Time
}

// budgetOf is the message budget of a device.
func (h *hub) budgetOf(id int64) *msgBudget {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.budgets == nil {
		h.budgets = map[int64]*msgBudget{}
	}
	if h.budgets[id] == nil {
		h.budgets[id] = &msgBudget{}
	}
	return h.budgets[id]
}

// enter charges a new connection (false: too many of them).
func (b *msgBudget) enter(now time.Time) bool {
	if !b.take(now, connectCost+connectRoom) {
		return false
	}
	b.refund(connectRoom)
	return true
}

// sizeCost is what reading a message of n bytes costs.
func sizeCost(n int) float64 { return 1 + float64(n>>18) }

// typeCost is the extra cost of a message type.
func typeCost(typ string) float64 {
	if typ == proto.TypeInventory || typ == proto.TypePatchReport {
		return 9
	}
	return 0
}

// admit charges a message of n bytes that was read, before it is decoded
// (false: drop it).
func (c *agentConn) admit(now time.Time, n int) bool {
	c.charged = sizeCost(n)
	if !c.take(now, c.charged) {
		c.charged = 0 // nothing to refund
		return false
	}
	return true
}

// refund gives the cost of a message back.
func (b *msgBudget) refund(cost float64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.tokens = min(agentBurst, b.tokens+cost)
}

// dropped logs, at most once a minute, that messages are dropped.
func (c *agentConn) dropped(s *Server, d *store.Device, now time.Time, typ string) {
	if now.Sub(c.warned) > time.Minute {
		c.warned = now
		s.log.Warn("agent sends too many messages; dropping some", "device", d.ID, "hostname", d.Hostname, "type", typ)
	}
}

// take takes cost from the budget (false: not enough left).
func (b *msgBudget) take(now time.Time, cost float64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.refilled.IsZero() {
		b.tokens = agentBurst
	} else if d := now.Sub(b.refilled).Seconds(); d > 0 {
		b.tokens = min(agentBurst, b.tokens+d*agentRefill)
	} else if d > -300 {
		now = b.refilled // a late message of the connection before: these seconds are counted
	}
	b.refilled = now
	if b.tokens < cost {
		return false
	}
	b.tokens -= cost
	return true
}

// resultPrefix starts every result an agent sends (the field order of
// proto.Envelope and proto.Result).
var resultPrefix = []byte(`{"t":"result","d":{"id":"`)

// awaited reports, without decoding the message, whether it is a result the
// server waits for: such a result passes even when the budget is used up
// (a download right after a flood of results nobody asked for). Looking at
// the start of the message costs nothing, so made-up IDs gain nothing.
func (c *agentConn) awaited(data []byte) bool { return c.awaitedID(data) != "" }

// awaitedID is the command ID of a result the server waits for, or "".
func (c *agentConn) awaitedID(data []byte) string {
	rest, ok := bytes.CutPrefix(data, resultPrefix)
	if !ok {
		return ""
	}
	id, _, ok := bytes.Cut(rest[:min(len(rest), 100)], []byte{'"'})
	if !ok {
		return ""
	}
	if c.calls.get(string(id)) == nil {
		return ""
	}
	return string(id)
}

// isResultFor: the decoded message is the result of command id.
func isResultFor(env proto.Envelope, id string) bool {
	if env.Type != proto.TypeResult {
		return false
	}
	var r struct {
		ID string `json:"id"`
	}
	return json.Unmarshal(env.Data, &r) == nil && r.ID == id
}
