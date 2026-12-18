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
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Agent channel timing.
const (
	heartbeatSeconds = 60
	inventoryHours   = 12
	// An agent that sent nothing for this long is dropped.
	agentReadTimeout = 3 * heartbeatSeconds * time.Second
	// The server pings each agent this often; a channel whose pong does not
	// come within pingTimeout is closed, so a lost agent shows offline in
	// under a minute instead of after agentReadTimeout.
	pingEvery   = 30 * time.Second
	pingTimeout = 15 * time.Second
)

// keepAlive pings ws until ctx ends and closes it when a pong is missing.
// The pongs are read by the connection's read loop.
func keepAlive(ctx context.Context, ws *websocket.Conn) {
	t := time.NewTicker(pingEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		pctx, cancel := context.WithTimeout(ctx, pingTimeout)
		err := ws.Ping(pctx)
		cancel()
		if err != nil && ctx.Err() == nil {
			_ = ws.CloseNow()
			return
		}
	}
}

// hub keeps the open agent channels.
type hub struct {
	mu    sync.Mutex
	conns map[int64]*agentConn
}

type agentConn struct {
	deviceID int64
	agentID  string
	ws       *websocket.Conn
	cancel   context.CancelFunc

	mu      sync.Mutex
	pending map[string]chan proto.Result

	// Read loop only (no lock): the message budget, what the message being
	// handled cost, and the last metrics sample.
	tokens     float64
	refilled   time.Time
	charged    float64
	helloed    bool // the agent's hello was handled
	warned     time.Time
	lastSample time.Time
}

// ErrOffline is returned for commands to a device without a channel.
var ErrOffline = errors.New("the device is offline")

// call sends a signed command and waits for its result.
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
	c.mu.Lock()
	c.pending[cmd.ID] = ch
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		delete(c.pending, cmd.ID)
		c.mu.Unlock()
	}()
	if err := send(ctx, c.ws, proto.TypeCommand, sc); err != nil {
		return ErrOffline
	}
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	select {
	case res := <-ch:
		if res.Error != "" {
			return &AgentError{Msg: res.Error}
		}
		if out != nil && len(res.Data) > 0 {
			return json.Unmarshal(res.Data, out)
		}
		return nil
	case <-tctx.Done():
		if errors.Is(context.Cause(ctx), errTaskCancelled) {
			// The task was cancelled: the agent stops the command too.
			go s.cancelCommand(deviceID, issuer, cmd.ID) // #nosec G118 -- outlives the cancelled call; own timeout
			return context.Cause(ctx)
		}
		if s.hub.get(deviceID) != c {
			return ErrOffline
		}
		return errors.New("the device did not answer in time")
	}
}

// cancelCommand asks an agent to stop a command it still runs.
func (s *Server) cancelCommand(deviceID int64, issuer, id string) {
	ctx, cancel := context.WithTimeout(context.Background(), actionTimeout)
	defer cancel()
	if err := s.call(ctx, deviceID, issuer, proto.KindCancel, proto.Cancel{ID: id}, nil, actionTimeout); err != nil {
		s.log.Warn("cannot stop a command on the agent", "device", deviceID, "err", err)
	}
}

// AgentError is an error reported by the agent (file not found, access denied …).
type AgentError struct{ Msg string }

func (e *AgentError) Error() string { return e.Msg }

// deliver hands a result to the call waiting for it; false: none waits (or
// it has its result already).
func (c *agentConn) deliver(res proto.Result) bool {
	c.mu.Lock()
	ch := c.pending[res.ID]
	c.mu.Unlock()
	if ch != nil {
		select {
		case ch <- res:
			return true
		default:
		}
	}
	return false
}

func newHub() *hub { return &hub{conns: map[int64]*agentConn{}} }

// add registers a channel and closes an older one of the same device.
func (h *hub) add(c *agentConn) {
	h.mu.Lock()
	old := h.conns[c.deviceID]
	h.conns[c.deviceID] = c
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

func (h *hub) get(id int64) *agentConn {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.conns[id]
}

// Connected reports whether a device has an open channel.
func (s *Server) Connected(id int64) bool { return s.hub.get(id) != nil }

// disconnect closes the channel of a device (it was deleted).
func (s *Server) disconnect(id int64) {
	if c := s.hub.get(id); c != nil {
		c.cancel()
		_ = c.ws.Close(websocket.StatusPolicyViolation, "device removed")
	}
}

func send(ctx context.Context, ws *websocket.Conn, typ string, v any) error {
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
	wctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	return ws.Write(wctx, websocket.MessageText, b)
}

// requestInventory asks a connected agent for a fresh inventory.
func (s *Server) requestInventory(ctx context.Context, id int64) bool {
	c := s.hub.get(id)
	return c != nil && send(ctx, c.ws, proto.TypeInventoryRequest, nil) == nil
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
	// No context takeover: a kept compression context costs 1.2 MB per agent;
	// the server seldom writes to an agent, so a pooled compressor is enough.
	ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionNoContextTakeover})
	if err != nil {
		return
	}
	ws.SetReadLimit(proto.MaxMessageSize)
	ctx, cancel := context.WithCancel(context.Background())
	c := &agentConn{deviceID: d.ID, agentID: d.AgentID, ws: ws, cancel: cancel, pending: map[string]chan proto.Result{}}
	s.hub.add(c)
	ip := clientIP(r)
	defer func() {
		cancel()
		if s.hub.remove(c) {
			_ = s.store.AgentDisconnected(context.Background(), d.ID)
		}
		_ = ws.CloseNow()
	}()
	s.log.Info("agent connected", "device", d.ID, "hostname", d.Hostname, "ip", ip)
	go keepAlive(ctx, ws)
	for {
		rctx, rcancel := context.WithTimeout(ctx, agentReadTimeout)
		typ, data, err := ws.Read(rctx)
		rcancel()
		if err != nil {
			s.log.Info("agent disconnected", "device", d.ID, "hostname", d.Hostname, "reason", err.Error())
			return
		}
		// Charged by size before decoding: a large message costs work even
		// when it is dropped (a result the server waits for is refunded).
		now := s.now()
		freeID := ""
		if !c.admit(now, len(data)) {
			// Only a text frame can be the awaited result.
			if typ == websocket.MessageText {
				freeID = c.awaitedID(data)
			}
			if freeID == "" {
				c.dropped(s, d, now, "")
				continue
			}
		}
		if typ != websocket.MessageText {
			continue
		}
		var env proto.Envelope
		if err := json.Unmarshal(data, &env); err != nil {
			_ = ws.Close(websocket.StatusUnsupportedData, "bad message")
			return
		}
		// Let in only as an awaited result: the prefix was checked, but JSON
		// takes the last of duplicate keys, so the decoded type must agree.
		if freeID != "" && !isResultFor(env, freeID) {
			_ = ws.Close(websocket.StatusPolicyViolation, "bad message")
			return
		}
		if extra := typeCost(env.Type); extra > 0 && !c.take(now, extra) {
			c.dropped(s, d, now, env.Type)
			continue
		}
		if err := s.agentMessage(ctx, c, d, ip, env); err != nil {
			s.log.Warn("agent message failed", "device", d.ID, "type", env.Type, "err", err)
		}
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
)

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
		}
	case proto.TypeResult:
		m.Result = new(proto.Result)
		err = json.Unmarshal(env.Data, m.Result)
	case proto.TypePatchReport:
		m.Patch = new(proto.PatchReport)
		err = json.Unmarshal(env.Data, m.Patch)
	case proto.TypeInventory:
		m.Inventory = new(proto.Inventory)
		if err = json.Unmarshal(env.Data, m.Inventory); err == nil && len(m.Inventory.Software) > maxAgentSoftware {
			m.Inventory.Software = m.Inventory.Software[:maxAgentSoftware]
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
	switch {
	case m.Hello != nil:
		// An agent says hello once per connection; more only from a broken
		// or hostile agent (each would start an update check and dispatch).
		if c.helloed {
			return nil
		}
		c.helloed = true
		h := m.Hello
		if err := s.store.AgentSeen(ctx, d.ID, h, ip); err != nil {
			return err
		}
		if err := s.agentIsolation(ctx, d, h.Isolation); err != nil {
			return err
		}
		if err := send(ctx, c.ws, proto.TypeWelcome, proto.Welcome{DeviceID: d.ID, HeartbeatSeconds: heartbeatSeconds, InventoryHours: inventoryHours, CommandKey: s.commandPub()}); err != nil {
			return err
		}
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
		if err := s.store.AgentHeartbeat(ctx, d.ID, *hb); err != nil {
			return err
		}
		if err := s.agentIsolation(ctx, d, hb.Isolation); err != nil {
			return err
		}
		// At most one metrics sample every 30 seconds (heartbeats come every
		// minute; more only from a broken or hostile agent).
		if now := s.now(); hb.Metrics != nil && now.Sub(c.lastSample) >= 30*time.Second {
			c.lastSample = now
			return s.store.SaveMetrics(ctx, d.ID, hb.Metrics)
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
		if err := s.store.AgentSeen(ctx, d.ID, nil, ip); err != nil {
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

// Message budget of one agent channel (a token bucket): a compromised or
// broken agent must not flood the server or the database. Every message
// costs 1 plus 1 per 256 KB, taken before it is decoded; the report types
// that write much (inventory, Windows Update report) 9 more. A healthy
// agent sends a heartbeat a minute and the odd report; a result the server
// waits for (file chunks, script output) is refunded, so only results
// nobody asked for count.
const (
	agentBurst  = 100.0
	agentRefill = 2.0 // tokens per second
)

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
func (c *agentConn) refund(cost float64) { c.tokens = min(agentBurst, c.tokens+cost) }

// dropped logs, at most once a minute, that messages are dropped.
func (c *agentConn) dropped(s *Server, d *store.Device, now time.Time, typ string) {
	if now.Sub(c.warned) > time.Minute {
		c.warned = now
		s.log.Warn("agent sends too many messages; dropping some", "device", d.ID, "hostname", d.Hostname, "type", typ)
	}
}

// take takes cost from the budget of the channel (false: not enough left).
func (c *agentConn) take(now time.Time, cost float64) bool {
	if c.refilled.IsZero() {
		c.tokens = agentBurst
	} else if d := now.Sub(c.refilled).Seconds(); d > 0 {
		c.tokens = min(agentBurst, c.tokens+d*agentRefill)
	}
	c.refilled = now
	if c.tokens < cost {
		return false
	}
	c.tokens -= cost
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
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pending[string(id)] == nil {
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
