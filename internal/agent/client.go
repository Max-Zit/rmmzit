package agent

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/wsmsg"
)

// pinnedTLS trusts exactly the server certificate with the fingerprint
// (no certificate authorities) and presents the agent's key.
func pinnedTLS(fingerprint string, cert tls.Certificate) *tls.Config {
	want, _ := hex.DecodeString(fingerprint)
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		// The chain is checked by VerifyConnection against the pin.
		InsecureSkipVerify: true, // #nosec G402 -- certificate pinning below
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("server sent no certificate")
			}
			got := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(got[:], want) != 1 {
				return fmt.Errorf("%w (got %s)", ErrPinMismatch, hex.EncodeToString(got[:]))
			}
			return nil
		},
	}
}

func httpClient(tc *tls.Config) *http.Client {
	tr := &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: false, TLSHandshakeTimeout: 15 * time.Second,
		ResponseHeaderTimeout: 30 * time.Second, IdleConnTimeout: 90 * time.Second, Proxy: http.ProxyFromEnvironment}
	return &http.Client{Transport: tr, Timeout: 60 * time.Second}
}

// serverClient is httpClient for the enrolled agent: while the computer is
// isolated and the server name cannot be resolved, it connects to the
// server addresses the isolation allows (see fallbackDial).
func serverClient(dir, serverURL string, tc *tls.Config) *http.Client {
	hc := httpClient(tc)
	d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
	hc.Transport.(*http.Transport).DialContext = fallbackDial(dir, serverURL, d.DialContext)
	return hc
}

// Enroll registers this machine with the server using an enrollment token.
func Enroll(ctx context.Context, dir, serverURL, fingerprint, token string) (*Config, error) {
	return enroll(ctx, dir, serverURL, fingerprint, token, "")
}

func enroll(ctx context.Context, dir, serverURL, fingerprint, token, name string) (*Config, error) {
	serverURL, err := CheckServerURL(serverURL)
	if err != nil {
		return nil, err
	}
	fingerprint, err = CheckFingerprint(fingerprint)
	if err != nil {
		return nil, err
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return nil, errors.New("an enrollment token is required")
	}
	if err := EnsureDir(dir); err != nil {
		return nil, err
	}
	priv, err := LoadOrCreateKey(dir)
	if err != nil {
		return nil, err
	}
	cert, err := clientCert(priv)
	if err != nil {
		return nil, err
	}
	host, _ := os.Hostname()
	si := basicInfo()
	body, _ := json.Marshal(proto.EnrollRequest{Protocol: proto.Version, Token: token, Hostname: host, Name: strings.TrimSpace(name), OS: si.OS, AgentVersion: Version})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, serverURL+proto.PathEnroll, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "rmmzit-agent/"+Version)
	resp, err := httpClient(pinnedTLS(fingerprint, cert)).Do(req)
	if errors.Is(err, ErrPinMismatch) {
		return nil, &RefusedError{Msg: err.Error()}
	}
	if err != nil {
		return nil, fmt.Errorf("cannot reach the server: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		var e proto.Error
		msg := fmt.Sprintf("HTTP %d", resp.StatusCode)
		if json.Unmarshal(raw, &e) == nil && e.Error != "" {
			msg = e.Error
		}
		if resp.StatusCode >= 500 || resp.StatusCode == http.StatusTooManyRequests {
			return nil, fmt.Errorf("server error: %s", msg)
		}
		return nil, &RefusedError{Msg: msg}
	}
	var er proto.EnrollResponse
	if err := json.Unmarshal(raw, &er); err != nil || er.AgentID == "" {
		return nil, errors.New("unexpected answer from the server")
	}
	c := &Config{ServerURL: serverURL, Fingerprint: fingerprint, AgentID: er.AgentID, DeviceID: er.DeviceID,
		Customer: er.Customer, Site: er.Site, EnrolledAt: time.Now().UTC(), CommandKey: er.CommandKey}
	if err := c.Save(dir); err != nil {
		return nil, err
	}
	_ = os.Remove(filepath.Join(dir, pendingFile))
	markEnrolled(true)
	return c, nil
}

// ErrPinMismatch: the server is not the one the agent was told to trust.
var ErrPinMismatch = errors.New("server certificate does not match the pinned fingerprint")

// RefusedError is a definitive refusal (wrong token, wrong server); trying
// again with the same data does not help.
type RefusedError struct{ Msg string }

func (e *RefusedError) Error() string { return "enrollment refused: " + e.Msg }

// Agent runs the channel to the server.
type Agent struct {
	Dir string
	Cfg *Config
	Log *slog.Logger
	// Collect gathers the inventory (replaced in tests).
	Collect func(ctx context.Context) *proto.Inventory
	// Info returns the quick status for hello and heartbeat (tests).
	Info func() SysInfo
	// Metrics samples the machine for heartbeats (tests).
	Metrics func(ctx context.Context) *proto.Metrics

	key ed25519.PrivateKey
	// updateFailed: the last update was undone (updatefail.go).
	updateFailed atomic.Pointer[proto.UpdateFailed]
	// lastInventory survives reconnects, so a server restart does not make
	// every agent send its inventory again.
	lastInventory time.Time
	// status is published for the tray icon.
	status Status
	// patch is the Windows Update state; runCtx outlives a connection.
	patch  *patchState
	runCtx context.Context
	// measuring is set while a heartbeat measurement runs (it may outlive
	// a connection when a call hangs; no second one is started then).
	measuring atomic.Bool
	// iso is the recorded isolation (nil: none), lastIso the state reported
	// to the server, connAddr and connLocal the addresses of the current
	// connection; isoPending: the recorded isolation could not be applied
	// (isoErr says why), it is tried again.
	iso        atomic.Pointer[isolationState]
	lastIso    atomic.Pointer[proto.Isolation]
	connAddr   atomic.Pointer[netip.AddrPort]
	connLocal  atomic.Pointer[netip.Addr]
	isoPending atomic.Bool
	ntpAt      time.Time // time servers looked up while isolated (isoMu)
	isoErr     atomic.Pointer[string]
	// kept holds the commands that outlive a connection, out the connection
	// open now (nil between connections).
	kept keeper
	out  atomic.Pointer[channel]
}

// SysInfo is the cheap status sent with hello and heartbeats.
type SysInfo struct {
	OS, OSVersion, OSBuild string
	BootTime               time.Time
	LoggedOnUser           string
}

// Run connects and reconnects until ctx ends.
func (a *Agent) Run(ctx context.Context) error {
	key, err := LoadOrCreateKey(a.Dir)
	if err != nil {
		return err
	}
	a.key = key
	helperDir = a.Dir
	self = a
	updating.Store(false)
	replacing.Store(false)
	sweepRuns(a.Dir)
	a.runCtx = ctx
	for _, n := range DirNotes() {
		a.Log.Warn("data folder: " + n)
	}
	sweepXauthority(a.Dir)
	a.initPatches()
	if err := ApplyWUPolicy(a.Dir); err != nil {
		a.Log.Warn("cannot switch off the automatic Windows Update installation", "err", err)
	}
	if a.Collect == nil {
		a.Collect = CollectInventory
	}
	if a.Info == nil {
		a.Info = basicInfo
	}
	if a.Metrics == nil {
		a.Metrics = CollectMetrics
	}
	// A recorded isolation comes back before the agent connects; while
	// isolated, new server and DNS addresses are added every two minutes
	// and after every failed connection (a failed restore is tried again
	// then too).
	a.restoreIsolation(ctx)
	go a.keepIsolationLoop(ctx)
	a.updateFailed.Store(a.failedUpdate())
	backoff, unknown := 2*time.Second, false
	for ctx.Err() == nil {
		start := time.Now()
		err := a.session(ctx)
		if ctx.Err() != nil {
			return nil
		}
		if errors.Is(err, errUnknownAgent) {
			a.Log.Error("the server does not know this agent (device removed?); enroll it again", "err", err)
			// Nobody can release an isolation of a removed device.
			a.releaseUnknown()
			backoff = 10 * time.Minute
			unknown = true
		} else {
			if unknown { // only the wait after that answer is long
				backoff, unknown = 2*time.Second, false
			}
			a.Log.Warn("connection to the server lost", "err", err)
			a.keepIsolation(ctx, true, false)
			if time.Since(start) > 5*time.Minute {
				backoff = 2 * time.Second
			}
		}
		// Jitter, so many agents do not reconnect at the same moment.
		wait := backoff + time.Duration(rand.Int64N(int64(backoff/2)+1)) // #nosec G404 -- jitter only
		if !a.waitRetry(ctx, wait, err) {
			return nil
		}
		// At most about a minute and a half: after a server restart the
		// devices should be back online quickly.
		if backoff < time.Minute {
			backoff = min(backoff*2, time.Minute)
		}
	}
	return nil
}

// waitRetry waits before the next connection attempt and keeps the status
// for the tray fresh meanwhile (false: ctx ended).
func (a *Agent) waitRetry(ctx context.Context, wait time.Duration, err error) bool {
	a.publishOffline(err)
	timer := time.NewTimer(wait)
	defer timer.Stop()
	tick := time.NewTicker(StatusEvery)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-timer.C:
			return true
		case <-tick.C:
			a.publishOffline(err)
		}
	}
}

var errUnknownAgent = errors.New("unknown agent")

// serverSilent ends a read: the server says little, so this only catches
// a connection the pings did not find dead.
const serverSilent = 24 * time.Hour

// pingWait is how long the server has to answer a ping.
const pingWait = 20 * time.Second

// sendIdle: a message is given up when nothing moves for this long. For
// lateAfterSend after a part of a large one went out, the answer to a ping
// may be late: it comes after what the network still holds.
const (
	sendIdle      = time.Minute
	lateAfterSend = time.Minute
)

// sent notes when a part of a large message went out: while that goes on, a
// late answer to a ping does not mean the server is gone (one connection at
// a time, so one for the process).
var sent = new(wsmsg.Progress)

func sendMsg(ctx context.Context, ws *websocket.Conn, typ string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(proto.Envelope{Type: typ, Data: raw})
	wctx, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	return wsmsg.Write(wctx, ws, b, sent, sendIdle)
}

// session is one connection: hello, then heartbeats and inventory.
func (a *Agent) session(ctx context.Context) error {
	cert, err := clientCert(a.key)
	if err != nil {
		return err
	}
	hc := serverClient(a.Dir, a.Cfg.ServerURL, pinnedTLS(a.Cfg.Fingerprint, cert))
	hc.Timeout = 0 // the channel is long-lived
	dctx, dcancel := context.WithTimeout(ctx, 30*time.Second)
	// The isolation allows the address this connection goes to (the
	// server, or a proxy); its local address tells the network adapter.
	dctx = httptrace.WithClientTrace(dctx, &httptrace.ClientTrace{GotConn: func(ci httptrace.GotConnInfo) {
		if ap, err := netip.ParseAddrPort(ci.Conn.RemoteAddr().String()); err == nil {
			a.connAddr.Store(&ap)
		}
		if lp, err := netip.ParseAddrPort(ci.Conn.LocalAddr().String()); err == nil {
			l := lp.Addr()
			a.connLocal.Store(&l)
		}
	}})
	ws, resp, err := websocket.Dial(dctx, a.Cfg.ServerURL+proto.PathConnect, &websocket.DialOptions{
		HTTPClient: hc, HTTPHeader: http.Header{"User-Agent": {"rmmzit-agent/" + Version}},
		CompressionMode: websocket.CompressionContextTakeover,
	})
	dcancel()
	if err != nil {
		if resp != nil && resp.StatusCode == http.StatusUnauthorized {
			return errUnknownAgent
		}
		return err
	}
	defer ws.CloseNow()
	ws.SetReadLimit(proto.MaxMessageSize)
	si := a.Info()
	host, _ := os.Hostname()
	a.refreshIsolation()
	// The commands offered here; the welcome says which results to send.
	resume := a.kept.ids()
	if err := sendMsg(ctx, ws, proto.TypeHello, proto.Hello{Protocol: proto.Version, DomainController: domainController(), AgentVersion: Version, Hostname: host,
		OS: si.OS, OSVersion: si.OSVersion, OSBuild: si.OSBuild, BootTime: si.BootTime, LoggedOnUser: si.LoggedOnUser, Isolation: a.isolationReport(), Resume: resume, UpdateFailed: a.updateFailed.Load()}); err != nil {
		return err
	}
	a.Log.Info("connected to the server", "server", a.Cfg.ServerURL)
	a.publishStatus(true)
	defer a.publishStatus(false)

	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	out := &channel{ctx: sctx, ws: ws}
	a.out.Store(out)
	defer a.out.CompareAndSwap(out, nil)
	msgs := make(chan proto.Envelope, 8)
	received := new(wsmsg.Progress)
	readErr := make(chan error, 1)
	go func() {
		for {
			typ, data, err := wsmsg.Read(sctx, ws, received, serverSilent)
			if err != nil {
				readErr <- err
				return
			}
			if typ != websocket.MessageText {
				continue
			}
			var env proto.Envelope
			if json.Unmarshal(data, &env) == nil {
				select {
				case msgs <- env:
				case <-sctx.Done():
					return
				}
			}
		}
	}()

	// Pings find a dead channel (a server or network gone without a close)
	// within a minute; a missing pong closes the channel and ends Read.
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-sctx.Done():
				return
			case <-t.C:
			}
			// A large message is on its way: the connection is in use, and an
			// answer would wait behind it.
			busy := func() bool {
				return sent.Within(lateAfterSend) || received.Within(pingWait) || received.InMessage(lateAfterSend)
			}
			if busy() {
				continue
			}
			pctx, pcancel := context.WithTimeout(sctx, pingWait)
			err := ws.Ping(pctx)
			pcancel()
			if err != nil && sctx.Err() == nil {
				if busy() {
					continue
				}
				a.Log.Warn("the server does not answer pings; reconnecting", "err", err)
				_ = ws.CloseNow()
				return
			}
		}
	}()

	heartbeat := time.NewTicker(60 * time.Second)
	defer heartbeat.Stop()
	// The first heartbeat with metrics soon after connecting.
	firstBeat := time.After(FirstBeatAfter)
	inventoryEvery := 12 * time.Hour
	nextInventory := a.lastInventory.Add(inventoryEvery) // zero: right after connecting
	invTimer := time.NewTimer(5 * time.Second)
	defer invTimer.Stop()
	// Windows Update: resend the last report, scan when due.
	a.markPatchesUnsent()
	select {
	case a.patch.notify <- struct{}{}:
	default:
	}
	patchTimer := time.NewTimer(2 * time.Minute)
	defer patchTimer.Stop()
	invDone := make(chan *proto.Inventory, 1)
	collecting := false
	collect := func() {
		if collecting {
			return
		}
		collecting = true
		go func() {
			cctx, ccancel := context.WithTimeout(sctx, 5*time.Minute)
			defer ccancel()
			invDone <- a.Collect(cctx)
		}()
	}
	// Heartbeats never wait for the measurements in this loop: a call that
	// hangs (a dead drive, #28) would stop every message and the reconnect.
	// The measurement runs aside; when it takes longer than 15 s a heartbeat
	// goes out without metrics, and while it still runs the next ones too.
	beatDone := make(chan beatResult, 1)
	var slowBeat <-chan time.Time
	lastSI := si
	startBeat := func() error {
		if !a.measuring.CompareAndSwap(false, true) {
			return a.sendBeat(sctx, ws, lastSI, nil)
		}
		slowBeat = time.After(SlowBeatAfter)
		go func() {
			defer a.measuring.Store(false)
			start := time.Now()
			si := a.Info()
			m := a.safeMetrics(sctx)
			a.refreshIsolation()
			beatDone <- beatResult{si: si, m: m, took: time.Since(start)}
		}()
		return nil
	}
	for {
		select {
		case <-ctx.Done():
			_ = ws.Close(websocket.StatusNormalClosure, "agent stopping")
			return ctx.Err()
		case err := <-readErr:
			return err
		case env := <-msgs:
			switch env.Type {
			case proto.TypeWelcome:
				var w proto.Welcome
				if json.Unmarshal(env.Data, &w) == nil {
					if w.HeartbeatSeconds >= 10 && w.HeartbeatSeconds <= 3600 {
						heartbeat.Reset(time.Duration(w.HeartbeatSeconds) * time.Second)
					}
					if w.InventoryHours >= 1 && w.InventoryHours <= 24*7 {
						inventoryEvery = time.Duration(w.InventoryHours) * time.Hour
					}
					a.learnCommandKey(w.CommandKey)
					a.kept.settle(resume, w.Want)
					resume = nil // once per connection
					a.sendWanted(sctx, ws, w.Want)
				}
			case proto.TypeInventoryRequest:
				collect()
			case proto.TypeCommand:
				var sc proto.SignedCommand
				if json.Unmarshal(env.Data, &sc) == nil {
					go a.runCommand(sctx, ws, sc)
				}
			}
		case <-heartbeat.C:
			if err := startBeat(); err != nil {
				return err
			}
		case <-firstBeat:
			firstBeat = nil
			if err := startBeat(); err != nil {
				return err
			}
		case b := <-beatDone:
			slowBeat = nil
			lastSI = b.si
			if b.took > 10*time.Second {
				a.Log.Warn("collecting the metrics was slow", "took", b.took.Round(time.Second).String())
			}
			if err := a.sendBeat(sctx, ws, b.si, b.m); err != nil {
				return err
			}
		case <-slowBeat:
			slowBeat = nil
			a.Log.Warn("collecting the metrics takes longer than 15 s; heartbeat sent without them")
			if err := a.sendBeat(sctx, ws, lastSI, nil); err != nil {
				return err
			}
		case <-invTimer.C:
			if time.Now().After(nextInventory) || time.Now().Equal(nextInventory) {
				collect()
			}
			invTimer.Reset(time.Minute)
		case <-a.patch.notify:
			if r := a.pendingPatchReport(); r != nil {
				if err := sendMsg(ctx, ws, proto.TypePatchReport, r); err != nil {
					a.markPatchesUnsent()
					return err
				}
			}
		case <-patchTimer.C:
			if a.scanDue() {
				_ = a.startPatchJob(false, a.scanJob)
			}
			patchTimer.Reset(30 * time.Minute)
		case inv := <-invDone:
			collecting = false
			if err := sendMsg(ctx, ws, proto.TypeInventory, inv); err != nil {
				return err // sent after the reconnect
			}
			a.lastInventory = time.Now()
			nextInventory = a.lastInventory.Add(inventoryEvery)
			a.Log.Info("inventory sent", "software", len(inv.Software), "errors", len(inv.Errors))
		}
	}
}

// safeMetrics collects the metrics, but a failure in one measurement (for
// example a system function an older Windows lacks) costs only that
// heartbeat's metrics, never the agent.
func (a *Agent) safeMetrics(ctx context.Context) (m *proto.Metrics) {
	defer func() {
		if r := recover(); r != nil {
			a.Log.Error("collecting metrics failed", "err", r)
			m = &proto.Metrics{}
		}
	}()
	return a.Metrics(ctx)
}

// BasicOS is a fallback OS description.
func BasicOS() string { return runtime.GOOS + "/" + runtime.GOARCH }

// beatResult is one finished heartbeat measurement.
type beatResult struct {
	si   SysInfo
	m    *proto.Metrics
	took time.Duration
}

// sendBeat sends a heartbeat (m nil: without metrics).
func (a *Agent) sendBeat(ctx context.Context, ws *websocket.Conn, si SysInfo, m *proto.Metrics) error {
	a.publishStatus(true)
	return sendMsg(ctx, ws, proto.TypeHeartbeat, proto.Heartbeat{BootTime: si.BootTime, LoggedOnUser: si.LoggedOnUser, Metrics: m, Isolation: a.isolationReport()})
}

// Heartbeat timing: the first heartbeat this long after connecting, and a
// heartbeat without metrics when measuring takes longer than SlowBeatAfter
// (variables for tests).
var (
	FirstBeatAfter = 10 * time.Second
	SlowBeatAfter  = 15 * time.Second
)
