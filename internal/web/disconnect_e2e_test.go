package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/agent"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/tlsutil"
	"github.com/max-zit/rmmzit/internal/web"
)

// runDisconnectAgent enrolls an agent and runs it until the test ends; it
// returns the device ID and a function that stops this agent process. The
// agent endpoint refuses connections while *closed is true.
func runDisconnectAgent(t *testing.T, e *env, name string) (id int64, stop func(), start func() func(), closed *atomic.Bool) {
	t.Helper()
	agent.ProtectDir = func(string) error { return nil }
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	e.srv.CommandKey = key
	ctx := context.Background()
	cust, _ := e.st.CreateCustomer(ctx, name, "")
	site, _ := e.st.CreateSite(ctx, cust, "Office", "", "")
	tok, _ := e.st.CreateEnrollToken(ctx, site, "", "admin", time.Hour, 1)
	closed = new(atomic.Bool)
	url, fp := gatedAgentServer(t, e, closed)
	dir := t.TempDir()
	cfg, err := agent.Enroll(ctx, dir, url, fp, tok)
	if err != nil {
		t.Fatal(err)
	}
	start = func() func() {
		a := &agent.Agent{Dir: dir, Cfg: cfg, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Info:    func() agent.SysInfo { return agent.SysInfo{OS: "Windows 11 Pro", BootTime: time.Now().Add(-time.Hour)} },
			Metrics: func(context.Context) *proto.Metrics { return &proto.Metrics{} },
			Collect: func(context.Context) *proto.Inventory { return &proto.Inventory{} },
		}
		runCtx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { _ = a.Run(runCtx); close(done) }()
		return func() { stop(); <-done }
	}
	stop = start()
	t.Cleanup(stop)
	waitFor(t, "the agent to connect", func() bool { return e.srv.Connected(cfg.DeviceID) })
	return cfg.DeviceID, stop, start, closed
}

// gatedAgentServer is agentServer, but its endpoint refuses connections
// while *closed is true (a network that is down).
func gatedAgentServer(t *testing.T, e *env, closed *atomic.Bool) (url, fingerprint string) {
	t.Helper()
	certPEM, keyPEM, err := tlsutil.SelfSigned("test agent endpoint", 1)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	h := e.srv.AgentHandler()
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if closed.Load() {
			http.Error(w, "unreachable", http.StatusServiceUnavailable)
			return
		}
		h.ServeHTTP(w, r)
	}))
	ts.TLS = tlsutil.AgentServerConfig(cert)
	ts.StartTLS()
	t.Cleanup(ts.Close)
	return ts.URL, tlsutil.Fingerprint(cert)
}

// blockingHandler replaces the handler of kind until the test ends: it
// signals started and answers when release is called (or, with honourCtx,
// when its ctx ends).
func blockingHandler(t *testing.T, kind string, answer any, honourCtx bool) (started chan struct{}, release func()) {
	started = make(chan struct{}, 4)
	free := make(chan struct{})
	var once sync.Once
	release = func() { once.Do(func() { close(free) }) }
	old := agent.SetHandler(kind, func(ctx context.Context, _ json.RawMessage) (any, error) {
		started <- struct{}{}
		done := ctx.Done()
		if !honourCtx {
			done = nil
		}
		select {
		case <-free:
			return answer, nil
		case <-done:
			return nil, ctx.Err()
		}
	})
	t.Cleanup(func() { release(); agent.SetHandler(kind, old) })
	return started, release
}

// L4: an install whose connection drops keeps running on the agent and its
// result reaches the waiting call after the reconnect, whether it finished
// while the agent was away or after it came back.
func TestInstallResultAfterReconnect(t *testing.T) {
	e := newEnv(t)
	e.useRealClock()
	id, _, _, _ := runDisconnectAgent(t, e, "Reconnect Ltd")
	for _, finishWhileAway := range []bool{false, true} {
		started, release := blockingHandler(t, proto.KindUninstall, proto.UninstallResult{}, true)
		res := make(chan error, 1)
		go func() { res <- e.srv.CallKindForTest(context.Background(), id, proto.KindUninstall, time.Minute) }()
		waitStarted(t, started, res)
		e.srv.DropAgentForTest(id)
		if finishWhileAway {
			release()
		}
		waitFor(t, "the device to go offline", func() bool { return !e.srv.Connected(id) })
		waitFor(t, "the agent to reconnect", func() bool { return e.srv.Connected(id) })
		if !finishWhileAway {
			release()
		}
		select {
		case err := <-res:
			if err != nil {
				t.Fatalf("finished while away %v: %v", finishWhileAway, err)
			}
		case <-time.After(30 * time.Second):
			t.Fatalf("finished while away %v: no result after the reconnect", finishWhileAway)
		}
	}
}

// L4: a short command ends with the channel at once (ErrOffline), not after
// its full time limit; an install lost with the agent (an agent restart, or
// an older agent) ends as interrupted when the agent is back.
func TestDisconnectEndsCallsAtOnce(t *testing.T) {
	e := newEnv(t)
	e.useRealClock()
	id, stop, start, _ := runDisconnectAgent(t, e, "Drop Ltd")

	started, _ := blockingHandler(t, proto.KindSvcList, []proto.Service{}, true)
	res := make(chan error, 1)
	go func() { res <- e.srv.CallKindForTest(context.Background(), id, proto.KindSvcList, 10*time.Minute) }()
	waitStarted(t, started, res)
	e.srv.DropAgentForTest(id)
	select {
	case err := <-res:
		if !errors.Is(err, web.ErrOffline) {
			t.Fatalf("short command after a drop: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("a short command waited on after its channel dropped")
	}
	// The dropped channel counts as connected until its read loop ends.
	waitFor(t, "the device to go offline", func() bool { return !e.srv.Connected(id) })
	waitFor(t, "the agent to reconnect", func() bool { return e.srv.Connected(id) })

	// The agent process ends (and with it the install: this handler does not
	// answer, like a killed installer) and a new one starts.
	started, _ = blockingHandler(t, proto.KindChoco, proto.WingetResult{}, false)
	go func() {
		res <- e.srv.CallArgsForTest(context.Background(), id, proto.KindChoco, proto.Choco{Action: proto.ChocoInstall, ID: "git"}, 10*time.Minute)
	}()
	waitStarted(t, started, res)
	stop()
	waitFor(t, "the device to go offline", func() bool { return !e.srv.Connected(id) })
	stop = start()
	t.Cleanup(stop)
	select {
	case err := <-res:
		if !errors.Is(err, web.ErrInterruptedForTest) {
			t.Fatalf("install lost with the agent: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("an install lost with the agent waited on after the agent came back")
	}
}

// waitStarted waits until the agent runs the command (the call must not end
// before).
func waitStarted(t *testing.T, started chan struct{}, res chan error) {
	t.Helper()
	select {
	case <-started:
	case err := <-res:
		t.Fatalf("the call ended before the command started: %v", err)
	case <-time.After(30 * time.Second):
		t.Fatal("the command did not start on the agent")
	}
}

// R2: an install stopped from the console while the device is offline is
// stopped when the agent comes back and still runs it.
func TestStopWhileOfflineReachesAgent(t *testing.T) {
	e := newEnv(t)
	e.useRealClock()
	id, _, _, closed := runDisconnectAgent(t, e, "Stop Later Ltd")
	started := make(chan struct{}, 1)
	stopped := make(chan error, 1)
	old := agent.SetHandler(proto.KindPackageInstall, func(ctx context.Context, _ json.RawMessage) (any, error) {
		started <- struct{}{}
		select {
		case <-ctx.Done():
			stopped <- ctx.Err()
			return nil, ctx.Err()
		case <-time.After(time.Minute):
			stopped <- nil
			return proto.PackageResult{OK: true}, nil
		}
	})
	t.Cleanup(func() { agent.SetHandler(proto.KindPackageInstall, old) })

	ctx, stopTask := web.TaskCtxForTest()
	res := make(chan error, 1)
	go func() { res <- e.srv.CallKindForTest(ctx, id, proto.KindPackageInstall, 5*time.Minute) }()
	waitStarted(t, started, res)
	closed.Store(true) // the network is down
	e.srv.DropAgentForTest(id)
	waitFor(t, "the device to go offline", func() bool { return !e.srv.Connected(id) })
	stopTask()
	select {
	case err := <-res:
		if err == nil {
			t.Fatal("the stopped task reported success")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the stopped task did not end")
	}
	waitFor(t, "the stop to wait for the device", func() bool { return e.srv.PendingStopsForTest(id) == 1 })
	select {
	case err := <-stopped:
		t.Fatalf("the install ended while the device was away: %v", err)
	default:
	}
	closed.Store(false)
	select {
	case err := <-stopped:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("the install was not stopped after the reconnect: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the install was not stopped after the reconnect")
	}
	waitFor(t, "the stop to be done", func() bool { return e.srv.PendingStopsForTest(id) == 0 })
}
