package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/agent"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/web"
)

// runDisconnectAgent enrolls an agent and runs it until the test ends; it
// returns the device ID and a function that stops this agent process.
func runDisconnectAgent(t *testing.T, e *env, name string) (id int64, stop func(), start func() func()) {
	t.Helper()
	agent.ProtectDir = func(string) error { return nil }
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	e.srv.CommandKey = key
	ctx := context.Background()
	cust, _ := e.st.CreateCustomer(ctx, name, "")
	site, _ := e.st.CreateSite(ctx, cust, "Office", "", "")
	tok, _ := e.st.CreateEnrollToken(ctx, site, "", "admin", time.Hour, 1)
	url, fp := agentServer(t, e)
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
	return cfg.DeviceID, stop, start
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
	id, _, _ := runDisconnectAgent(t, e, "Reconnect Ltd")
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
	id, stop, start := runDisconnectAgent(t, e, "Drop Ltd")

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
	waitFor(t, "the agent to reconnect", func() bool { return e.srv.Connected(id) })

	// The agent process ends (and with it the install: this handler does not
	// answer, like a killed installer) and a new one starts.
	started, _ = blockingHandler(t, proto.KindChoco, proto.WingetResult{}, false)
	go func() { res <- e.srv.CallKindForTest(context.Background(), id, proto.KindChoco, 10*time.Minute) }()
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
