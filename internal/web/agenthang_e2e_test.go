package web_test

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/agent"
	"github.com/max-zit/rmmzit/internal/proto"
)

// A measurement that hangs (a dead DVD drive, #28) must not stop the agent:
// heartbeats go out without metrics, so the device stays online, and the
// metrics follow once the measurement returns.
func TestAgentHeartbeatWhileMeasurementHangs(t *testing.T) {
	agent.ProtectDir = func(string) error { return nil }
	oldFirst, oldSlow := agent.FirstBeatAfter, agent.SlowBeatAfter
	agent.FirstBeatAfter, agent.SlowBeatAfter = 300*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { agent.FirstBeatAfter, agent.SlowBeatAfter = oldFirst, oldSlow })

	e := newEnv(t)
	e.useRealClock()
	ctx := context.Background()
	cust, _ := e.st.CreateCustomer(ctx, "Hang Ltd", "")
	site, _ := e.st.CreateSite(ctx, cust, "Shop", "", "")
	tok, _ := e.st.CreateEnrollToken(ctx, site, "", "admin", time.Hour, 1)
	url, fp := agentServer(t, e)
	dir := t.TempDir()
	cfg, err := agent.Enroll(ctx, dir, url, fp, tok)
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	a := &agent.Agent{Dir: dir, Cfg: cfg, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Info: func() agent.SysInfo { return agent.SysInfo{OS: "Windows 11 Pro", BootTime: time.Now().Add(-time.Hour)} },
		Metrics: func(context.Context) *proto.Metrics {
			<-release // the drive does not answer
			return &proto.Metrics{CPU: 12, MemTotal: 8 << 30, MemUsed: 2 << 30}
		},
		Collect: func(c context.Context) *proto.Inventory { <-c.Done(); return &proto.Inventory{} },
	}
	runCtx, stop := context.WithCancel(ctx)
	defer stop()
	done := make(chan error, 1)
	go func() { done <- a.Run(runCtx) }()

	waitFor(t, "hello", func() bool { return e.srv.Connected(cfg.DeviceID) })
	var t0 time.Time // last seen is written right after the hello
	waitFor(t, "last seen", func() bool {
		d, err := e.st.Device(ctx, cfg.DeviceID)
		if err != nil || d.LastSeenAt == nil {
			return false
		}
		t0 = *d.LastSeenAt
		return true
	})
	waitFor(t, "a heartbeat without metrics while measuring hangs", func() bool {
		d, err := e.st.Device(ctx, cfg.DeviceID)
		return err == nil && d.LastSeenAt != nil && d.LastSeenAt.After(t0)
	})
	if m, _, _, _ := e.st.DeviceMetrics(ctx, cfg.DeviceID); m != nil {
		t.Fatalf("metrics before the measurement returned: %+v", m)
	}
	close(release)
	waitFor(t, "metrics after the measurement returned", func() bool {
		m, _, _, _ := e.st.DeviceMetrics(ctx, cfg.DeviceID)
		return m != nil && m.CPU == 12
	})
	stop()
	if err := <-done; err != nil && !strings.Contains(err.Error(), "context canceled") {
		t.Fatalf("agent: %v", err)
	}
}
