package web_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/agent"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// An update the installer took back is remembered with its reason, shown,
// and not repeated by itself; another package is tried again.
func TestFailedUpdateNotRepeated(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("the test device is a Windows machine: its agent asks for the Windows installer")
	}
	e := newEnv(t)
	e.useRealClock()
	ctx := context.Background()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	e.srv.CommandKey = key
	e.srv.DownloadsDir = t.TempDir()
	defer func(f func(string, string) error, b func(time.Time) bool) {
		agent.RunInstaller, agent.UpdateWasBlocked = f, b
	}(agent.RunInstaller, agent.UpdateWasBlocked)
	agent.UpdateWasBlocked = func(time.Time) bool { return true }
	agent.RunInstaller = func(_, log string) error {
		return os.WriteFile(log, []byte("Product: RMMZit Agent -- Error 1920. Service <RMMZitAgent> failed to start.\r\n"), 0o600)
	}
	agent.ProtectDir = func(string) error { return nil }
	cust, _ := e.st.CreateCustomer(ctx, "Files Inc", "")
	site, _ := e.st.CreateSite(ctx, cust, "HQ", "", "")
	tok, _ := e.st.CreateEnrollToken(ctx, site, "", "admin", time.Hour, 1)
	url, fp := agentServer(t, e)
	dir := t.TempDir()
	cfg, err := agent.Enroll(ctx, dir, url, fp, tok)
	if err != nil {
		t.Fatal(err)
	}
	start := func() (stop func()) {
		rctx, cancel := context.WithCancel(ctx)
		a := &agent.Agent{Dir: dir, Cfg: cfg, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
			Info:    func() agent.SysInfo { return agent.SysInfo{OS: "Windows"} },
			Collect: func(context.Context) *proto.Inventory { return &proto.Inventory{} },
			Metrics: func(context.Context) *proto.Metrics { return &proto.Metrics{} }}
		done := make(chan struct{})
		go func() { _ = a.Run(rctx); close(done) }()
		waitFor(t, "agent channel", func() bool { return e.srv.Connected(cfg.DeviceID) })
		return func() {
			cancel()
			<-done
			waitFor(t, "the end of the channel", func() bool { return !e.srv.Connected(cfg.DeviceID) })
		}
	}
	stop := start()
	admin, _ := e.setupAdmin("192.168.1.10")
	msi := func(fill string) []byte {
		return append([]byte("\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"), bytes.Repeat([]byte(fill), 500)...)
	}
	uploadPackage(t, e, admin, "rmmzit-agent-9.9.9-x64.msi", msi("one"))
	dev := "/devices/" + itoa(cfg.DeviceID)
	done := make(chan struct{})
	go func() { admin.post(dev + "/agent-update"); close(done) }() // (waits a little for the result)
	waitFor(t, "the try", func() bool { x, _ := e.st.UpdateTry(ctx, cfg.DeviceID); return x != nil })
	if x, _ := e.st.UpdateTry(ctx, cfg.DeviceID); x.Reason != "" || strings.Contains(admin2(e, admin).get(dev).body, "failed.") {
		t.Fatal("an update that has just started counts as failed")
	}
	stop()
	stop = start() // the installer went back to the old agent
	defer func() { stop() }()
	waitFor(t, "the reason", func() bool {
		x, _ := e.st.UpdateTry(ctx, cfg.DeviceID)
		return x != nil && x.Reason == proto.UpdateBlocked
	})
	<-done

	for path, want := range map[string]string{dev: "The update of the agent to version 9.9.9 failed.", "/settings/agents": "update failed", dev + "/activity": "Windows blocked the new agent"} {
		waitFor(t, path, func() bool { return strings.Contains(admin.get(path).body, want) })
	}
	d, _ := e.st.Device(ctx, cfg.DeviceID)
	tasks := func() int {
		var n int
		e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM device_tasks WHERE device_id=$1 AND kind='agent.update'`, d.ID).Scan(&n)
		return n
	}
	before := tasks()
	e.srv.AutoUpdateForTest(d)
	admin.post("/settings/agents/update-all")
	if n := tasks(); n != before {
		t.Fatalf("the failed update was repeated: %d tasks, %d before", n, before)
	}
	// The same version built again (signed, for example) is another package.
	uploadPackage(t, e, admin, "rmmzit-agent-9.9.9-x64.msi", msi("two"))
	if strings.Contains(admin.get(dev).body, "to version 9.9.9 failed") {
		t.Fatal("the new package counts as failed")
	}
	e.srv.AutoUpdateForTest(d)
	if n := tasks(); n != before+1 {
		t.Fatalf("the new package was not offered: %d tasks", n)
	}
	// An agent that reached the version ends it.
	stop() // from here on nothing but the test itself
	// What was not blocked is tried three times, a day apart.
	sum := e.srv.PackageSumForTest(d)
	if err := e.st.ClearUpdateTry(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	try := func(ago time.Duration, reason string) bool {
		t.Helper()
		e.st.Pool().Exec(ctx, `UPDATE agent_update_tries SET tried_at=now()-$2::interval, reason=$3 WHERE device_id=$1`, d.ID, ago.String(), reason)
		x, err := e.st.UpdateTry(ctx, d.ID)
		if err != nil {
			t.Fatal(err)
		}
		return !e.srv.TriedAlreadyForTest(d, x)
	}
	for i := 1; i <= 3; i++ {
		if err := e.st.SaveUpdateTry(ctx, d.ID, "9.9.9", sum); err != nil {
			t.Fatal(err)
		}
		if try(2*time.Hour, "installer") {
			t.Fatalf("try %d repeated after two hours", i)
		}
		if got := try(25*time.Hour, "installer"); got != (i < 3) {
			t.Fatalf("after try %d and a day: repeated %v", i, got)
		}
		if i == 1 && try(1000*time.Hour, proto.UpdateBlocked) {
			t.Fatal("a blocked update repeated")
		}
	}
	// An agent that names a package the server knows nothing of: the answer
	// was lost. One that names another package changes nothing.
	other := strings.Repeat("ab", 32)
	if err := e.st.ClearUpdateTry(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	n := "a1"
	hello := func(v, sha, reason string) *store.UpdateTry {
		e.srv.NoteTryForTest(d.ID, &proto.Hello{AgentVersion: v, UpdateFailed: &proto.UpdateFailed{Version: "9.9.9", SHA256: sha, Try: n, Reason: reason}})
		x, _ := e.st.UpdateTry(ctx, d.ID)
		return x
	}
	if x := hello("0.30.0", "<b>", "blocked"); x != nil {
		t.Fatalf("a bad hash was stored: %+v", x)
	}
	if x := hello("0.30.0", sum, ""); x == nil || x.Reason != "undone" || x.Tries != 1 {
		t.Fatalf("lost answer: %+v", x)
	}
	if x := hello("0.30.0", sum, "blocked"); x.Reason != "blocked" || x.Tries != 1 {
		t.Fatalf("the reason that came later: %+v", x)
	}
	if x := hello("0.30.0", sum, "blocked"); x.Tries != 1 {
		t.Fatalf("the same try counted twice: %+v", x)
	}
	n = "a2" // tried again, and that answer was lost too
	if x := hello("0.30.0", sum, "installer"); x.Reason != "installer" || x.Tries != 2 {
		t.Fatalf("the second try: %+v", x)
	}
	n = "a3" // another package, its answer lost
	if x := hello("0.30.0", other, "blocked"); x.SHA256 != other || x.Reason != "blocked" || x.Tries != 1 {
		t.Fatalf("the other package: %+v", x)
	}
	// An agent that reached the version ends it.
	if x := hello("9.9.9", sum, "blocked"); x != nil {
		t.Fatalf("still noted: %+v", x)
	}
}

// admin2 is the same browser for a request at the same time.
func admin2(e *env, c *client) *client {
	x := e.client(c.ip)
	for k, v := range c.cookies {
		x.cookies[k] = v
	}
	return x
}
