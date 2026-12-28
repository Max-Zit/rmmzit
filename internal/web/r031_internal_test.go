package web

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/testdb"
)

// Findings of the check before 0.31.

func newStoreServer(t *testing.T) (*Server, *store.Store) {
	t.Helper()
	st, err := store.Open(context.Background(), testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	if err := st.UseSecretKey(bytes.Repeat([]byte{3}, 32)); err != nil {
		t.Fatal(err)
	}
	s, err := New(context.Background(), st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return s, st
}

// The night's backup is made also when the console was off at that hour, on
// the day the clock skips it, and after one made by hand the evening before.
func TestBackupDue(t *testing.T) {
	loc, err := time.LoadLocation("Europe/Belgrade")
	if err != nil {
		t.Skip(err)
	}
	at := func(day, h, m int) time.Time { return time.Date(2027, 3, day, h, m, 0, 0, loc) }
	b := BackupSettings{Enabled: true, Hour: 2}
	for _, c := range []struct {
		what      string
		last, now time.Time
		want      bool
	}{
		{"the hour", at(9, 2, 0), at(10, 2, 0), true},
		{"before the hour", at(9, 2, 0), at(10, 1, 59), false},
		{"done", at(10, 2, 0), at(10, 2, 1), false},
		{"done, later that day", at(10, 2, 0), at(10, 23, 0), false},
		{"console was off", at(9, 2, 0), at(10, 9, 30), true},
		{"by hand the evening before", at(9, 21, 0), at(10, 2, 0), true},
		{"by hand after midnight", at(10, 0, 30), at(10, 2, 0), true},
		{"the clock skips the hour", at(27, 2, 0), time.Date(2027, 3, 28, 3, 0, 0, 0, loc), true},
		{"just switched on in the afternoon", time.Time{}, at(10, 15, 0), false},
		{"just switched on, at the hour", time.Time{}, at(10, 2, 10), true},
	} {
		b.LastRun = c.last
		if got := backupDue(b, c.now); got != c.want {
			t.Errorf("%s: due %v", c.what, got)
		}
	}
}

// Neither the page nor the log shows the address of a channel, which is a
// secret for Slack and Teams.
func TestChannelErrorHidesAddress(t *testing.T) {
	s, st := newStoreServer(t)
	c := Channel{ID: "x", Name: "x", Kind: ChannelSlack, URL: st.SealSecret("settings.channel.url.x", "http://127.0.0.1:1/services/T000/B000/SecretPart")}
	err := s.postChannel(context.Background(), c, []alertEvent{{Event: "test"}})
	if err == nil || strings.Contains(err.Error(), "SecretPart") || !strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("%v", err)
	}
}

// What was done is recorded also when the browser went away, and a lost
// answer is recorded as not known.
func TestAuditAfterDisconnect(t *testing.T) {
	s, st := newStoreServer(t)
	ctx, cancel := context.WithCancel(context.Background())
	r := httptest.NewRequest(http.MethodPost, "http://cz.test/x", nil).WithContext(ctx)
	cancel()
	s.auditTry(r, ErrOffline, "file.delete", "device:1", "deleted %s", "C:\\100%")
	s.auditTry(r, os.ErrPermission, "file.delete", "device:1", "deleted %s", "D:")
	list, err := st.AuditEntries(context.Background(), store.AuditFilter{Limit: 10})
	if err != nil || len(list) != 2 || !strings.Contains(list[1].Detail, "C:\\100%: result not known") || !strings.Contains(list[0].Detail, "D:: failed: permission") {
		t.Fatalf("%v %+v", err, list)
	}
}

// The diagnostics file holds no script and no output, as it says.
func TestDiagnosticsWithoutScripts(t *testing.T) {
	s, st := newStoreServer(t)
	ctx := context.Background()
	if err := st.Audit(ctx, "a", "10.0.0.1", "script.run", "device:1", "ran a script on \"PC\"\n--- script ---\nWrite-Host hidden-body\n--- output ---\nhidden-output"); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	if err := s.diagAudit(ctx, &b); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(b.String(), "hidden") || !strings.Contains(b.String(), "script not included") {
		t.Fatal(b.String())
	}
}

// A database that does not answer switches nothing on and erases nothing.
func TestSettingsWithoutDatabase(t *testing.T) {
	s, st := newStoreServer(t)
	st.Close()
	ctx := context.Background()
	if x := s.Remote(ctx); x.Clipboard || x.ReadOnlyView || !x.ShowNotice {
		t.Errorf("remote desktop settings %+v", x)
	}
	if _, err := s.loadChannels(ctx); err == nil {
		t.Error("no error for the channels")
	}
}

func TestCertificateNeedsRenewal(t *testing.T) {
	c := testConsoleTLS(t, "rmm.example.com")
	if c.NeedsRenewal("rmm.example.com") {
		t.Error("a good certificate is renewed")
	}
	if !c.NeedsRenewal("new.example.com") {
		t.Error("a certificate for another name is kept")
	}
	if err := os.WriteFile(c.uploadedFile(), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if !c.NeedsRenewal("rmm.example.com") {
		t.Error("an uploaded certificate is kept after the change to Let's Encrypt")
	}
}

// Looking at the throttled users changes no counter, and a failed block
// keeps what was counted.
func TestGuardCounters(t *testing.T) {
	now := time.Now()
	s, st := newStoreServer(t)
	g := newLoginGuard(st, func() time.Time { return now })
	old := now.Add(-24 * time.Hour)
	g.users["ana"] = []time.Time{old, now, now}
	s.guard = g
	g.throttledUsers(context.Background())
	n := 0
	for _, x := range g.users["ana"] {
		if x.Equal(now) {
			n++
		}
	}
	if n != 2 {
		t.Errorf("%d fresh failures, want 2", n)
	}
	st.Close()
	limit := DefaultSecurity.MaxAttempts
	for range limit {
		g.fail(context.Background(), "192.0.2.9", "", "x")
	}
	if len(g.ips["192.0.2.9"]) != limit {
		t.Errorf("%d failures left after the block could not be stored, want %d", len(g.ips["192.0.2.9"]), limit)
	}
}

func testConsoleTLS(t *testing.T, name string) *ConsoleTLS {
	t.Helper()
	now := time.Now()
	sc, sk := testCert(t, []string{"self.local"}, now.Add(-time.Hour), now.Add(time.Hour))
	self, err := tls.X509KeyPair(sc, sk)
	if err != nil {
		t.Fatal(err)
	}
	ct := NewConsoleTLS(t.TempDir(), self, slog.New(slog.NewTextHandler(io.Discard, nil)))
	c, k := testCert(t, []string{name}, now.Add(-time.Hour), now.Add(60*24*time.Hour))
	if err := ct.Install(c, k); err != nil {
		t.Fatal(err)
	}
	return ct
}

// An automatic installation that ended after its window restarts the
// computer in the next window, once.
func TestLateRestart(t *testing.T) {
	e := newRestartEnv(t)
	p := &store.Policy{Name: "Night", Settings: []byte(`{"updates":{"mode":"all","restart_mode":"auto","in_window":true},"maintenance":{"windows":[{"days":[0,1,2,3,4,5,6],"start":1320,"hours":2}]}}`), UpdatedBy: "admin"}
	if err := e.st.SavePolicy(e.ctx, p); err != nil {
		t.Fatal(err)
	}
	e.pid = p.ID
	d := e.device("late")
	e.srv.hub.mu.Lock()
	e.srv.hub.conns[d.ID] = &agentConn{deviceID: d.ID, ctx: e.ctx}
	e.srv.hub.mu.Unlock()
	run := proto.PatchInstallRun{By: "automatic", Started: dec(14, 23, 50), Finished: dec(15, 2, 0), RebootRequired: true, Result: 2}
	report := func(run proto.PatchInstallRun) {
		if _, err := e.st.SavePatchReport(e.ctx, d.ID, &proto.PatchReport{State: proto.PatchIdle, ScannedAt: e.now, RebootRequired: true, Install: &run}); err != nil {
			t.Fatal(err)
		}
	}
	e.setNow(dec(15, 2, 10))
	report(run)
	for _, c := range []struct {
		what string
		at   time.Time
		want int
	}{{"right after it", dec(15, 2, 10), 0}, {"in the afternoon", dec(15, 15, 0), 0}, {"too late in the window", dec(15, 23, 55), 0}, {"the next window", dec(16, 22, 1), 1}, {"a minute later", dec(16, 22, 2), 1}, {"the window after", dec(17, 22, 1), 1}} {
		e.setNow(c.at)
		e.srv.RunPatchSchedule(e.ctx) // nothing to install: the restart is free
		e.at(c.at)
		if n := e.restarts(d); n != c.want {
			t.Fatalf("%s: %d restarts, want %d", c.what, n, c.want)
		}
	}
	// One started by hand, or one that restarts by itself, needs none.
	for _, change := range []func(*proto.PatchInstallRun){func(r *proto.PatchInstallRun) { r.By = "ana" }, func(r *proto.PatchInstallRun) { r.Rebooting = true }, func(r *proto.PatchInstallRun) { r.Error = "x" }} {
		x := run
		x.Finished = e.now
		change(&x)
		report(x)
		e.setNow(e.now.Add(24 * time.Hour))
		e.srv.RunPatchSchedule(e.ctx)
		e.at(e.now)
		if n := e.restarts(d); n != 1 {
			t.Fatalf("%+v: %d restarts", x, n)
		}
	}
}
