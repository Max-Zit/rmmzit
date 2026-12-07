package web

import (
	"context"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/testdb"
)

// The message budget of an agent channel: a burst passes, a flood is cut
// to the refill rate, large messages cost more, results are never counted.
func TestAgentMessageBudget(t *testing.T) {
	c := &agentConn{}
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	n := 0
	for range 1000 {
		if c.allow(now, proto.TypeHeartbeat) {
			n++
		}
	}
	if n != int(agentBurst) {
		t.Fatalf("burst: %d heartbeats passed", n)
	}
	for range 1000 {
		if !c.allow(now, proto.TypeResult) {
			t.Fatal("a command result was dropped")
		}
	}
	now = now.Add(10 * time.Second) // 20 tokens back
	if !c.allow(now, proto.TypeInventory) || !c.allow(now, proto.TypePatchReport) || c.allow(now, proto.TypeInventory) {
		t.Fatal("large messages are not charged 10")
	}
	now = now.Add(time.Hour)
	if !c.allow(now, proto.TypeHeartbeat) || c.tokens > agentBurst {
		t.Fatalf("refill: %v", c.tokens)
	}
}

// A hostile agent sending made-up finished installations gets at most
// patchAuditsPerHour audit entries an hour, each with its error clipped.
func TestPatchResultAuditCapped(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := New(ctx, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	srv.SetClock(func() time.Time { return now })
	st.SetClock(func() time.Time { return now })
	c, _ := st.CreateCustomer(ctx, "Flood Ltd", "")
	site, _ := st.CreateSite(ctx, c, "Main", "", "")
	tok, _ := st.CreateEnrollToken(ctx, site, "t", "admin", time.Hour, 1)
	d, err := st.EnrollDevice(ctx, tok, []byte(strings.Repeat("f", 32)), "flood", "", "Windows", "0.20.0", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	count := func() int {
		var n int
		if err := st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='patch.result'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for i := range 200 {
		fin := now.Add(time.Duration(i+1) * time.Second)
		r := &proto.PatchReport{State: "idle", Install: &proto.PatchInstallRun{Started: fin.Add(-time.Second), Finished: fin, Error: strings.Repeat("x", 20000)}}
		if err := srv.savePatchReport(ctx, d, r); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(); n != patchAuditsPerHour {
		t.Fatalf("%d patch.result entries from a flood", n)
	}
	var detail string
	_ = st.Pool().QueryRow(ctx, `SELECT detail FROM audit_log WHERE action='patch.result' LIMIT 1`).Scan(&detail)
	if len(detail) > 2200 {
		t.Fatalf("error not clipped: %d bytes", len(detail))
	}
	// A real run an hour later is audited again.
	now = now.Add(61 * time.Minute)
	r := &proto.PatchReport{State: "idle", Install: &proto.PatchInstallRun{Started: now.Add(-time.Minute), Finished: now}}
	if err := srv.savePatchReport(ctx, d, r); err != nil {
		t.Fatal(err)
	}
	if n := count(); n != patchAuditsPerHour+1 {
		t.Fatalf("a later real run was not audited: %d", n)
	}
}

// Hostnames come from agents: in the diagnostics CSV files a formula is
// written as text, so a spreadsheet never runs it.
func TestDiagnosticsCSVFormulas(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := New(ctx, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	c, _ := st.CreateCustomer(ctx, "CSV Ltd", "")
	site, _ := st.CreateSite(ctx, c, "Main", "", "")
	tok, _ := st.CreateEnrollToken(ctx, site, "t", "admin", time.Hour, 1)
	if _, err := st.EnrollDevice(ctx, tok, []byte(strings.Repeat("c", 32)), `=HYPERLINK("http://x","y")`, "", "Windows", "0.20.0", "10.0.0.1"); err != nil {
		t.Fatal(err)
	}
	_ = st.Audit(ctx, "agent", "", "@cmd", "device:1", "-2+3")
	var b strings.Builder
	if err := srv.diagDevices(ctx, &b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `'=HYPERLINK`) {
		t.Fatalf("formula not neutralised: %s", b.String())
	}
	b.Reset()
	if err := srv.diagAudit(ctx, &b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "'@cmd") || !strings.Contains(b.String(), "'-2+3") {
		t.Fatalf("audit formula not neutralised: %s", b.String())
	}
}

// Folder downloads: names from the agent never leave the folder.
func TestZipEntryName(t *testing.T) {
	for n, want := range map[string]bool{
		"report.docx": true, "a b.txt": true, "file:stream": true, "trailing.": true, "Ünïcode": true,
		"": false, ".": false, "..": false, `..\..\Startup\x.bat`: false, "../x": false, "a/b": false, "nul\x00": false, "bell\x07": false,
	} {
		if got := zipEntryName(n); got != want {
			t.Errorf("%q: %v, want %v", n, got, want)
		}
	}
}
