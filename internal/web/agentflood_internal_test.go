package web

import (
	"context"
	"encoding/json"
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
// to the refill rate, large messages cost more.
func TestAgentMessageBudget(t *testing.T) {
	c := &agentConn{msgBudget: &msgBudget{}}
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	n := 0
	for range 1000 {
		if c.admit(now, 300) {
			n++
		}
	}
	if n != int(agentBurst) {
		t.Fatalf("burst: %d heartbeats passed", n)
	}
	now = now.Add(10 * time.Second) // 20 tokens back
	small := func(typ string) bool { return c.admit(now, 1000) && c.take(now, typeCost(typ)) }
	if !small(proto.TypeInventory) || !small(proto.TypePatchReport) || small(proto.TypeInventory) {
		t.Fatal("report messages are not charged 10")
	}
	now = now.Add(time.Hour)
	if !c.admit(now, 300) || c.tokens > agentBurst {
		t.Fatalf("refill: %v", c.tokens)
	}
	if sizeCost(5<<20) != 21 || sizeCost(1<<20+500) != 5 {
		t.Fatal("size cost")
	}
}

// A flood of large results nobody asked for (8 MB each, compressed to a
// few KB on the wire) is cut to the refill rate before decoding; results
// the server waits for (1 MB file chunks) all pass, however many.
func TestAgentResultFlood(t *testing.T) {
	c := &agentConn{calls: newCallSet(), msgBudget: &msgBudget{}}
	srv := &Server{now: time.Now}
	ctx := context.Background()
	now := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	result := func(id string, size int) proto.Envelope {
		data, _ := json.Marshal(proto.Result{ID: id, Data: json.RawMessage(`"` + strings.Repeat("a", size) + `"`)})
		return proto.Envelope{Type: proto.TypeResult, Data: data}
	}
	big := result("nobody-asked", proto.MaxMessageSize-100)
	raw, _ := json.Marshal(big)
	decoded := 0
	for i := range 120 { // one a second for two minutes
		now = now.Add(time.Second)
		if !c.admit(now, len(raw)) {
			continue
		}
		decoded++
		if err := srv.agentMessage(ctx, c, nil, "", big); err != nil {
			t.Fatal(i, err)
		}
	}
	// 100 to start with, 2 a second: about (100+240)/33.
	if limit := int((agentBurst+120*agentRefill)/sizeCost(len(raw))) + 1; decoded > limit || decoded < 3 {
		t.Fatalf("%d of 120 large results decoded (limit %d)", decoded, limit)
	}

	// Asked for: passes even with the budget used up by the flood (the
	// start of the message names a pending call) and is refunded, so a
	// long download passes in full right after it.
	chunk := result("chunk", 1<<20)
	raw, _ = json.Marshal(chunk)
	c.tokens, c.refilled = 0, now
	for i := range 300 {
		ch := make(chan proto.Result, 1)
		c.calls.add("chunk", ch)
		if !c.admit(now, len(raw)) && !c.awaited(raw) {
			t.Fatalf("chunk %d dropped", i)
		}
		if err := srv.agentMessage(ctx, c, nil, "", chunk); err != nil {
			t.Fatal(err)
		}
		<-ch
	}
	// Once its call is done, the ID passes an empty budget no more.
	c.calls.remove("chunk")
	if c.tokens, c.refilled = 0, now; c.admit(now, len(raw)) || c.awaited(raw) {
		t.Fatal("a result nobody waits for passed an empty budget")
	}
	// The same ID again with budget left: charged, not refunded.
	c.tokens = agentBurst
	before := c.tokens
	c.admit(now, len(raw))
	_ = srv.agentMessage(ctx, c, nil, "", chunk)
	if c.tokens >= before {
		t.Fatal("a second result for one call was refunded")
	}
}

// Only the first hello of a connection is handled: later ones touch
// nothing (no store, no welcome, no update check, no dispatch).
func TestAgentHelloOnce(t *testing.T) {
	c := &agentConn{helloed: true, msgBudget: &msgBudget{}}
	srv := &Server{now: time.Now} // no store: handling the hello would panic
	data, _ := json.Marshal(proto.Hello{AgentVersion: "0.21.0", Hostname: "again"})
	if err := srv.agentMessage(context.Background(), c, nil, "", proto.Envelope{Type: proto.TypeHello, Data: data}); err != nil {
		t.Fatal(err)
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

// A message whose start names a pending result but which decodes as
// something else (JSON takes the last of duplicate keys) gets no free pass.
func TestAwaitedNeedsRealResult(t *testing.T) {
	c := &agentConn{calls: newCallSet(), msgBudget: &msgBudget{}}
	c.calls.add("abc", make(chan proto.Result, 1))
	for _, tc := range []struct {
		raw  string
		pass bool
	}{
		{`{"t":"result","d":{"id":"abc","ok":true}}`, true},
		{`{"t":"result","d":{"id":"abc"},"t":"heartbeat","d":{}}`, false},
		{`{"t":"result","d":{"id":"abc"},"d":{"id":"other"}}`, false},
	} {
		id := c.awaitedID([]byte(tc.raw))
		if id != "abc" {
			t.Fatalf("%s: prefix not seen as awaited (%q)", tc.raw, id)
		}
		var env proto.Envelope
		if err := json.Unmarshal([]byte(tc.raw), &env); err != nil {
			t.Fatal(err)
		}
		if got := isResultFor(env, id); got != tc.pass {
			t.Fatalf("%s: pass %v, want %v", tc.raw, got, tc.pass)
		}
	}
}
