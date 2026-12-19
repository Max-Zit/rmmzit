package agent

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

// The keeper lists running and finished commands, hands out only the
// results asked for, drops expired ones, keeps at most maxKept and replaces
// a result too large to keep.
func TestKeeper(t *testing.T) {
	var k keeper
	later := time.Now().Add(time.Hour)
	k.begin("run", later)
	k.begin("fin", later)
	k.finish(proto.Result{ID: "fin", Data: json.RawMessage(`{"exit_code":0}`)}, later)
	k.finish(proto.Result{ID: "old", Error: "x"}, time.Now().Add(-time.Second)) // expired at once
	ids := k.ids()
	if !slices.Equal(ids, []string{"run", "fin"}) {
		t.Fatalf("ids %v", ids)
	}
	got := k.wanted([]string{"fin", "run", "unknown"})
	if len(got) != 1 || got[0].ID != "fin" || string(got[0].Data) != `{"exit_code":0}` {
		t.Fatalf("wanted %+v", got)
	}

	k.finish(proto.Result{ID: "big", Data: json.RawMessage(`"` + strings.Repeat("a", maxKeptSize) + `"`)}, later)
	if r := k.wanted([]string{"big"}); len(r) != 1 || r[0].Error != errKeptTooLarge || r[0].Data != nil {
		t.Fatalf("large result kept as %v", r[0].Error)
	}

	for i := range maxKept + 3 {
		k.finish(proto.Result{ID: "n" + string(rune('a'+i))}, later)
	}
	if n := len(k.done); n != maxKept {
		t.Fatalf("%d results kept, want %d", n, maxKept)
	}
	if r := k.wanted([]string{"fin"}); len(r) != 0 {
		t.Fatal("the oldest result was not dropped")
	}
}

// An install keeps running when the connection it came on ends, and its
// result is kept for the server; a short command ends with the connection.
func TestKeptCommandOutlivesSession(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	runCtx, stop := context.WithCancel(context.Background())
	defer stop()
	a := &Agent{Cfg: &Config{AgentID: "agent-1", CommandKey: pub}, Log: slog.New(slog.NewTextHandler(io.Discard, nil)), runCtx: runCtx}

	started, release := make(chan struct{}), make(chan struct{})
	ctxErr := make(chan error, 1)
	old := SetHandler(proto.KindPackageInstall, func(ctx context.Context, _ json.RawMessage) (any, error) {
		close(started)
		select {
		case <-release:
		case <-ctx.Done():
		}
		ctxErr <- ctx.Err()
		return proto.PackageResult{OK: true, ExitCode: 0}, nil
	})
	t.Cleanup(func() { SetHandler(proto.KindPackageInstall, old) })

	now := time.Now()
	sc, err := proto.Sign(priv, proto.Command{ID: "cmd-1", AgentID: "agent-1", Kind: proto.KindPackageInstall, IssuedAt: now, Expires: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	session, drop := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { a.runCommand(session, nil, sc); close(done) }()
	<-started
	if ids := a.kept.ids(); !slices.Equal(ids, []string{"cmd-1"}) {
		t.Fatalf("running ids %v", ids)
	}
	drop() // the connection is lost
	close(release)
	<-done
	if err := <-ctxErr; err != nil {
		t.Fatalf("the install was stopped with the connection: %v", err)
	}
	r := a.kept.wanted([]string{"cmd-1"})
	if len(r) != 1 || r[0].Error != "" || !strings.Contains(string(r[0].Data), `"ok":true`) {
		t.Fatalf("kept %+v", r)
	}
}

// R3: the agent refuses to update itself while an install or script that
// outlives a connection runs (the update would stop it halfway).
func TestUpdateWaitsForKeptCommand(t *testing.T) {
	old := self
	t.Cleanup(func() { self = old })
	self = &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	self.kept.begin("install", time.Now().Add(time.Hour))
	u := proto.AgentUpdate{Version: "999.0.0", SHA256: strings.Repeat("0", 64), Size: 1}
	if _, err := selfUpdate(context.Background(), u); err == nil || err.Error() != "a command is still running; the update waits" {
		t.Fatalf("update while an install runs: %v", err)
	}
	if updating.Load() {
		t.Fatal("a refused update left the update flag set")
	}
	self.kept.finish(proto.Result{ID: "install"}, time.Now().Add(time.Hour))
	if self.kept.busy() {
		t.Fatal("a finished command still counts as running")
	}
}

// R5: the hello lists the running commands first, then the results, newest
// first; after the welcome the results the server did not ask for go
// (also those of an older server, which asks for none), the asked-for ones
// and those not offered in the hello stay.
func TestKeeperSettle(t *testing.T) {
	var k keeper
	later := time.Now().Add(time.Hour)
	for _, id := range []string{"r1", "r2"} {
		k.begin(id, later)
	}
	for i, id := range []string{"d1", "d2", "d3"} {
		k.finish(proto.Result{ID: id}, later)
		r := k.done[id]
		r.at = time.Now().Add(time.Duration(i-10) * time.Second) // distinct finishing times
		k.done[id] = r
	}
	resume := k.ids()
	if want := []string{"r1", "r2", "d3", "d2", "d1"}; !slices.Equal(resume, want) {
		t.Fatalf("ids %v, want %v", resume, want)
	}
	k.finish(proto.Result{ID: "late"}, later) // finished after the hello
	k.settle(resume, []string{"d2"})
	if r := k.wanted([]string{"d1", "d2", "d3", "late"}); len(r) != 2 || r[0].ID != "d2" || r[1].ID != "late" {
		t.Fatalf("kept after the welcome: %+v", r)
	}
	if !k.busy() {
		t.Fatal("running commands were dropped")
	}

	// Many running commands come first, before the cut at MaxResume.
	var m keeper
	m.finish(proto.Result{ID: "done"}, later)
	for i := range proto.MaxResume + 4 {
		m.begin(fmt.Sprintf("run%02d", i), later)
	}
	ids := m.ids()
	if len(ids) != proto.MaxResume || slices.Contains(ids, "done") {
		t.Fatalf("ids %v", ids)
	}
}
