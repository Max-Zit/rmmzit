package web

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/testdb"
)

// A result that is already there when the channel ends (or the time runs
// out) is used, not dropped for "offline" or "interrupted": an agent that
// restarts or updates itself answers and goes at once. Both cases of the
// select are ready, so many rounds make sure the order cannot matter.
func TestAwaitResultBeforeChannelEnd(t *testing.T) {
	s := &Server{hub: newHub()}
	for _, tc := range []struct {
		name     string
		kind     string
		args     string
		chanGone bool // the channel ended
		timeUp   bool // the call's context ended
	}{
		{"short command, channel gone", proto.KindSvcList, `null`, true, false},
		{"script, channel gone", proto.KindScriptRun, `null`, true, false},
		{"short command, time up", proto.KindSvcList, `null`, false, true},
		{"script, channel gone and time up", proto.KindScriptRun, `null`, true, true},
	} {
		for i := range 200 {
			cctx, drop := context.WithCancel(context.Background())
			if tc.chanGone {
				drop()
			}
			c := &agentConn{deviceID: 7, ctx: cctx, cancel: drop, calls: newCallSet()}
			ctx, stop := context.WithCancel(context.Background())
			if tc.timeUp {
				stop()
			}
			ch := make(chan proto.Result, 1)
			ch <- proto.Result{ID: "x", Data: json.RawMessage(`{"ok":true}`)}
			var out struct{ OK bool }
			cmd := proto.Command{ID: "x", Kind: tc.kind, Args: json.RawMessage(tc.args)}
			err := s.await(ctx, c, "test", cmd, ch, &out, time.Minute)
			drop()
			stop()
			if err != nil || !out.OK {
				t.Fatalf("%s, round %d: %v (ok %v)", tc.name, i, err, out.OK)
			}
		}
	}
}

// Pending stops: bounded (the oldest goes), past ones dropped, each taken
// once and only for the commands the agent lists.
func TestPendingStops(t *testing.T) {
	cs := newCallSet()
	now := time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)
	cs.addStop(pendingStop{id: "past", until: now.Add(time.Minute)}, now)
	cs.addStop(pendingStop{id: "a", issuer: "ana", until: now.Add(time.Hour)}, now)
	later := now.Add(2 * time.Minute)
	if got := cs.takeStops([]string{"past", "other"}, later); len(got) != 0 {
		t.Fatalf("past stop taken: %+v", got)
	}
	got := cs.takeStops([]string{"a"}, later)
	if len(got) != 1 || got[0].id != "a" || got[0].issuer != "ana" {
		t.Fatalf("stops %+v", got)
	}
	if got := cs.takeStops([]string{"a"}, later); len(got) != 0 {
		t.Fatal("a stop was taken twice")
	}
	for i := range maxPendingStops + 5 {
		cs.addStop(pendingStop{id: "n" + strconv.Itoa(i), until: now.Add(time.Hour + time.Duration(i)*time.Second)}, now)
	}
	if len(cs.stops) != maxPendingStops {
		t.Fatalf("%d stops kept", len(cs.stops))
	}
	if _, ok := cs.stops["n0"]; ok {
		t.Fatal("the oldest stop was kept")
	}
	cs.dropStop("n10")
	if _, ok := cs.stops["n10"]; ok {
		t.Fatal("a stop that reached the agent was kept")
	}
}

// R3: the automatic agent update waits while a call waits for a result of
// the device (an install that may still run there), and gives up when the
// device goes offline.
func TestWaitIdle(t *testing.T) {
	old := idleEvery
	idleEvery = time.Millisecond
	t.Cleanup(func() { idleEvery = old })
	s := &Server{hub: newHub()}
	s.hub.conns[3] = &agentConn{deviceID: 3}
	if !s.waitIdle(3) {
		t.Fatal("an idle device waited")
	}
	calls := s.hub.callsOf(3)
	calls.add("install", make(chan proto.Result, 1))
	done := make(chan bool, 1)
	go func() { done <- s.waitIdle(3) }()
	for range 20 { // many rounds of waitIdle
		select {
		case <-done:
			t.Fatal("the update did not wait for the running install")
		case <-time.After(2 * time.Millisecond):
		}
	}
	calls.remove("install")
	if !<-done {
		t.Fatal("the update gave up although the device became idle")
	}
	calls.add("install", make(chan proto.Result, 1))
	go func() { done <- s.waitIdle(3) }()
	s.hub.remove(s.hub.conns[3])
	if <-done {
		t.Fatal("the update went ahead for a device that went offline")
	}
}

// R4: when the hello cannot be recorded, the server closes the connection
// (the agent says hello again on a new one) instead of leaving the agent
// without a welcome, which would keep it from sending the results the
// server waits for.
func TestHelloStoreFailureClosesConnection(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(ctx, st, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	st.Close() // every store write fails from now on

	accepted := make(chan *websocket.Conn, 1)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		accepted <- ws
		<-r.Context().Done()
	}))
	defer ts.Close()
	agentWS, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer agentWS.CloseNow()
	closed := make(chan error, 1)
	go func() {
		_, _, err := agentWS.Read(ctx)
		closed <- err
	}()

	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	c := &agentConn{deviceID: 1, ws: <-accepted, ctx: cctx, cancel: cancel, calls: newCallSet(), hello: make(chan struct{})}
	data, _ := json.Marshal(proto.Hello{AgentVersion: "0.25.0", Hostname: "pc", Resume: []string{"install"}})
	if err := srv.agentMessage(cctx, c, &store.Device{ID: 1}, "", proto.Envelope{Type: proto.TypeHello, Data: data}); err == nil {
		t.Fatal("a hello the store could not record passed")
	}
	if cctx.Err() == nil {
		t.Fatal("the channel was not ended")
	}
	select {
	case err := <-closed:
		if websocket.CloseStatus(err) != websocket.StatusTryAgainLater {
			t.Fatalf("the agent saw %v, want a close with 'try again later'", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the connection was not closed")
	}
}
