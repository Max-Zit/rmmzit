package web

import (
	"context"
	"encoding/json"
	"strconv"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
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
