package web

import (
	"context"
	"encoding/json"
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
