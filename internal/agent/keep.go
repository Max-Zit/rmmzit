package agent

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Installs, uninstalls and scripts (proto.KeepsResult) outlive a lost
// connection: they run on the agent's run context, not the connection's,
// and their result is kept until the command expires. After a reconnect
// the agent lists them in Hello.Resume; the server answers with the ones it
// still waits for (Welcome.Want) and the agent sends those results again.

// Limits of the kept results: a few, each of bounded size.
const (
	maxKept     = 8
	maxKeptSize = 2 << 20
)

// errKeptTooLarge replaces a result too large to keep.
const errKeptTooLarge = "the command finished while the server was unreachable, but its result was too large to keep"

// keeper holds the commands that outlive a connection.
type keeper struct {
	mu      sync.Mutex
	running map[string]time.Time // ID → until
	done    map[string]keptResult
}

type keptResult struct {
	res   proto.Result
	until time.Time
	at    time.Time
}

func (k *keeper) init() {
	if k.running == nil {
		k.running, k.done = map[string]time.Time{}, map[string]keptResult{}
	}
}

// expire drops what is past its time (lock held).
func (k *keeper) expire(now time.Time) {
	for id, until := range k.running {
		if now.After(until) {
			delete(k.running, id)
		}
	}
	for id, r := range k.done {
		if now.After(r.until) {
			delete(k.done, id)
		}
	}
}

// begin records a command that started.
func (k *keeper) begin(id string, until time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.init()
	k.running[id] = until
}

// drop forgets a command that was not run after all.
func (k *keeper) drop(id string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.running, id)
}

// finish keeps the result of a command until it expires (the oldest goes
// when more than maxKept are kept).
func (k *keeper) finish(res proto.Result, until time.Time) {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.init()
	now := time.Now()
	delete(k.running, res.ID)
	k.expire(now)
	if len(res.Data)+len(res.Error) > maxKeptSize {
		res = proto.Result{ID: res.ID, Error: errKeptTooLarge}
	}
	for len(k.done) >= maxKept {
		oldest := ""
		for id, r := range k.done {
			if oldest == "" || r.at.Before(k.done[oldest].at) {
				oldest = id
			}
		}
		delete(k.done, oldest)
	}
	k.done[res.ID] = keptResult{res: res, until: until, at: now}
}

// busy reports whether a command that outlives a connection still runs.
func (k *keeper) busy() bool {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.init()
	k.expire(time.Now())
	return len(k.running) > 0
}

// ids are the commands still running or with a kept result (Hello.Resume):
// the running ones first (they matter most: a stop from the console waits
// for them), then the results, newest first.
func (k *keeper) ids() []string {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.init()
	k.expire(time.Now())
	out := make([]string, 0, len(k.running)+len(k.done))
	for id := range k.running {
		out = append(out, id)
	}
	slices.Sort(out)
	done := make([]string, 0, len(k.done))
	for id := range k.done {
		done = append(done, id)
	}
	slices.SortFunc(done, func(a, b string) int { return k.done[b].at.Compare(k.done[a].at) })
	out = append(out, done...)
	return out[:min(len(out), proto.MaxResume)]
}

// settle drops the kept results the agent offered in its hello (resume)
// that the server does not ask for (Welcome.Want): nobody waits for them.
func (k *keeper) settle(resume, want []string) {
	k.mu.Lock()
	defer k.mu.Unlock()
	wanted := map[string]bool{}
	for _, id := range want[:min(len(want), proto.MaxResume)] {
		wanted[id] = true
	}
	for _, id := range resume {
		if !wanted[id] {
			delete(k.done, id)
		}
	}
}

// wanted returns the kept results of the given commands.
func (k *keeper) wanted(ids []string) []proto.Result {
	k.mu.Lock()
	defer k.mu.Unlock()
	var out []proto.Result
	for _, id := range ids[:min(len(ids), proto.MaxResume)] {
		if r, ok := k.done[id]; ok {
			out = append(out, r.res)
		}
	}
	return out
}

// channel is the open connection results go out on.
type channel struct {
	ctx context.Context
	ws  *websocket.Conn
}

// finishKept keeps the result of a command that outlives a connection and
// sends it on the connection open now, if any (a result written into a
// connection that just died is sent again after the reconnect).
func (a *Agent) finishKept(res proto.Result, until time.Time) {
	a.kept.finish(res, until)
	if ch := a.out.Load(); ch != nil {
		if err := sendMsg(ch.ctx, ch.ws, proto.TypeResult, res); err != nil {
			a.Log.Warn("cannot send a command result; it is sent after the reconnect", "err", err)
		}
	}
}

// sendWanted sends the kept results the server asks for (Welcome.Want).
func (a *Agent) sendWanted(ctx context.Context, ws *websocket.Conn, want []string) {
	for _, r := range a.kept.wanted(want) {
		if err := sendMsg(ctx, ws, proto.TypeResult, r); err != nil {
			a.Log.Warn("cannot send a kept command result", "err", err)
			return
		}
		a.Log.Info("command result sent after the reconnect", "id", r.ID)
	}
}
