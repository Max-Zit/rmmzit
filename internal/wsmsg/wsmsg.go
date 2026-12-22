// Package wsmsg reads and writes the messages of the agent channel so that
// a large one on a slow line does not end the connection.
//
// A websocket answers a ping only between two frames, and a write holds the
// connection for one whole frame. A report of several megabytes sent as one
// frame over a slow line would keep the answer to a ping (and the own ping)
// waiting until one side gives up. So large messages go out in many frames,
// and both sides note when data moved (Progress): a connection that is
// moving data is alive, even when an answer to a ping is late.
package wsmsg

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
)

// chunk is how much of a message is written or read at a time; a message
// up to this size is one frame.
const chunk = 32 << 10

// Progress is the time data of a message last moved on a connection. The
// zero value is ready to use; a nil Progress notes nothing.
type Progress struct {
	at atomic.Int64
	// middle: a large message has arrived in part.
	middle atomic.Bool
}

// Note records that data moved now.
func (p *Progress) Note() {
	if p != nil {
		p.at.Store(time.Now().UnixNano())
	}
}

// Within reports whether data moved in the last d.
func (p *Progress) Within(d time.Duration) bool {
	if p == nil {
		return false
	}
	at := p.at.Load()
	return at != 0 && time.Since(time.Unix(0, at)) < d
}

// InMessage reports whether a large message has arrived in part and its
// data still moved in the last d. Its sender may not be able to answer a
// ping before the end, however long the gaps are on a bad line.
func (p *Progress) InMessage(d time.Duration) bool {
	return p != nil && p.middle.Load() && p.Within(d)
}

// watch cancels when nothing moved for idle: neither since the start nor,
// by p, on the connection. A time limit for a whole message would cut a
// large one that arrives steadily on a slow line.
func watch(ctx context.Context, p *Progress, idle time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	start := time.Now()
	go func() {
		t := time.NewTicker(max(idle/10, time.Millisecond))
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				if time.Since(start) >= idle && !p.Within(idle) {
					cancel()
					return
				}
			}
		}
	}()
	return ctx, cancel
}

// errIdle: nothing moved for the time limit.
var errIdle = errors.New("no data moved on the connection within the time limit")

// idleErr names the time limit as the reason when watch ended wctx.
func idleErr(ctx, wctx context.Context, err error) error {
	if err != nil && ctx.Err() == nil && wctx.Err() != nil {
		return errIdle
	}
	return err
}

// Write sends b as one text message, unless nothing moves for idle (then
// the connection is closed); p notes only the parts of a large message
// (a small one says nothing: it also fits into the buffers of a connection
// that is dead). On an error the connection is closed
// (part of the message may be out already).
func Write(ctx context.Context, ws *websocket.Conn, b []byte, p *Progress, idle time.Duration) error {
	wctx, cancel := watch(ctx, p, idle)
	defer cancel()
	return idleErr(ctx, wctx, write(wctx, ws, b, p))
}

func write(ctx context.Context, ws *websocket.Conn, b []byte, p *Progress) error {
	if len(b) <= chunk {
		return ws.Write(ctx, websocket.MessageText, b)
	}
	w, err := ws.Writer(ctx, websocket.MessageText)
	if err != nil {
		return err // nothing was sent
	}
	for len(b) > 0 {
		n := min(len(b), chunk)
		if _, err := w.Write(b[:n]); err != nil {
			_ = ws.CloseNow()
			return err
		}
		p.Note()
		b = b[n:]
	}
	if err := w.Close(); err != nil {
		_ = ws.CloseNow()
		return err
	}
	return nil
}

// Read reads the next message, unless nothing arrives for idle.
func Read(ctx context.Context, ws *websocket.Conn, p *Progress, idle time.Duration) (websocket.MessageType, []byte, error) {
	rctx, cancel := watch(ctx, p, idle)
	defer cancel()
	typ, b, err := read(rctx, ws, p)
	return typ, b, idleErr(ctx, rctx, err)
}

func read(ctx context.Context, ws *websocket.Conn, p *Progress) (websocket.MessageType, []byte, error) {
	typ, r, err := ws.Reader(ctx)
	if err != nil {
		return 0, nil, err
	}
	var buf bytes.Buffer
	_, err = io.Copy(&buf, &noting{r: r, p: p})
	if p != nil {
		p.middle.Store(false)
	}
	return typ, buf.Bytes(), err
}

// noting notes the progress of every read.
type noting struct {
	r io.Reader
	p *Progress
	n int
}

func (n *noting) Read(b []byte) (int, error) {
	k, err := n.r.Read(b)
	if k > 0 {
		n.p.Note()
		if n.n += k; n.n >= chunk && n.p != nil {
			n.p.middle.Store(true)
		}
	}
	return k, err
}
