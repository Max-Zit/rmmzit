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
type Progress struct{ at atomic.Int64 }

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

// Write sends b as one text message; p notes only the parts of a large one
// (a small one says nothing: it also fits into the buffers of a connection
// that is dead). On an error the connection is closed
// (part of the message may be out already).
func Write(ctx context.Context, ws *websocket.Conn, b []byte, p *Progress) error {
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

// Read reads the next message.
func Read(ctx context.Context, ws *websocket.Conn, p *Progress) (websocket.MessageType, []byte, error) {
	typ, r, err := ws.Reader(ctx)
	if err != nil {
		return 0, nil, err
	}
	var buf bytes.Buffer
	_, err = io.Copy(&buf, noting{r, p})
	return typ, buf.Bytes(), err
}

// noting notes the progress of every read.
type noting struct {
	r io.Reader
	p *Progress
}

func (n noting) Read(b []byte) (int, error) {
	k, err := n.r.Read(b)
	if k > 0 {
		n.p.Note()
	}
	return k, err
}
