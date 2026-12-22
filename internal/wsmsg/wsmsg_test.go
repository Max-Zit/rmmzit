package wsmsg

import (
	"context"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// slowConn lets rate bytes a second out, in small steps, so a write blocks
// like on a slow line whose buffers are full.
type slowConn struct {
	net.Conn
	rate int
}

func (c slowConn) Write(b []byte) (int, error) {
	n := 0
	for n < len(b) {
		k := min(len(b)-n, c.rate/50)
		time.Sleep(20 * time.Millisecond)
		m, err := c.Conn.Write(b[n : n+k])
		n += m
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

// pair is a client on a slow line and the server's side of the connection.
func pair(t *testing.T, rate int, comp websocket.CompressionMode) (client, server *websocket.Conn) {
	t.Helper()
	got := make(chan *websocket.Conn, 1)
	hold := make(chan struct{})
	hs := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, &websocket.AcceptOptions{CompressionMode: websocket.CompressionNoContextTakeover})
		if err != nil {
			return
		}
		got <- ws
		<-hold
	}))
	t.Cleanup(func() { close(hold); hs.Close() })
	tr := &http.Transport{DialContext: func(ctx context.Context, n, a string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, n, a)
		if err != nil || rate == 0 {
			return c, err
		}
		return slowConn{c, rate}, nil
	}}
	c, _, err := websocket.Dial(context.Background(), "ws"+strings.TrimPrefix(hs.URL, "http"), &websocket.DialOptions{
		HTTPClient: &http.Client{Transport: tr}, CompressionMode: comp})
	if err != nil {
		t.Fatal(err)
	}
	s := <-got
	c.SetReadLimit(8 << 20)
	s.SetReadLimit(8 << 20)
	t.Cleanup(func() { _ = c.CloseNow(); _ = s.CloseNow() })
	return c, s
}

// noise is text that hardly compresses.
func noise(n int) []byte {
	b := make([]byte, n)
	for i := range b {
		b[i] = byte(' ' + rand.IntN(95))
	}
	return b
}

// Messages of every size around the chunk arrive unchanged, in both
// directions and with and without compression, also several in a row.
func TestRoundTrip(t *testing.T) {
	for _, comp := range []websocket.CompressionMode{websocket.CompressionDisabled, websocket.CompressionContextTakeover} {
		c, s := pair(t, 0, comp)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		for _, n := range []int{0, 1, 600, chunk - 1, chunk, chunk + 1, 3*chunk + 7, 2 << 20} {
			for _, b := range [][]byte{noise(n), []byte(strings.Repeat("a", n))} {
				for _, way := range [][2]*websocket.Conn{{c, s}, {s, c}} {
					errc := make(chan error, 1)
					go func() { errc <- Write(ctx, way[0], b, nil) }()
					typ, got, err := Read(ctx, way[1], nil)
					if err != nil || typ != websocket.MessageText || string(got) != string(b) {
						t.Fatalf("compression %v, %d bytes: got %d bytes, %v", comp, n, len(got), err)
					}
					if err := <-errc; err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
}

// While a large message crawls over a slow line, the server's pings are
// answered (one frame of it would hold the answer back longer than the
// 5 seconds the library waits, and end the connection), the message
// arrives whole, and both sides see data moving.
func TestPingDuringLargeMessage(t *testing.T) {
	c, s := pair(t, 100<<10, websocket.CompressionContextTakeover)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	go func() { // the client answers pings only while it reads
		for {
			if _, _, err := Read(ctx, c, nil); err != nil {
				return
			}
		}
	}()
	b := noise(900 << 10) // about 8 seconds
	var sent, received Progress
	werr := make(chan error, 1)
	start := time.Now()
	go func() { werr <- Write(ctx, c, b, &sent) }()
	var pings atomic.Int64
	pctx, pstop := context.WithCancel(ctx)
	defer pstop()
	go func() {
		for pctx.Err() == nil {
			one, done := context.WithTimeout(pctx, 3*time.Second)
			if s.Ping(one) == nil && len(werr) == 0 {
				pings.Add(1)
			}
			done()
			time.Sleep(200 * time.Millisecond)
		}
	}()
	_, got, err := Read(ctx, s, &received)
	if err != nil || string(got) != string(b) {
		t.Fatalf("message: %d bytes, %v", len(got), err)
	}
	if err := <-werr; err != nil {
		t.Fatal(err)
	}
	if took := time.Since(start); took < 6*time.Second {
		t.Fatalf("the line was not slow (%v): the test proves nothing", took)
	}
	if n := pings.Load(); n < 5 {
		t.Fatalf("%d pings answered during the message", n)
	}
	if !sent.Within(3*time.Second) || !received.Within(3*time.Second) {
		t.Fatal("no progress noted")
	}
}

func TestProgress(t *testing.T) {
	var p Progress
	if p.Within(time.Hour) || (*Progress)(nil).Within(time.Hour) {
		t.Fatal("progress without data")
	}
	(*Progress)(nil).Note()
	p.Note()
	if !p.Within(time.Minute) {
		t.Fatal("progress not noted")
	}
	p.at.Store(time.Now().Add(-time.Minute).UnixNano())
	if p.Within(30 * time.Second) {
		t.Fatal("old progress counts")
	}
}
