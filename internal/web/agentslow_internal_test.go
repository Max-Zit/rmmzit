package web

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/testdb"
)

// lockedBuffer is a log the test reads while the server writes it.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// #35: while the database is slow to store what an agent sent, the server
// still gets the answers to its pings and keeps the channel; the messages
// are stored in order once the database is back, also those read before
// the agent left.
func TestSlowDatabaseKeepsChannel(t *testing.T) {
	oldEvery, oldWait := pingEvery, pingTimeout
	pingEvery, pingTimeout = 50*time.Millisecond, 300*time.Millisecond
	ctx := context.Background()
	st, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	log := &lockedBuffer{}
	srv, err := New(ctx, st, slog.New(slog.NewTextHandler(log, nil)))
	if err != nil {
		t.Fatal(err)
	}
	cust, _ := st.CreateCustomer(ctx, "Slow Ltd", "")
	site, _ := st.CreateSite(ctx, cust, "Shop", "", "")
	tok, err := st.CreateEnrollToken(ctx, site, "", "admin", time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	d, err := st.EnrollDevice(ctx, tok, pub, "slow-pc", "", "Windows", "0.27.0", "192.168.1.50")
	if err != nil {
		t.Fatal(err)
	}
	ended := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{PublicKey: pub}}}
		srv.handleConnect(w, r)
		close(ended)
	}))
	defer func() {
		ts.CloseClientConnections()
		<-ended
		ts.Close()
		pingEvery, pingTimeout = oldEvery, oldWait
		st.Close()
	}()
	ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ws.CloseNow()
	go func() { // answers the pings
		for {
			if _, _, err := ws.Read(ctx); err != nil {
				return
			}
		}
	}()
	say := func(typ string, v any) {
		t.Helper()
		if err := send(ctx, ws, typ, v); err != nil {
			t.Fatal(err)
		}
	}
	wait := func(what string, ok func(*store.Device) bool) {
		t.Helper()
		for range 500 {
			if x, err := st.Device(ctx, d.ID); err == nil && ok(x) {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Fatalf("no %s; log:\n%s", what, log.String())
	}
	say(proto.TypeHello, proto.Hello{Hostname: "slow-pc", AgentVersion: "0.27.0"})
	wait("hello", func(x *store.Device) bool { return x.LastSeenAt != nil })

	// The device's row is locked: every message waits for the database.
	tx, err := st.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `SELECT 1 FROM devices WHERE id=$1 FOR UPDATE`, d.ID); err != nil {
		t.Fatal(err)
	}
	say(proto.TypeHeartbeat, proto.Heartbeat{LoggedOnUser: "first"})
	say(proto.TypeInventory, proto.Inventory{Software: []proto.Software{{Name: "Tool"}}})
	say(proto.TypeHeartbeat, proto.Heartbeat{LoggedOnUser: "last"})
	time.Sleep(1500 * time.Millisecond) // several pings and their time limits
	if !srv.Connected(d.ID) || strings.Contains(log.String(), "agent disconnected") {
		t.Fatalf("the channel was closed while the database was slow:\n%s", log.String())
	}
	// The agent goes before the database is back.
	_ = ws.CloseNow()
	time.Sleep(200 * time.Millisecond)
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	wait("messages stored in order after the database was back", func(x *store.Device) bool {
		return x.LastUser == "last" && x.Inventory != nil && len(x.Inventory.Software) == 1 && !x.Connected
	})
}

// The queue between reading and handling: in order, bounded in number and
// size, what is waiting is still handed out after reading ended, but not
// after the channel was cancelled.
func TestMsgQueue(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	q := newMsgQueue()
	big := make([]byte, agentQueueBytes/2+1)
	done := make(chan int, 1)
	put := func(n int, data []byte) {
		go func() {
			for i := range n {
				if !q.put(ctx, readMsg{data: data, at: time.Unix(int64(i), 0)}) {
					done <- -1
					return
				}
			}
			done <- n
		}()
	}
	waits := func(what string) {
		t.Helper()
		select {
		case <-done:
			t.Fatalf("%s: the reader did not wait", what)
		case <-time.After(50 * time.Millisecond):
		}
	}
	put(3, big)
	waits("by size")
	if n := len(q.ch); n != 2 {
		t.Fatalf("%d large messages waiting", n)
	}
	for i := range 3 {
		if m, ok := q.next(ctx); !ok || m.at.Unix() != int64(i) {
			t.Fatalf("message %d: %v %v", i, m.at, ok)
		}
	}
	if n := <-done; n != 3 || q.bytes.Load() != 0 {
		t.Fatalf("%d put, %d bytes left", n, q.bytes.Load())
	}
	put(agentQueue+1, []byte("x"))
	waits("by number")
	if _, ok := q.next(ctx); !ok {
		t.Fatal("no message")
	}
	<-done
	q.end(context.DeadlineExceeded)
	if _, ok := q.next(ctx); !ok {
		t.Fatal("a waiting message was lost when reading ended")
	}
	cancel()
	if _, ok := q.next(ctx); ok {
		t.Fatal("a message was handed out after the channel was cancelled")
	}
}
