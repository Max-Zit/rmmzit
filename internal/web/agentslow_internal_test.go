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
	oldEvery, oldWait := pingEvery, agentPingReadTimeout
	pingEvery, agentPingReadTimeout = 50*time.Millisecond, 300*time.Millisecond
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
	var ended sync.WaitGroup
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ended.Add(1)
		defer ended.Done()
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{PublicKey: pub}}}
		srv.handleConnect(w, r)
	}))
	defer func() {
		ts.CloseClientConnections()
		ended.Wait()
		ts.Close()
		pingEvery, agentPingReadTimeout = oldEvery, oldWait
		st.Close()
	}()
	asked := make(chan struct{}, 10) // inventory requests
	connect := func() *websocket.Conn {
		t.Helper()
		ws, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(ts.URL, "http"), nil)
		if err != nil {
			t.Fatal(err)
		}
		go func() { // answers the pings
			for {
				_, b, err := ws.Read(ctx)
				if err != nil {
					return
				}
				if strings.Contains(string(b), proto.TypeInventoryRequest) {
					asked <- struct{}{}
				}
			}
		}()
		return ws
	}
	ws := connect()
	defer func() { _ = ws.CloseNow() }()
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
	lock := func() (unlock func()) {
		t.Helper()
		tx, err := st.Pool().Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM devices WHERE id=$1 FOR UPDATE`, d.ID); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := tx.Rollback(ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	unlock := lock()
	say(proto.TypeHeartbeat, proto.Heartbeat{LoggedOnUser: "first"})
	say(proto.TypeInventory, proto.Inventory{Software: []proto.Software{{Name: "Tool"}}})
	say(proto.TypeHeartbeat, proto.Heartbeat{LoggedOnUser: "last"})
	time.Sleep(1500 * time.Millisecond) // several pings and their time limits
	if !srv.Connected(d.ID) || strings.Contains(log.String(), "agent disconnected") {
		t.Fatalf("the channel was closed while the database was slow:\n%s", log.String())
	}
	// The agent goes before the database is back: the device is offline at
	// once, and a command does not go into the dead channel.
	_ = ws.CloseNow()
	left := time.Now()
	for i := 0; srv.Connected(d.ID); i++ {
		if i == 100 {
			t.Fatal("a channel that ended still counts as open")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := srv.call(ctx, d.ID, "test", proto.KindSvcList, nil, nil, time.Minute); err != ErrOffline || len(srv.hub.connectedIDs()) != 0 {
		t.Fatalf("command to a channel that ended: %v", err)
	}
	time.Sleep(500 * time.Millisecond)
	unlock()
	wait("messages stored in order after the database was back", func(x *store.Device) bool {
		return x.LastUser == "last" && x.Inventory != nil && len(x.Inventory.Software) == 1 && !x.Connected
	})
	if x, _ := st.Device(ctx, d.ID); x.LastSeenAt.After(left) {
		t.Fatalf("last seen %v, but the agent left at %v", x.LastSeenAt, left)
	}

	// An inventory that waited while the agent connected again is not
	// stored; the server asks for it, once.
	ws = connect()
	say(proto.TypeHello, proto.Hello{Hostname: "slow-pc"})
	wait("second hello", func(x *store.Device) bool { return x.LastSeenAt.After(left) })
	unlock = lock()
	say(proto.TypeHeartbeat, proto.Heartbeat{LoggedOnUser: "third"})
	say(proto.TypeInventory, proto.Inventory{Software: []proto.Software{{Name: "A"}, {Name: "B"}}})
	time.Sleep(200 * time.Millisecond)
	old := ws
	ws = connect()
	unlock()
	_ = old.CloseNow()
	say(proto.TypeHello, proto.Hello{Hostname: "slow-pc"})
	for range 20 { // the old channel may still be ending at the hello
		say(proto.TypeHeartbeat, proto.Heartbeat{LoggedOnUser: "fourth"})
		time.Sleep(50 * time.Millisecond)
	}
	if n := len(asked); n != 1 {
		t.Fatalf("the lost inventory was asked for %d times; log:\n%s", n, log.String())
	}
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
	if n := len(q.ch); n != 1 {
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

// The mark of a lost inventory stays until the device was really asked.
func TestLostInventoryMark(t *testing.T) {
	now := time.Now()
	s := &Server{hub: newHub(), now: func() time.Time { return now }}
	s.hub.inventoryLost(5, false)
	gone := &agentConn{deviceID: 5}
	gone.gone.Store(true)
	s.askLostInventory(context.Background(), gone) // must not touch the closed channel
	if !s.hub.takeLostInventory(5, now) {
		t.Fatal("the mark was used up by a channel that ended")
	}
	s.hub.inventoryLost(5, false)
	if s.hub.takeLostInventory(5, now) {
		t.Fatal("asked twice within the hour")
	}
	s.hub.inventoryLost(5, true)
	if !s.hub.takeLostInventory(5, now) {
		t.Fatal("a request that did not go out counts as asked")
	}
}
