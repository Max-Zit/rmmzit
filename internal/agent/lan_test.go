package agent

import (
	"context"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/coder/websocket"
)

func TestLanNetsAllows(t *testing.T) {
	ad, pf := netip.MustParseAddr, netip.MustParsePrefix
	n := lanNets{
		own:      []netip.Addr{ad("192.168.1.20"), ad("10.8.0.2"), ad("127.0.0.1")},
		nets:     []netip.Prefix{pf("192.168.1.0/24"), pf("10.8.0.2/32"), pf("127.0.0.0/8"), pf("fd00:1::/64")},
		gateways: []netip.Addr{ad("192.168.1.1"), ad("10.99.0.1")},
	}
	server := []netip.Addr{ad("192.168.1.5")}
	for _, tc := range []struct {
		addr     string
		approved bool
		ok       bool
	}{
		{"192.168.1.1", false, true},   // the gateway
		{"192.168.1.77", false, false}, // another device, nobody approved it
		{"192.168.1.77", true, true},   //
		{"fd00:1::9", true, true},      //
		{"192.168.1.20", true, false},  // the computer itself
		{"192.168.1.5", true, false},   // the RMMZit server
		{"192.168.2.1", true, false},   // behind the router
		{"10.99.0.1", false, false},    // a gateway that is not in a connected network
		{"10.8.0.3", true, false},      // a /32 has no neighbours
		{"192.168.1.255", true, false}, // everybody
		{"192.168.1.0", true, false},   // the network itself
	} {
		if err := n.allows(ad(tc.addr), tc.approved, server); (err == nil) != tc.ok {
			t.Errorf("%s (approved %v): %v", tc.addr, tc.approved, err)
		}
	}
}

func TestLocalNets(t *testing.T) {
	n, err := localNets()
	if err != nil || len(n.own) == 0 || len(n.own) != len(n.nets) {
		t.Fatalf("%+v, %v", n, err)
	}
	t.Logf("gateways: %v", n.gateways)
}

// Bytes go both ways unchanged; the end of the time ends the connection.
func TestCarry(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	ended := make(chan struct{}, 1)
	limit := time.Minute
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		ws.SetReadLimit(1 << 20)
		conn, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			return
		}
		cctx, ccancel := context.WithTimeout(ctx, limit)
		defer ccancel()
		carry(cctx, ws, conn, slog.New(slog.DiscardHandler))
		ended <- struct{}{}
	}))
	defer h.Close()
	open := func() *websocket.Conn {
		ws, _, err := websocket.Dial(ctx, h.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		ws.SetReadLimit(1 << 20)
		return ws
	}
	ws := open()
	out := make([]byte, 300<<10)
	for i := range out {
		out[i] = byte(i * 7)
	}
	go func() {
		for i := 0; i < len(out); i += 50 << 10 {
			_ = ws.Write(ctx, websocket.MessageBinary, out[i:min(i+50<<10, len(out))])
		}
	}()
	var in []byte
	for len(in) < len(out) {
		_, b, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(len(in), err)
		}
		in = append(in, b...)
	}
	if string(in) != string(out) {
		t.Fatal("the bytes changed")
	}
	_ = ws.Close(websocket.StatusNormalClosure, "")
	select {
	case <-ended:
	case <-ctx.Done():
		t.Fatal("the connection stays after the stream ended")
	}
	limit = 300 * time.Millisecond
	ws = open()
	if _, _, err := ws.Read(ctx); err == nil || ctx.Err() != nil {
		t.Fatal("open after its time:", err)
	}
}
