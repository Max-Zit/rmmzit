package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/rmmzit/internal/agent"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/web"
)

const (
	lanFZ      = "10.9.8.7"     // FullZit's address
	lanGateway = "192.168.88.1" // of the test agent
	lanOther   = "192.168.88.50"
)

type lanEnv struct {
	*env
	t     *testing.T
	d     *store.Device
	admin *client
	sec   string // the administrator's authenticator secret
	tok   fzTokens
	conn  *store.Connection
	stop  context.CancelFunc
}

type lanAnswer struct {
	ID          int64     `json:"id"`
	Status      string    `json:"status"`
	Error       string    `json:"error"`
	EndReason   string    `json:"end_reason"`
	Expires     time.Time `json:"expires_at"`
	Connections int       `json:"connections"`
	To          int64     `json:"bytes_to_device"`
	From        int64     `json:"bytes_from_device"`
}

// newLanEnv has everything switched on: an agent whose gateway echoes what
// it gets, a FullZit connection with the right, the console and the site.
func newLanEnv(t *testing.T) *lanEnv {
	e := &lanEnv{env: newEnv(t), t: t}
	e.useRealClock()
	ctx := t.Context()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	e.srv.CommandKey = key
	web.SetLanRecheck(50 * time.Millisecond)
	echo, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = echo.Close() })
	go func() {
		for {
			c, err := echo.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(c, c); _ = c.Close() }()
		}
	}()
	dial, allows := agent.LanDial, agent.LanAllows
	t.Cleanup(func() { agent.LanDial, agent.LanAllows = dial, allows })
	agent.LanDial = func(ctx context.Context, addr string) (net.Conn, error) {
		if strings.HasSuffix(addr, ":443") {
			return nil, errors.New("refused")
		}
		return (&net.Dialer{}).DialContext(ctx, "tcp", echo.Addr().String())
	}
	agent.LanAllows = func(a netip.Addr, approved bool, _ []netip.Addr) error {
		if a.String() != lanGateway && !approved {
			return errors.New("not the gateway")
		}
		return nil
	}
	e.d, e.stop = startAgent(t, e.env)
	t.Cleanup(func() { e.stop() })
	if err := e.st.SaveInventory(ctx, e.d.ID, &proto.Inventory{OS: proto.OSInfo{Name: "Microsoft Windows 11 Pro"}, Network: []proto.NetAdapter{{Name: "LAN", Gateways: []string{lanGateway}}}}); err != nil {
		t.Fatal(err)
	}
	e.admin, e.sec = e.setupAdmin("192.168.1.10")
	u, _ := e.st.UserByName(ctx, "admin")
	e.connect(u.ID, true, lanFZ)
	if err := e.st.SetSetting(ctx, "lan_passages", web.LanSettings{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	e.site(true)
	return e
}

func (e *lanEnv) connect(approver int64, right bool, addr string) {
	e.t.Helper()
	c, read, action, _, err := e.st.Connect(e.t.Context(), store.ConnectionGrant{Origin: fzOrigin, Name: "FZ", TokenName: "FullZit", Approver: approver, Actions: true, LanPassage: right, Address: addr})
	if err != nil {
		e.t.Fatal(err)
	}
	e.conn, e.tok = c, fzTokens{Read: read, Action: action}
}

func (e *lanEnv) site(on bool) {
	e.t.Helper()
	var until *time.Time
	if on {
		x := e.clock().Add(time.Hour)
		until = &x
	}
	if err := e.st.SetSiteLanUntil(e.t.Context(), e.d.SiteID, until); err != nil {
		e.t.Fatal(err)
	}
}

func (e *lanEnv) call(method, path, body, tok string) (int, lanAnswer) {
	w := e.raw(method, path, lanFZ, tok, body, nil)
	var a lanAnswer
	_ = json.Unmarshal(w.Body.Bytes(), &a)
	return w.Code, a
}

func (e *lanEnv) ask(addr, port string) (int, lanAnswer) {
	return e.call("POST", "/api/v1/devices/"+itoa(e.d.ID)+"/passages", `{"address":"`+addr+`","port":`+port+`,"minutes":30,"reason":"Router replacement #12"}`, e.tok.Action)
}

// dial opens a connection of a passage as FullZit does.
func (e *lanEnv) dial(id int64, ip, tok string) (*websocket.Conn, int) {
	e.t.Helper()
	h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = ip + ":40000"
		e.h.ServeHTTP(w, r)
	}))
	e.t.Cleanup(h.Close)
	ctx, cancel := context.WithTimeout(e.t.Context(), 20*time.Second)
	defer cancel()
	ws, r, err := websocket.Dial(ctx, h.URL+"/api/v1/passages/"+itoa(id)+"/stream", &websocket.DialOptions{HTTPHeader: http.Header{"Authorization": {"Bearer " + tok}}})
	if err != nil {
		if r == nil {
			e.t.Fatal(err)
		}
		return nil, r.StatusCode
	}
	e.t.Cleanup(func() { _ = ws.CloseNow() })
	return ws, 0
}

func (e *lanEnv) echo(ws *websocket.Conn, text string) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(e.t.Context(), 10*time.Second)
	defer cancel()
	if err := ws.Write(ctx, websocket.MessageBinary, []byte(text)); err != nil {
		e.t.Fatal(err)
	}
	got := ""
	for len(got) < len(text) {
		_, b, err := ws.Read(ctx)
		if err != nil {
			e.t.Fatal(err)
		}
		got += string(b)
	}
	if got != text {
		e.t.Fatalf("%q came back as %q", text, got)
	}
}

func (e *lanEnv) closed(what string, ws *websocket.Conn) {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(e.t.Context(), 8*time.Second)
	defer cancel()
	if _, _, err := ws.Read(ctx); err == nil || ctx.Err() != nil {
		e.t.Fatalf("%s: the connection is still open", what)
	}
}

func TestLanPassage(t *testing.T) {
	e := newLanEnv(t)
	n, p := e.ask(lanGateway, "22")
	if n != http.StatusCreated || p.Status != "open" || p.Expires.Sub(e.clock()) > 31*time.Minute {
		t.Fatalf("the gateway: %d %+v", n, p)
	}
	ws, code := e.dial(p.ID, lanFZ, e.tok.Action)
	if ws == nil {
		t.Fatal("no connection:", code)
	}
	e.echo(ws, "SSH-2.0-test")
	e.echo(ws, strings.Repeat("x", 60000))
	// Four at a time.
	for range proto.MaxLanConns - 1 {
		if c, code := e.dial(p.ID, lanFZ, e.tok.Action); c == nil {
			t.Fatal(code)
		}
	}
	if _, code := e.dial(p.ID, lanFZ, e.tok.Action); code != http.StatusTooManyRequests {
		t.Fatalf("a fifth connection: %d", code)
	}
	// Only the token that opened it, only from its address.
	for _, x := range []struct {
		ip, tok string
		want    int
	}{{"10.9.8.8", e.tok.Action, 403}, {lanFZ, e.tok.Read, 403}, {lanFZ, "czt_wrong", 401}} {
		if _, code := e.dial(p.ID, x.ip, x.tok); code != x.want {
			t.Errorf("from %s: %d, want %d", x.ip, code, x.want)
		}
	}
	// Visible, and ended by hand at once.
	dev := e.admin.get("/devices/" + itoa(e.d.ID)).body
	if !strings.Contains(dev, lanGateway) || !strings.Contains(dev, "/passages/"+itoa(p.ID)+"/end") || !strings.Contains(e.admin.get("/settings/passages").body, "Router replacement #12") {
		t.Fatal("the passage is not shown")
	}
	if r := e.admin.post("/passages/"+itoa(p.ID)+"/end", "back", "/devices/"+itoa(e.d.ID)); !strings.HasPrefix(r.loc, "/devices/") {
		t.Fatal(r.code, r.loc)
	}
	e.closed("End now", ws)
	var detail string
	if err := e.st.Pool().QueryRow(t.Context(), `SELECT detail FROM audit_log WHERE action='passage.end' ORDER BY id DESC LIMIT 1`).Scan(&detail); err != nil || !strings.Contains(detail, "4 connections, 58.6 KB to the device") {
		t.Errorf("the audit entry misses the traffic: %q %v", detail, err)
	}
	waitFor(t, "the count", func() bool {
		_, a := e.call("GET", "/api/v1/passages/"+itoa(p.ID), "", e.tok.Action)
		return a.Status == "ended" && a.Connections == 4 && a.To == 60012 && a.From == 60012
	})
	if _, code := e.dial(p.ID, lanFZ, e.tok.Action); code != http.StatusConflict {
		t.Fatalf("after the end: %d", code)
	}
	for _, a := range []string{"passage.open", "passage.connect", "passage.end"} {
		if !e.audited(t, a) {
			t.Error("not in the audit log:", a)
		}
	}
	// The device does not answer.
	_, q := e.ask(lanGateway, "443")
	if _, code := e.dial(q.ID, lanFZ, e.tok.Action); code != http.StatusBadGateway {
		t.Fatalf("closed port: %d", code)
	}
	if n, a := e.call("DELETE", "/api/v1/passages/"+itoa(q.ID), "", e.tok.Action); n != 200 || a.Status != "ended" {
		t.Fatal(n, a)
	}
	// An agent that is away.
	_, q = e.ask(lanGateway, "22")
	e.stop()
	waitFor(t, "the agent to go", func() bool { return !e.srv.Connected(e.d.ID) })
	if _, code := e.dial(q.ID, lanFZ, e.tok.Action); code != http.StatusServiceUnavailable {
		t.Fatalf("agent away: %d", code)
	}
}

// Any other address waits for an administrator.
func TestLanPassageApproval(t *testing.T) {
	e := newLanEnv(t)
	n, p := e.ask(lanOther, "22")
	if n != http.StatusAccepted || p.Status != "pending_approval" {
		t.Fatalf("%d %+v", n, p)
	}
	if _, code := e.dial(p.ID, lanFZ, e.tok.Action); code != http.StatusConflict {
		t.Fatalf("before the approval: %d", code)
	}
	if b := e.admin.get("/").body; !strings.Contains(b, `href="/approvals"`) || !regexp.MustCompile(`href="/approvals"(?s:.{0,400}?)>1<`).MatchString(b) {
		t.Error("the menu does not count the waiting passage")
	}
	if b := e.admin.get("/approvals").body; !strings.Contains(b, lanOther+":22") || !strings.Contains(b, "Router replacement #12") {
		t.Fatal("not under Approvals")
	}
	answer := "/passages/" + itoa(p.ID) + "/answer"
	tech := e.signedInFor(t, e.admin, "tina", e.d.CustomerID, "192.168.1.20")
	if r := tech.post(answer, "answer", "approve", "confirm", "x"); r.code != http.StatusForbidden {
		t.Fatalf("a technician approves: %d", r.code)
	}
	if r := e.admin.post(answer, "answer", "approve", "confirm", "000000"); r.code != http.StatusBadRequest {
		t.Fatalf("a wrong code: %d", r.code)
	}
	time.Sleep(time.Duration(30-time.Now().Unix()%30)*time.Second + 200*time.Millisecond) // a code works once
	if r := e.admin.post(answer, "answer", "approve", "confirm", e.code(e.sec)); r.loc != "/approvals" {
		t.Fatal(r.code, r.loc)
	}
	ws, code := e.dial(p.ID, lanFZ, e.tok.Action)
	if ws == nil {
		t.Fatal("after the approval:", code)
	}
	e.echo(ws, "hello")
	// Refused.
	_, q := e.ask(lanOther, "80")
	e.admin.post("/passages/"+itoa(q.ID)+"/answer", "answer", "refuse")
	if _, a := e.call("GET", "/api/v1/passages/"+itoa(q.ID), "", e.tok.Action); a.Status != "refused" {
		t.Fatalf("%+v", a)
	}
	// Two at a time per customer.
	if n, _ := e.ask(lanOther, "80"); n != http.StatusAccepted {
		t.Fatal(n)
	}
	if n, _ := e.ask(lanOther, "80"); n != http.StatusTooManyRequests {
		t.Fatalf("a third passage: %d", n)
	}
}

// What must not be asked for at all.
func TestLanPassageRefused(t *testing.T) {
	e := newLanEnv(t)
	ctx := t.Context()
	for _, a := range [][2]string{{"8.8.8.8", "22"}, {"127.0.0.1", "22"}, {"169.254.169.254", "80"}, {"router.local", "22"}, {"::1", "22"}, {lanGateway, "0"}, {lanGateway, "70000"}} {
		if n, _ := e.ask(a[0], a[1]); n != http.StatusBadRequest {
			t.Errorf("%s:%s: %d", a[0], a[1], n)
		}
	}
	if n, a := e.ask(lanGateway, "3389"); n != http.StatusConflict || !strings.Contains(a.Error, "port") {
		t.Errorf("a port nobody allowed: %d %s", n, a.Error)
	}
	if n, _ := e.call("POST", "/api/v1/devices/"+itoa(e.d.ID)+"/passages", `{"address":"`+lanGateway+`","port":22,"minutes":121,"reason":"x"}`, e.tok.Action); n != http.StatusBadRequest {
		t.Errorf("121 minutes: %d", n)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.st.Pool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct{ name, on, off string }{
		{"console switch", `UPDATE settings SET value='{"enabled":false}' WHERE key='lan_passages'`, `UPDATE settings SET value='{"enabled":true}' WHERE key='lan_passages'`},
		{"site switch", `UPDATE sites SET lan_passage_until=NULL`, `UPDATE sites SET lan_passage_until=now()+interval '1 hour'`},
		{"site switch over", `UPDATE sites SET lan_passage_until=now()-interval '1 second'`, `UPDATE sites SET lan_passage_until=now()+interval '1 hour'`},
		{"domain controller", `UPDATE devices SET domain_controller=true`, `UPDATE devices SET domain_controller=false`},
		{"locked", `UPDATE devices SET locked_at=now(), locked_by='x'`, `UPDATE devices SET locked_at=NULL, locked_by=NULL`},
		{"isolated", `UPDATE devices SET isolated=true, isolated_at=now()`, `UPDATE devices SET isolated=false, isolated_at=NULL`},
	} {
		// While it is so, nothing is opened; while a passage is open, it ends.
		_, p := e.ask(lanGateway, "22")
		ws, code := e.dial(p.ID, lanFZ, e.tok.Action)
		if ws == nil {
			t.Fatalf("%s: before: %d %+v", c.name, code, p)
		}
		exec(c.on)
		e.closed(c.name, ws)
		if n, a := e.ask(lanGateway, "22"); n < 400 {
			t.Errorf("%s: %d %+v", c.name, n, a)
		}
		exec(c.off)
		if _, code := e.dial(p.ID, lanFZ, e.tok.Action); code != http.StatusConflict {
			t.Errorf("%s: a passage that was ended goes on: %d", c.name, code)
		}
	}
	// The approver is no administrator any more: the connection is gone too.
	_, p := e.ask(lanGateway, "22")
	ws, _ := e.dial(p.ID, lanFZ, e.tok.Action)
	exec(`UPDATE users SET role='technician'`)
	e.closed("approver not an administrator", ws)
	if n, _ := e.ask(lanGateway, "22"); n != http.StatusUnauthorized {
		t.Errorf("approver not an administrator: %d", n)
	}
	exec(`UPDATE users SET role='admin'`)
	u, _ := e.st.UserByName(ctx, "admin")
	e.connect(u.ID, true, lanFZ)
	// The connection gets other addresses, or new secrets: what is open ends,
	// the passage itself stays.
	c, err := e.st.ConnectionByOrigin(ctx, fzOrigin)
	if err != nil {
		t.Fatal(err)
	}
	_, p = e.ask(lanGateway, "22")
	ws, _ = e.dial(p.ID, lanFZ, e.tok.Action)
	if err := e.st.SetConnectionAddress(ctx, c.ID, "10.1.1.1"); err != nil {
		t.Fatal(err)
	}
	e.closed("other addresses", ws)
	e.connect(u.ID, true, lanFZ)
	ws, code := e.dial(p.ID, lanFZ, e.tok.Action)
	if ws == nil {
		t.Fatal("after a renewal:", code)
	}
	e.connect(u.ID, true, lanFZ)
	e.closed("new secrets", ws)
	// A device moved to another site; a token without the right, without an
	// address, or deleted.
	_, p = e.ask(lanGateway, "22")
	ws, _ = e.dial(p.ID, lanFZ, e.tok.Action)
	if err := e.st.EndConnection(ctx, e.conn.ID); err != nil {
		t.Fatal(err)
	}
	e.closed("connection ended", ws)
	e.connect(u.ID, false, lanFZ)
	if n, _ := e.ask(lanGateway, "22"); n != http.StatusForbidden {
		t.Errorf("without the right: %d", n)
	}
	e.connect(u.ID, true, "")
	if n, _ := e.ask(lanGateway, "22"); n != http.StatusForbidden {
		t.Errorf("not tied to an address: %d", n)
	}
	e.connect(u.ID, true, lanFZ)
	if n, _ := e.call("POST", "/api/v1/devices/"+itoa(e.d.ID)+"/passages", `{"address":"`+lanGateway+`","port":22,"minutes":5,"reason":"x"}`, e.tok.Read); n != http.StatusForbidden {
		t.Errorf("the read token: %d", n)
	}
	_, p = e.ask(lanGateway, "22")
	ws, _ = e.dial(p.ID, lanFZ, e.tok.Action)
	c2, _ := e.st.CreateCustomer(ctx, "Other", "")
	s2, _ := e.st.CreateSite(ctx, c2, "Other", "", "")
	if _, err := e.st.MoveDevice(ctx, e.d.ID, s2); err != nil {
		t.Fatal(err)
	}
	e.closed("moved", ws)
}

// The right is a choice of its own on the page, never ticked by itself.
func TestLanRightOnConnectPage(t *testing.T) {
	e := newEnv(t)
	admin, sec := e.setupAdmin("192.168.1.10")
	grant := func(kv ...string) url.Values {
		t.Helper()
		e.advance(31 * time.Second)
		_, q := e.allow(t, admin, fzQuery(), append([]string{"answer", "allow", "address", "fz.example.com", "confirm", e.code(sec)}, kv...)...)
		return q
	}
	has := func() bool { l, _ := e.st.Connections(context.Background()); return l[0].LanPassage }
	if n, _, _ := e.exchange(lanFZ, grant("actions", "1").Get("code"), fzVerifier, fzCallback); n != 200 || has() {
		t.Fatal("given without being chosen", n)
	}
	if n, _, _ := e.exchange(lanFZ, grant("actions", "1", "lan", "1").Get("code"), fzVerifier, fzCallback); n != 200 || !has() {
		t.Fatal("not given", n)
	}
	if b := admin.get(fzQuery()).body; !strings.Contains(b, `name="lan" value="1" >`) {
		t.Fatal("ticked by itself at a renewal")
	}
	if n, _, _ := e.exchange(lanFZ, grant("lan", "1").Get("code"), fzVerifier, fzCallback); n != 200 || has() {
		t.Fatal("without actions", n)
	}
}
