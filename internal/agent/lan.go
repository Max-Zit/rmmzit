package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/max-zit/rmmzit/internal/proto"
)

// The agent's end of a passage (proto.LanOpen). It carries bytes and does
// not look into them. The target is checked here again with what this
// computer knows: a device in a network it is itself connected to, never
// the computer, never the RMMZit server, and without the approval of an
// administrator only the default gateway.

const (
	lanDialTimeout = 10 * time.Second
	maxLanStreams  = 8
	lanWriteLimit  = time.Minute
)

var lanStreams atomic.Int32

// LanDial connects to the target and LanAllows checks it (tests replace
// them: a test computer has no other device beside it).
var (
	LanDial = func(ctx context.Context, addr string) (net.Conn, error) {
		d := net.Dialer{Timeout: lanDialTimeout}
		return d.DialContext(ctx, "tcp", addr)
	}
	LanAllows = func(target netip.Addr, approved bool, server []netip.Addr) error {
		n, err := localNets()
		if err != nil {
			return err
		}
		return n.allows(target, approved, server)
	}
)

func init() {
	register(proto.KindLanOpen, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a proto.LanOpen
		if err := args(raw, &a); err != nil {
			return nil, err
		}
		if a.Session == "" || a.Token == "" || len(a.Session) > 64 {
			return nil, errors.New("bad request")
		}
		if self == nil || self.runCtx == nil {
			return nil, errors.New("the agent is not running")
		}
		if st, err := loadIsolation(self.Dir); err != nil || st != nil && st.Isolated {
			return nil, errors.New("this computer is isolated from the network")
		}
		left := time.Until(a.Until)
		if left <= 0 || left > (proto.MaxLanMinutes+5)*time.Minute {
			return nil, errors.New("the time of the passage is over (or the clock of this computer is wrong)")
		}
		target, err := proto.CheckLanTarget(a.Address, a.Port)
		if err != nil {
			return nil, err
		}
		server := serverAddrs(ctx, self.Cfg.ServerURL)
		if c := self.connAddr.Load(); c != nil && c.IsValid() && (len(server) == 0 || !viaProxy(self.Cfg.ServerURL)) {
			server = append(server, c.Addr().Unmap().WithZone(""))
		}
		if len(server) == 0 {
			return nil, errors.New("the address of the RMMZit server cannot be found, so it cannot be excluded")
		}
		if err := LanAllows(target, a.Approved, server); err != nil {
			return nil, err
		}
		if lanStreams.Add(1) > maxLanStreams {
			lanStreams.Add(-1)
			return nil, errors.New("too many open connections through this computer")
		}
		conn, err := LanDial(ctx, net.JoinHostPort(target.String(), strconv.Itoa(a.Port)))
		if err != nil {
			lanStreams.Add(-1)
			return nil, fmt.Errorf("the device does not answer: %w", err)
		}
		sctx, cancel := context.WithDeadline(self.runCtx, a.Until)
		go func() {
			defer lanStreams.Add(-1)
			defer cancel()
			defer conn.Close()
			ws, err := dialStream(sctx, helperDir, a.Session, a.Token)
			if err != nil {
				self.Log.Warn("passage: cannot connect the stream", "err", err)
				return
			}
			carry(sctx, ws, conn, self.Log)
		}()
		return nil, nil
	})
}

// carry copies between the stream and the device until one side ends or
// ctx does.
func carry(ctx context.Context, ws *websocket.Conn, conn net.Conn, log *slog.Logger) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	defer ws.CloseNow()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	var use inUse
	go keepAlive(ctx, lanPinger{ws, &use}, streamPingEvery, streamPingWait)
	done := make(chan struct{}, 2)
	go func() { // device → server
		buf := make([]byte, proto.LanChunk/2)
		for {
			n, err := conn.Read(buf)
			if n > 0 {
				wctx, wcancel := context.WithTimeout(ctx, lanWriteLimit)
				end := use.begin()
				werr := ws.Write(wctx, websocket.MessageBinary, buf[:n])
				end()
				wcancel()
				if werr != nil {
					break
				}
			}
			if err != nil {
				if errors.Is(err, io.EOF) {
					_ = ws.Close(websocket.StatusNormalClosure, "")
				}
				break
			}
		}
		done <- struct{}{}
	}()
	go func() { // server → device
		for {
			typ, b, err := ws.Read(ctx)
			if err != nil || typ != websocket.MessageBinary {
				break
			}
			_ = conn.SetWriteDeadline(time.Now().Add(lanWriteLimit))
			end := use.begin()
			_, err = conn.Write(b)
			end()
			if err != nil {
				break
			}
		}
		done <- struct{}{}
	}()
	<-done
	log.Info("passage: a connection ended")
}

// viaProxy: the agent reaches its server through a proxy, so the address it
// is connected to is not the server's.
func viaProxy(server string) bool {
	r, err := http.NewRequest(http.MethodGet, server, nil)
	if err != nil {
		return false
	}
	p, err := http.ProxyFromEnvironment(r)
	return err == nil && p != nil
}

// inUse says whether a connection is carrying data. While one side takes
// its time (a router that writes a new system to its flash), nobody reads
// the answers to pings on the other: a missing one means nothing then.
type inUse struct {
	writing atomic.Int32
	last    atomic.Int64 // Unix nanoseconds
}

// begin notes a write; the returned function its end.
func (u *inUse) begin() func() {
	u.writing.Add(1)
	return func() {
		u.last.Store(time.Now().UnixNano())
		u.writing.Add(-1)
	}
}

func (u *inUse) now() bool {
	return u.writing.Load() > 0 || time.Since(time.Unix(0, u.last.Load())) < lanWriteLimit+streamPingWait
}

// lanPinger pings only a connection that carries nothing.
type lanPinger struct {
	*websocket.Conn
	use *inUse
}

func (p lanPinger) Ping(ctx context.Context) error {
	if p.use.now() {
		return nil
	}
	err := p.Conn.Ping(ctx)
	if p.use.now() {
		return nil // it was used meanwhile
	}
	return err
}

// lanNets are the networks of this computer.
type lanNets struct {
	own      []netip.Addr   // its addresses
	nets     []netip.Prefix // the networks it is connected to
	gateways []netip.Addr
}

func localNets() (lanNets, error) {
	var n lanNets
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return n, err
	}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			continue
		}
		n.own = append(n.own, p.Addr().Unmap())
		n.nets = append(n.nets, p.Masked())
	}
	n.gateways = lanGateways()
	return n, nil
}

// allows reports why target must not be reached.
func (n lanNets) allows(target netip.Addr, approved bool, server []netip.Addr) error {
	if slices.Contains(n.own, target) {
		return errors.New("this is an address of the computer itself")
	}
	if slices.Contains(server, target) {
		return errors.New("this is the address of the RMMZit server")
	}
	direct := func(p netip.Prefix) bool {
		// Not the addresses of the network itself; a /32 or a point-to-point
		// link has no neighbours.
		return p.Bits() < p.Addr().BitLen()-1 && p.Contains(target) && p.Addr() != target && !isBroadcast(p, target)
	}
	if !slices.ContainsFunc(n.nets, direct) {
		return errors.New("the address is not in a network this computer is connected to")
	}
	if !approved && !slices.Contains(n.gateways, target) {
		return errors.New("the address is not the default gateway of this computer; an administrator must approve it")
	}
	return nil
}

func isBroadcast(p netip.Prefix, a netip.Addr) bool {
	return a.Is4() && !p.Contains(a.Next())
}

// serverAddrs are the addresses of the RMMZit server.
func serverAddrs(ctx context.Context, serverURL string) []netip.Addr {
	u, err := url.Parse(serverURL)
	if err != nil {
		return nil
	}
	rctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	list, _ := net.DefaultResolver.LookupNetIP(rctx, "ip", u.Hostname())
	for i := range list {
		list[i] = list[i].Unmap()
	}
	return list
}

func parseGateways(list []string) []netip.Addr {
	var out []netip.Addr
	for _, s := range list {
		if a, err := netip.ParseAddr(s); err == nil && a.IsValid() && !a.IsUnspecified() {
			out = append(out, a.Unmap().WithZone(""))
		}
	}
	return out
}
