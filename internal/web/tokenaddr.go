package web

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/netacl"
	"github.com/max-zit/rmmzit/internal/store"
)

// API tokens tied to addresses: a token that leaked is worth nothing
// elsewhere. Tokens of a FullZit connection get the address FullZit had when
// they were made; tokens made by hand get what their owner enters. The limit
// is stored as addresses and networks with a space between them, "" for none.

const maxTokenAddrs = 20

// tokenAddresses checks entered addresses and returns them as they are
// stored.
func (s *Server) tokenAddresses(r *http.Request, entered string) (string, error) {
	in := netacl.Split(entered)
	if len(in) > maxTokenAddrs {
		return "", uiErrf("At most %d addresses.", maxTokenAddrs)
	}
	list := make([]netip.Prefix, 0, len(in))
	for _, a := range in {
		p, err := netacl.ParsePrefix(a)
		if err != nil {
			return "", uiErrf("%q is not an IP address or network (example: 192.168.1.0/24).", a)
		}
		if p.Bits() == 0 {
			return "", uiErr("This network is every address. Leave the field empty for a token without a limit.")
		}
		list = append(list, p)
	}
	if len(list) > 0 {
		n, err := s.Network(r.Context())
		if err != nil {
			return "", err
		}
		proxies, _ := netacl.Parse(n.TrustedProxies)
		for _, p := range list {
			if p.IsSingleIP() && netacl.Contains(proxies, p.Addr()) {
				return "", uiErrf("%s is a trusted proxy (Settings → Network): everybody comes from there. Enter the address of the tool itself.", p.Addr().String())
			}
		}
	}
	return strings.Join(slices.Compact(slices.Sorted(slices.Values(netacl.Strings(list)))), " "), nil
}

// tokenFromHere reports whether a token may be used from the caller.
func tokenFromHere(r *http.Request, limit string) bool {
	if limit == "" {
		return true
	}
	a, ok := netacl.AddrOf(r.RemoteAddr)
	if !ok {
		return false
	}
	list, err := netacl.Parse(strings.Fields(limit))
	return err == nil && netacl.Contains(list, a.WithZone(""))
}

// noteForeignUse records the use of a valid token from an address it is not
// tied to, and tells the administrators: the token is known to somebody
// else. Once an hour per token.
func (s *Server) noteForeignUse(ctx context.Context, u *store.User, t *store.APIToken, ip string) {
	s.log.Warn("API: token used from another address", "token", t.ID, "ip", ip)
	if ok, err := s.store.MarkOnce(ctx, "tokenaddr:"+strconv.FormatInt(t.ID, 10), s.now().Truncate(time.Hour)); err != nil || !ok {
		return
	}
	_ = s.store.Audit(context.WithoutCancel(ctx), u.Username, ip, "token.refused", "user:"+strconv.FormatInt(u.ID, 10),
		fmt.Sprintf("API token %q used from %s and refused: it works only from %s", t.Name, ip, t.SourceAddress))
	go s.mailAdmins(context.WithoutCancel(ctx), "RMMZit: an API token was used from another address", // #nosec G118 -- outlives the request; own timeout
		fmt.Sprintf("Somebody used the API token %q of %s from %s. It works only from %s, so the call was refused.\n\nThe token itself was right: if this was not you, delete it and make a new one (a FullZit connection: end it in Settings → FullZit connections and connect again). If the tool or FullZit has a new address, change the allowed addresses.\n",
			showControls(t.Name), u.Username, ip, t.SourceAddress))
}

// handleConnectionAddress changes from where the tokens of a FullZit
// connection may be used.
func (s *Server) handleConnectionAddress(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	id, _ := pathID(r, "cid")
	c, err := s.store.ConnectionByID(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		s.redirect(w, r, settingsConnPath, "Unknown action.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	limit, err := s.tokenAddresses(r, r.FormValue("addresses"))
	if err != nil {
		s.redirectErr(w, r, settingsConnPath, err)
		return
	}
	if !s.stepUp(w, r, "address of a FullZit connection", errWrongConfirm, func() (stepResult, error) {
		return s.checkConfirm(r, u, r.FormValue("password"))
	}, func(err error) { s.redirectErr(w, r, settingsConnPath, err) }) {
		return
	}
	if err := s.store.SetConnectionAddress(r.Context(), c.ID, limit); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "connect.address", "connect:"+strings.TrimPrefix(c.Origin, "https://"), "the tokens of FullZit at %s work from: %s (before: %s)",
		c.Origin, orDefault(limit, "everywhere"), orDefault(c.Address, "everywhere"))
	s.redirect(w, r, settingsConnPath, "Saved.")
}
