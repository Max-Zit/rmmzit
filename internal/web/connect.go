package web

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/netacl"
	"github.com/max-zit/rmmzit/internal/store"
)

// CONNECT v1: FullZit (the central console) is connected with one click
// instead of copied API tokens. FullZit sends the administrator's browser to
// GET /connect, the administrator allows it there, and the two servers
// exchange a one-time code for two API tokens (OAuth 2.0 authorization code
// with PKCE S256, reduced to what is needed). The same text holds for all
// Zit products; where it asks for a check, the check is here.

const (
	connectCallback  = "/connect/callback"
	connectFormFor   = 15 * time.Minute // from the page to Allow
	connectCodeFor   = 2 * time.Minute
	connectFresh     = 5 * time.Minute // sign-in that confirms for an account without a password here
	connectFailsMax  = 10              // wrong codes per minute and address
	maxConnectForms  = 500
	settingsConnPath = "/settings/connections"
)

// connectRequest is a checked request of a FullZit.
type connectRequest struct {
	Origin    string // https://host[:port], lower case
	Redirect  string
	Name      string // text of a stranger
	State     string
	Challenge string
	Actions   bool // access=read_act
}

// connectForm is a request shown to an administrator, waiting for Allow. It
// stays on the server: the form carries only its key.
type connectForm struct {
	req     connectRequest
	session string // hash of the session it was shown to
	until   time.Time
}

// connectCode is an allowed request, waiting for its exchange.
type connectCode struct {
	req     connectRequest
	grant   store.ConnectionGrant
	by      string
	until   time.Time
	used    bool
	twice   bool  // used again, maybe while the exchange still ran
	connect int64 // the connection it made
}

// connects holds what waits. A restart of the server drops it: the
// administrator starts again from FullZit.
type connects struct {
	mu    sync.Mutex
	forms map[string]*connectForm
	codes map[[32]byte]*connectCode
	fails map[string][]time.Time
}

// prune drops what is out of date; the caller holds the lock.
func (c *connects) prune(now time.Time) {
	for k, f := range c.forms {
		if !now.Before(f.until) {
			delete(c.forms, k)
		}
	}
	for k, x := range c.codes {
		if !now.Before(x.until) {
			delete(c.codes, k)
		}
	}
	for k, l := range c.fails {
		if len(prune(l, now.Add(-time.Minute))) == 0 {
			delete(c.fails, k)
		}
	}
}

var (
	b64urlRE = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)
	hostRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
)

// connectParams are the parameters of GET /connect; anything else is
// refused. b marks the page that reloaded itself (connectBounce).
var connectParams = map[string]bool{"client": true, "v": true, "name": true, "redirect_uri": true, "state": true, "code_challenge": true, "access": true, "b": true}

// parseConnect checks a request completely.
func parseConnect(raw string) (connectRequest, error) {
	var c connectRequest
	bad := func(what string) (connectRequest, error) {
		return connectRequest{}, fmt.Errorf("%w (%s)", errConnectLink, what)
	}
	if len(raw) > 2000 {
		return bad("too long")
	}
	q, err := url.ParseQuery(raw)
	if err != nil {
		return bad("query")
	}
	for k, v := range q {
		if !connectParams[k] || len(v) != 1 {
			return bad("unknown or repeated parameter")
		}
	}
	if q.Get("client") != "fullzit" || q.Get("v") != "1" {
		return bad("client or version")
	}
	if b, ok := q["b"]; ok && b[0] != "1" {
		return bad("b")
	}
	c.State, c.Challenge = q.Get("state"), q.Get("code_challenge")
	if len(c.State) < 32 || len(c.State) > 200 || !b64urlRE.MatchString(c.State) {
		return bad("state")
	}
	if len(c.Challenge) != 43 || !b64urlRE.MatchString(c.Challenge) {
		return bad("code_challenge")
	}
	switch q.Get("access") {
	case "read":
	case "read_act":
		c.Actions = true
	default:
		return bad("access")
	}
	c.Redirect = q.Get("redirect_uri")
	if c.Origin, err = connectOrigin(c.Redirect); err != nil {
		return bad("redirect_uri")
	}
	c.Name = connectName(q.Get("name"))
	return c, nil
}

// connectOrigin is the origin of a redirect_uri, which must be
// https://host[:port]/connect/callback and nothing else.
func connectOrigin(redirect string) (string, error) {
	bad := fmt.Errorf("not a FullZit %s address", "callback")
	if len(redirect) > 300 || !strings.HasPrefix(redirect, "https://") || !strings.HasSuffix(redirect, connectCallback) {
		return "", bad
	}
	host := strings.TrimSuffix(strings.TrimPrefix(redirect, "https://"), connectCallback)
	origin, err := connectHost(host)
	if err != nil || origin+connectCallback != redirect {
		return "", bad // also when it is written in another way than the origin
	}
	return origin, nil
}

// connectHost turns "host", "host:port" or "[v6]:port" (lower case,
// punycode) into an origin; port 443 is left out.
func connectHost(h string) (string, error) {
	bad := fmt.Errorf("not a %s", "host name")
	host, port := h, ""
	if strings.HasPrefix(h, "[") {
		i := strings.IndexByte(h, ']')
		if i < 0 {
			return "", bad
		}
		a, err := netip.ParseAddr(h[1:i])
		if err != nil || !a.Is6() || a.Zone() != "" || a.String() != h[1:i] {
			return "", bad
		}
		host = h[:i+1]
		if rest := h[i+1:]; rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", bad
			}
			port = rest[1:]
			if port == "" {
				return "", bad
			}
		}
	} else {
		if n, p, ok := strings.Cut(h, ":"); ok {
			host, port = n, p
			if p == "" {
				return "", bad
			}
		}
		if len(host) > 253 || !hostRE.MatchString(host) {
			return "", bad
		}
	}
	if port == "" || port == "443" {
		return "https://" + host, nil
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || strconv.Itoa(n) != port {
		return "", bad
	}
	return "https://" + host + ":" + port, nil
}

// typedOrigin reads a FullZit address as a person types it: with or without
// https:// and a / at the end, in any case.
func typedOrigin(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimSuffix(strings.TrimPrefix(s, "https://"), "/")
	o, err := connectHost(s)
	if err != nil {
		return ""
	}
	return o
}

// connectName is the name FullZit gives itself, made harmless: printable, at
// most 60 characters. The template escapes it.
func connectName(s string) string {
	s = oneLine(strings.ToValidUTF8(s, ""), 1000)
	if r := []rune(s); len(r) > 60 {
		s = string(r[:60])
	}
	return s
}

// ---- the page

type connectData struct {
	Req       connectRequest
	Host      string // the origin without https://
	Known     *store.Connection
	Form      string // key of the waiting request
	Address   string // what the administrator typed
	Actions   bool
	RunAsUser bool
	ManageAD  bool
	CreateAD  bool // may ask for new domain accounts
	Lan       bool // may open network passages
	LanOn     bool // the console allows them at all
	AsUserOn  bool // the console allows scripts as the signed-in user at all
	OwnSSO    bool // the account signed in through this FullZit, which is not known
	// OwnRenewal: ... which is known; it may be renewed, but not get more.
	OwnRenewal bool
	Days       int
}

// connectBounce answers the first request, which comes from FullZit's site:
// the session cookie is SameSite=Strict, so the browser did not send it.
// The page opens the same address again by itself, from this site.
func connectBounce(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	q.Set("b", "1")
	goOn(w, "/connect?"+q.Encode())
}

// goOn answers with a page of this site that opens a local address by
// itself. A redirect would not do after a request that came from another
// site (an identity provider, FullZit): the browser counts the whole chain
// as coming from there and leaves out the SameSite=Strict session cookie.
func goOn(w http.ResponseWriter, local string) {
	to := html.EscapeString(local)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	_, _ = fmt.Fprintf(w, `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>RMMZit</title><meta http-equiv="refresh" content="0;url=%s"></head><body><p><a href="%s">Continue</a></p></body></html>`, to, to)
}

func (s *Server) connectError(w http.ResponseWriter, r *http.Request, status int, err error) {
	p := &Page{Title: "Connect FullZit", Data: &connectData{}}
	p.Error = s.errText(r, err)
	w.Header().Set("Referrer-Policy", "no-referrer")
	s.render(w, r, status, "connecterror", p)
}

// handleConnectPage is GET /connect.
func (s *Server) handleConnectPage(w http.ResponseWriter, r *http.Request) {
	req, err := parseConnect(r.URL.RawQuery)
	if err != nil {
		s.connectError(w, r, http.StatusBadRequest, err)
		return
	}
	if userFrom(r) == nil {
		// Sec-Fetch-Site: after a sign-in at an identity provider the browser
		// comes from another site too, with the marker already set.
		if site := r.Header.Get("Sec-Fetch-Site"); r.URL.Query().Get("b") != "1" || site == "cross-site" || site == "same-site" {
			connectBounce(w, r)
			return
		}
	}
	s.requireUser(s.requireAdmin(func(w http.ResponseWriter, r *http.Request) {
		d, err := s.connectFormFor(r, req)
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		s.audit(r, "connect.show", "connect:"+d.Host, "FullZit at %s asks for a connection (%s)", req.Origin, connectAccess(store.Connection{Actions: req.Actions}))
		s.showConnect(w, r, http.StatusOK, d, "")
	})).ServeHTTP(w, r)
}

// connectFormFor keeps the request on the server and builds its page.
func (s *Server) connectFormFor(r *http.Request, req connectRequest) (*connectData, error) {
	d, err := s.connectDataFor(r, req)
	if err != nil {
		return nil, err
	}
	d.Form = auth.RandomToken(24)
	now := s.now()
	s.connects.mu.Lock()
	defer s.connects.mu.Unlock()
	s.connects.prune(now)
	if len(s.connects.forms) >= maxConnectForms {
		return nil, fmt.Errorf("%d connection pages are open", maxConnectForms)
	}
	if s.connects.forms == nil {
		s.connects.forms = map[string]*connectForm{}
	}
	s.connects.forms[d.Form] = &connectForm{req: req, session: sessionFrom(r).Hash, until: now.Add(connectFormFor)}
	return d, nil
}

func (s *Server) connectDataFor(r *http.Request, req connectRequest) (*connectData, error) {
	u := userFrom(r)
	d := &connectData{Req: req, Host: strings.TrimPrefix(req.Origin, "https://"), Actions: req.Actions, AsUserOn: s.security(r.Context()).ScriptsAsUser, Days: store.ConnectionDays}
	if u.Source != "local" {
		d.Days = store.MaxDirectoryTokenDays
	}
	known, err := s.store.ConnectionByOrigin(r.Context(), req.Origin)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, err
	}
	d.Known = known
	if x, err := s.lanSettings(r.Context()); err == nil {
		d.LanOn = x.Enabled
	}
	own := u.Source == "sso" && s.ssoIs(r.Context(), req.Origin)
	d.OwnSSO, d.OwnRenewal = own && known == nil, own && known != nil
	return d, nil
}

// ssoIs reports whether single sign-on of this console goes to origin.
func (s *Server) ssoIs(ctx context.Context, origin string) bool {
	c := s.SSO(ctx)
	for _, a := range []string{c.Issuer, c.MetadataURL} {
		if u, err := url.Parse(a); err == nil && u.Host != "" && typedOrigin(u.Host) == origin {
			return true
		}
	}
	// Metadata that was pasted names its addresses in the text.
	return c.MetadataXML != "" && strings.Contains(strings.ToLower(c.MetadataXML), strings.TrimPrefix(origin, "https://"))
}

func (s *Server) showConnect(w http.ResponseWriter, r *http.Request, status int, d *connectData, errMsg string) {
	// Chrome applies form-action to the redirect after a form too, so this
	// page alone may lead to the checked FullZit address.
	csp := w.Header().Get("Content-Security-Policy")
	w.Header().Set("Content-Security-Policy", strings.Replace(csp, "form-action 'self'", "form-action 'self' "+d.Req.Origin, 1))
	s.render(w, r, status, "connect", &Page{Title: "Connect FullZit", Data: d, Error: errMsg})
}

// connectAccess says what a connection may do, for the audit log.
func connectAccess(c store.Connection) string {
	t := "read"
	if c.Actions {
		t += ", carry out actions"
	}
	if c.RunAsUser {
		t += ", scripts as the signed-in user"
	}
	if c.ManageAD {
		t += ", manage domain accounts"
	}
	if c.CreateAD {
		t += ", ask for new domain accounts"
	}
	if c.LanPassage {
		t += ", reach devices in networks (passages)"
	}
	return t
}

var (
	errConnectLink  = uiErr("The link is not a valid FullZit connection request.")
	errConnectGone  = uiErr("This page is too old or was already used. Start again in FullZit.")
	errConnectTyped = uiErr("This is not the address the request came from. Check it: if you did not start this in your own FullZit, cancel.")
	errConnectMore  = uiErr("You signed in through the FullZit that asks, so your sign-in cannot give it more rights than it has. Sign in with a local administrator account for that.")
	errConnectSSO   = uiErr("You signed in through the FullZit that asks, so your sign-in cannot confirm a new connection to it. Sign in with a local administrator account.")
	errConnectFresh = uiErr("Sign out and sign in again to confirm it is you, then repeat this within 5 minutes.")
)

// handleConnectAnswer is POST /connect: Allow or Cancel.
func (s *Server) handleConnectAnswer(w http.ResponseWriter, r *http.Request) {
	u := userFrom(r)
	form := r.FormValue("form")
	take := func(del bool) *connectForm {
		s.connects.mu.Lock()
		defer s.connects.mu.Unlock()
		s.connects.prune(s.now())
		f := s.connects.forms[form]
		if f == nil || f.session != sessionFrom(r).Hash {
			return nil
		}
		if del {
			delete(s.connects.forms, form)
		}
		return f
	}
	f := take(false)
	if f == nil {
		s.connectError(w, r, http.StatusBadRequest, errConnectGone)
		return
	}
	req := f.req
	d, err := s.connectDataFor(r, req)
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d.Form, d.Address = form, r.FormValue("address")
	d.Actions = req.Actions && r.FormValue("actions") == "1"
	d.RunAsUser = d.Actions && r.FormValue("run_as_user") == "1"
	d.ManageAD = d.Actions && r.FormValue("manage_ad") == "1"
	d.CreateAD = d.Actions && r.FormValue("create_ad") == "1"
	d.Lan = d.Actions && r.FormValue("lan") == "1"
	sure := d.Known != nil || typedOrigin(d.Address) == req.Origin

	if r.FormValue("answer") != "allow" {
		take(true)
		s.audit(r, "connect.cancel", "connect:"+d.Host, "connection to FullZit at %s refused", req.Origin)
		if !sure {
			s.redirect(w, r, settingsConnPath, "Cancelled. FullZit was not connected.")
			return
		}
		s.connectBack(w, r, req, url.Values{"error": {"access_denied"}, "state": {req.State}})
		return
	}
	fail := func(err error) { s.showConnect(w, r, http.StatusBadRequest, d, s.errText(r, err)) }
	if !sure {
		s.audit(r, "connect.refuse", "connect:"+d.Host, "connection to FullZit at %s not allowed: the address was typed as %q", req.Origin, clipText(d.Address, 100))
		fail(errConnectTyped)
		return
	}
	if d.OwnSSO {
		fail(errConnectSSO)
		return
	}
	if k := d.Known; d.OwnRenewal && (d.Actions && !k.Actions || d.RunAsUser && !k.RunAsUser || d.ManageAD && !k.ManageAD || d.CreateAD && !k.CreateAD || d.Lan && !k.LanPassage) {
		fail(errConnectMore)
		return
	}
	wrong := errWrongCode
	if !u.TOTPEnabled {
		wrong = errWrongPassword
	}
	if !s.stepUp(w, r, "FullZit connection", wrong, func() (stepResult, error) {
		return s.checkOwnFactor(r, u, r.FormValue("confirm"))
	}, fail) {
		return
	}
	if !u.TOTPEnabled && u.Source == "sso" && s.now().Sub(sessionFrom(r).CreatedAt) >= connectFresh {
		fail(errConnectFresh)
		return
	}
	if take(true) == nil { // allowed twice at once
		s.connectError(w, r, http.StatusBadRequest, errConnectGone)
		return
	}
	code := auth.RandomToken(32)
	now := s.now()
	s.connects.mu.Lock()
	if s.connects.codes == nil {
		s.connects.codes = map[[32]byte]*connectCode{}
	}
	s.connects.codes[sha256.Sum256([]byte(code))] = &connectCode{req: req, by: u.Username, until: now.Add(connectCodeFor),
		grant: store.ConnectionGrant{Origin: req.Origin, Name: req.Name, TokenName: clipText("FullZit "+d.Host, 100), Approver: u.ID,
			Actions: d.Actions, RunAsUser: d.RunAsUser, ManageAD: d.ManageAD, CreateAD: d.CreateAD, LanPassage: d.Lan}}
	s.connects.mu.Unlock()
	s.audit(r, "connect.allow", "connect:"+d.Host, "allowed FullZit at %s: %s", req.Origin, connectAccess(store.Connection{Actions: d.Actions, RunAsUser: d.RunAsUser, ManageAD: d.ManageAD, CreateAD: d.CreateAD, LanPassage: d.Lan}))
	s.connectBack(w, r, req, url.Values{"code": {code}, "state": {req.State}})
}

// dropConnects ends the allowed connections of a user that were not made
// yet (the account was reset or disabled).
func (s *Server) dropConnects(userID int64) {
	s.connects.mu.Lock()
	defer s.connects.mu.Unlock()
	for k, x := range s.connects.codes {
		if x.grant.Approver == userID {
			delete(s.connects.codes, k)
		}
	}
}

// connectBack sends the browser to the checked callback of FullZit.
func (s *Server) connectBack(w http.ResponseWriter, r *http.Request, req connectRequest, q url.Values) {
	csp := w.Header().Get("Content-Security-Policy")
	w.Header().Set("Content-Security-Policy", strings.Replace(csp, "form-action 'self'", "form-action 'self' "+req.Origin, 1))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	http.Redirect(w, r, req.Redirect+"?"+q.Encode(), http.StatusSeeOther) // #nosec G710 -- the address was checked and confirmed by the administrator
}

// ---- server to server

// apiConnectInfo tells that this console offers the connection.
func (s *Server) apiConnectInfo(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{"version": 1})
}

// connectFail counts a wrong code of an address and answers: one and the
// same 400, or 429 when there were too many in a minute. It never counts
// toward the block of the sign-in: the address is FullZit's.
func (s *Server) connectFail(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the code is not valid"})
	ip, now := failKey(r), s.now()
	s.connects.mu.Lock()
	defer s.connects.mu.Unlock()
	if s.connects.fails == nil {
		s.connects.fails = map[string][]time.Time{}
	}
	s.connects.fails[ip] = append(prune(s.connects.fails[ip], now.Add(-time.Minute)), now)
}

// failKey is what wrong codes count for: the address, or the /64 of an IPv6
// address.
func failKey(r *http.Request) string {
	if a, ok := netacl.AddrOf(r.RemoteAddr); ok {
		return sourceOf(a)
	}
	return clientIP(r)
}

// apiConnectToken exchanges a code for the tokens.
func (s *Server) apiConnectToken(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	now := s.now()
	ip := clientIP(r)
	s.connects.mu.Lock()
	s.connects.prune(now)
	l := prune(s.connects.fails[failKey(r)], now.Add(-time.Minute))
	s.connects.mu.Unlock()
	if len(l) >= connectFailsMax {
		w.Header().Set("Retry-After", strconv.Itoa(int(max(l[0].Add(time.Minute).Sub(now), time.Second)/time.Second)))
		writeJSON(w, http.StatusTooManyRequests, map[string]string{"error": "too many wrong codes from this address; try again in a minute"})
		return
	}
	var q struct {
		Code     string `json:"code"`
		Verifier string `json:"code_verifier"`
		Redirect string `json:"redirect_uri"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4<<10)
	if err := apiBody(r, &q); err != nil || q.Code == "" || len(q.Verifier) < 43 || len(q.Verifier) > 128 {
		s.connectFail(w, r)
		return
	}
	sum := sha256.Sum256([]byte(q.Verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])
	s.connects.mu.Lock()
	x := s.connects.codes[sha256.Sum256([]byte(q.Code))]
	reused := x != nil && x.used
	right := x != nil && !x.used && q.Redirect == x.req.Redirect && subtle.ConstantTimeCompare([]byte(challenge), []byte(x.req.Challenge)) == 1
	made := int64(0)
	if x != nil {
		x.used, x.twice = true, x.used // one try, right or wrong
		made = x.connect
	}
	s.connects.mu.Unlock()
	target := "connect:"
	if x != nil {
		target += strings.TrimPrefix(x.req.Origin, "https://")
	}
	if !right {
		if reused && made != 0 {
			// Somebody else has the code too: what it made ends.
			if err := s.store.EndConnection(r.Context(), made); err == nil {
				s.auditAs(r, "system", "connect.end", target, "the code was used twice; the connection it made was ended")
			}
		}
		s.auditAs(r, "system", "connect.refuse", target, "exchange refused for %s", ip)
		s.connectFail(w, r)
		return
	}
	g := x.grant
	g.Address = s.connectAddress(r)
	// A renewal keeps the addresses an administrator entered, as long as
	// FullZit still comes from one of them.
	if old, err := s.store.ConnectionByOrigin(r.Context(), g.Origin); err == nil && old.AddressSet && tokenFromHere(r, old.Address) {
		g.Address, g.AddressSet = old.Address, true
	}
	// The lock keeps a second use of the code from missing the connection.
	s.connects.mu.Lock()
	defer s.connects.mu.Unlock()
	if s.connects.codes[sha256.Sum256([]byte(q.Code))] != x {
		// Withdrawn meanwhile (dropConnects).
		s.auditAs(r, "system", "connect.refuse", target, "exchange refused for %s", ip)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the code is not valid"})
		return
	}
	c, read, action, known, err := s.store.Connect(r.Context(), g)
	if errors.Is(err, store.ErrNotAllowed) {
		s.auditAs(r, "system", "connect.refuse", target, "exchange refused: %s is no longer an active administrator", x.by)
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the code is not valid"})
		return
	}
	var id string
	if err == nil {
		id, err = s.store.InstanceID(r.Context())
	}
	if err != nil {
		s.log.Error("connect: cannot make the tokens", "err", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": "internal error"})
		return
	}
	x.connect = c.ID
	if x.twice {
		_ = s.store.EndConnection(r.Context(), c.ID)
		s.auditAs(r, "system", "connect.end", target, "the code was used twice; the connection it made was ended")
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "the code is not valid"})
		return
	}
	from := "no address limit"
	if g.Address != "" {
		from = "only from " + g.Address
	}
	what := "connected"
	if known {
		what = "renewed"
	}
	s.auditAs(r, x.by, "connect.exchange", target, "FullZit at %s %s: %s; %s; valid until %s", c.Origin, what, connectAccess(*c), from, c.ExpiresAt.UTC().Format("2006-01-02"))
	if !known {
		go s.mailAdmins(context.WithoutCancel(r.Context()), "RMMZit: a new FullZit was connected", // #nosec G118 -- outlives the request; own timeout
			fmt.Sprintf("The administrator %s connected a FullZit that was not known before:\n\n%s\n\nIt may: %s.\nIf you do not know it, end the connection in Settings → FullZit connections.\n", x.by, c.Origin, connectAccess(*c)))
	}
	out := map[string]any{"product": "rmmzit", "instance_id": id, "read_token": read, "action_token": nil, "expires_at": c.ExpiresAt, "service": nil}
	if action != "" {
		out["action_token"] = action
	}
	writeJSON(w, http.StatusOK, out)
}

// connectAddress is the address the tokens are limited to: the caller's
// (IPv6: its /64). A trusted proxy that did not tell the client's address
// is not a limit.
func (s *Server) connectAddress(r *http.Request) string {
	if s.Trusted.HasAddr(r.RemoteAddr) {
		return ""
	}
	a, ok := netacl.AddrOf(r.RemoteAddr)
	if !ok {
		return ""
	}
	return sourceOf(a)
}

// sourceOf is the limit of an address: itself, or its /64 network.
func sourceOf(a netip.Addr) string {
	a = a.Unmap().WithZone("")
	if a.Is4() {
		return a.String()
	}
	p, err := a.Prefix(64)
	if err != nil {
		return a.String()
	}
	return p.String()
}

// apiConnectEnd ends a connection with its read token.
func (s *Server) apiConnectEnd(r *http.Request, _ *store.User) (int, any, error) {
	t := apiTokenFrom(r.Context())
	if t == nil || t.ConnectionID == nil || t.ConnectionKind != store.ConnRead {
		return 0, nil, apiErr(http.StatusForbidden, "this token is not the read token of a FullZit connection")
	}
	c, err := s.store.ConnectionByID(r.Context(), *t.ConnectionID)
	if err != nil {
		return 0, nil, err
	}
	if err := s.store.EndConnection(r.Context(), c.ID); err != nil {
		return 0, nil, err
	}
	s.audit(r, "connect.end", "connect:"+strings.TrimPrefix(c.Origin, "https://"), "FullZit at %s ended its connection", c.Origin)
	return http.StatusOK, map[string]any{"ended": true}, nil
}

// connectCalls are the calls the action token of a connection may make;
// everything else is refused. What it reads there must be its own work.
var connectCalls = map[string]bool{
	"POST /api/v1/devices/{id}/tasks":    true,
	"POST /api/v1/software/{id}/install": true,
	"GET /api/v1/tasks/{id}":             true,
	"GET /api/v1/script-runs/{id}":       true,
	"GET /api/v1/jobs/{id}":              true,
	"GET /api/v1/software":               true,
	"POST /api/v1/devices/{id}/passages": true, // passages: only with their right (apiLanToken)
	"GET /api/v1/passages/{id}":          true,
	"DELETE /api/v1/passages/{id}":       true,
	"GET /api/v1/devices/{id}/ad/users":  true, // only with a right on domain accounts (apiADUsers)
}

// connectKinds are the task kinds the action token may queue.
var connectKinds = map[string]bool{"patch.scan": true, "patch.install": true, "power": true, "isolate": true, "release": true,
	"winget": true, "choco": true, "service": true, "script": true}

// connectADKinds are the ones it may queue too when it may manage domain
// accounts; ad.user.create has a right of its own (CreateAD).
var connectADKinds = map[string]bool{"ad.user.disable": true, "ad.user.remove_groups": true, "ad.user.unlock": true}

// ownWork refuses the action token of a connection what it did not start.
func ownWork(ctx context.Context, tokenID *int64) error {
	if t := apiTokenFrom(ctx); t != nil && t.ConnectionKind == store.ConnAction && (tokenID == nil || *tokenID != t.ID) {
		return store.ErrNotFound
	}
	return nil
}

// ownToken reports whether the API token of the call is the one id names.
func ownToken(ctx context.Context, id *int64) bool {
	t := apiTokenFrom(ctx)
	return t != nil && id != nil && *id == t.ID
}

// ---- Settings → FullZit connections

func (s *Server) handleConnections(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Connections(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "connections", &Page{Title: "FullZit connections", Nav: "settings", Data: list})
}

func (s *Server) handleConnectionEnd(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "cid")
	if !ok {
		s.redirect(w, r, settingsConnPath, "Unknown action.")
		return
	}
	c, err := s.store.ConnectionByID(r.Context(), id)
	if err == nil {
		err = s.store.EndConnection(r.Context(), id)
	}
	if errors.Is(err, store.ErrNotFound) {
		s.redirect(w, r, settingsConnPath, "Unknown action.")
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "connect.end", "connect:"+strings.TrimPrefix(c.Origin, "https://"), "ended the connection to FullZit at %s", c.Origin)
	s.redirect(w, r, settingsConnPath, "The connection has ended.")
}
