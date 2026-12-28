package web

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"github.com/crewjam/saml"
	"golang.org/x/oauth2"

	"github.com/max-zit/rmmzit/internal/auth"
	"github.com/max-zit/rmmzit/internal/store"
)

// Single sign-on (Settings → Single sign-on): OpenID Connect (Microsoft
// Entra ID, Google, Okta, Keycloak …) or SAML 2.0 (ADFS, Entra ID, Okta …).
// Users are created at their first sign-in; their role and customers follow
// their groups at every sign-in. Local accounts keep working, so an
// administrator can always sign in.

const settingSSO = "sso"

// SSOSettings configure single sign-on.
type SSOSettings struct {
	Protocol string `json:"protocol"` // "", oidc, saml
	// Address is the console's own address (ssoaddress.go).
	Address string `json:"address,omitempty"`
	Label   string `json:"label,omitempty"`
	// OpenID Connect.
	Issuer       string `json:"issuer,omitempty"`
	ClientID     string `json:"client_id,omitempty"`
	ClientSecret string `json:"client_secret,omitempty"` // sealed
	// SAML: the identity provider's metadata, by URL or pasted.
	MetadataURL string `json:"metadata_url,omitempty"`
	MetadataXML string `json:"metadata_xml,omitempty"`
	// CACert (PEM) trusts an identity provider with a company CA.
	CACert string `json:"ca_cert,omitempty"`
	// The console's SAML signing key (sealed) and certificate.
	SPKey  string `json:"sp_key,omitempty"`
	SPCert string `json:"sp_cert,omitempty"`
	// Claims or attributes with the user name and the groups.
	UsernameClaim string `json:"username_claim,omitempty"`
	GroupsClaim   string `json:"groups_claim,omitempty"`
	// RequireTOTP also asks for RMMZit's own second factor.
	RequireTOTP bool         `json:"require_totp,omitempty"`
	Groups      GroupMapping `json:"groups"`
}

func (c SSOSettings) label() string {
	if c.Label != "" {
		return c.Label
	}
	return "Single sign-on"
}

// Validate checks the settings.
func (c *SSOSettings) Validate() error {
	if c.CACert != "" && !x509.NewCertPool().AppendCertsFromPEM([]byte(c.CACert)) {
		return uiErr("The CA certificate must be in PEM format (-----BEGIN CERTIFICATE-----).")
	}
	switch c.Protocol {
	case "":
		return nil
	case "oidc":
		u, err := url.Parse(c.Issuer)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return uiErr("The issuer must be an https:// address, e.g. https://login.microsoftonline.com/<tenant>/v2.0.")
		}
		if c.ClientID == "" || c.ClientSecret == "" {
			return uiErr("Enter the client ID and the client secret of the application registered at the identity provider.")
		}
	case "saml":
		if c.MetadataURL == "" && c.MetadataXML == "" {
			return uiErr("Enter the identity provider's metadata URL or paste its metadata XML.")
		}
		if c.MetadataURL != "" {
			if u, err := url.Parse(c.MetadataURL); err != nil || u.Scheme != "https" || u.Host == "" {
				return uiErr("The metadata URL must be an https:// address.")
			}
		}
	default:
		return uiErr("Unknown single sign-on protocol.")
	}
	return c.Groups.validate()
}

// SSO loads the settings (secrets sealed).
func (s *Server) SSO(ctx context.Context) SSOSettings {
	var c SSOSettings
	c.Groups.AllByDefault = true
	_ = s.store.GetSetting(ctx, settingSSO, &c)
	return c
}

func (s *Server) ssoSecret(sealed, purpose string) string {
	if sealed == "" {
		return ""
	}
	v, _ := s.store.OpenSecret(purpose, sealed)
	return v
}

// baseURL is the console's address as the browser uses it; the identity
// provider must know the addresses below it.
func baseURL(r *http.Request) string {
	scheme := "https"
	if r.TLS == nil {
		scheme = "http" // only the loopback development listener
	}
	return scheme + "://" + r.Host
}

// ---- signed state (a cookie the callback must find again)

const ssoCookie = "czsso"

// ssoKey signs the state cookie; per process (a sign-in takes minutes).
var ssoKey = func() []byte {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return b
}()

func signState(values ...string) string {
	payload := base64.RawURLEncoding.EncodeToString([]byte(strings.Join(append(values, fmt.Sprint(time.Now().Add(10*time.Minute).Unix())), "\x00")))
	m := hmac.New(sha256.New, ssoKey)
	m.Write([]byte(payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func parseState(tok string) ([]string, bool) {
	payload, sig, ok := strings.Cut(tok, ".")
	if !ok {
		return nil, false
	}
	m := hmac.New(sha256.New, ssoKey)
	m.Write([]byte(payload))
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, m.Sum(nil)) {
		return nil, false
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return nil, false
	}
	v := strings.Split(string(b), "\x00")
	if len(v) < 2 {
		return nil, false
	}
	var exp int64
	if _, err := fmt.Sscan(v[len(v)-1], &exp); err != nil || time.Now().Unix() > exp {
		return nil, false
	}
	return v[:len(v)-1], true
}

// The SAML response is a cross-site POST, so the cookie is SameSite=None
// (it holds only the signed state, nothing that grants access).
func setSSOCookie(w http.ResponseWriter, r *http.Request, v string, maxAge int) {
	// #nosec G124 -- Secure whenever the request came over TLS (only the loopback dev listener is plain)
	http.SetCookie(w, &http.Cookie{Name: ssoCookie, Value: v, Path: "/login/sso", MaxAge: maxAge, HttpOnly: true,
		Secure: r.TLS != nil, SameSite: http.SameSiteNoneMode})
}

// ---- providers (cached per configuration)

type ssoCache struct {
	mu   sync.Mutex
	key  string
	at   time.Time
	oidc *oidc.Provider
	idp  *saml.EntityDescriptor
}

func (c SSOSettings) cacheKey() string {
	return c.Protocol + "|" + c.Issuer + "|" + c.MetadataURL + "|" + fmt.Sprint(len(c.MetadataXML)) + "|" + c.CACert
}

func (c SSOSettings) client() *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CACert != "" {
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		pool.AppendCertsFromPEM([]byte(c.CACert))
		tr.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: tr}
}

func (s *Server) oidcFor(ctx context.Context, c SSOSettings, r *http.Request) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	s.sso.mu.Lock()
	defer s.sso.mu.Unlock()
	if s.sso.key != c.cacheKey() || s.sso.oidc == nil || time.Since(s.sso.at) > time.Hour {
		p, err := oidc.NewProvider(oidc.ClientContext(ctx, c.client()), c.Issuer)
		if err != nil {
			return nil, nil, uiErrf("The identity provider cannot be reached: %v", err)
		}
		s.sso.key, s.sso.at, s.sso.oidc = c.cacheKey(), time.Now(), p
	}
	base, err := s.ssoBase(ctx, c, r)
	if err != nil {
		return nil, nil, err
	}
	cfg := &oauth2.Config{ClientID: c.ClientID, ClientSecret: s.ssoSecret(c.ClientSecret, "settings.sso.client"), Endpoint: s.sso.oidc.Endpoint(),
		RedirectURL: base + "/login/sso/callback", Scopes: []string{oidc.ScopeOpenID, "profile", "email"}}
	return cfg, s.sso.oidc.Verifier(&oidc.Config{ClientID: c.ClientID}), nil
}

// serviceProvider is the console as a SAML service provider.
func (s *Server) serviceProvider(ctx context.Context, c SSOSettings, r *http.Request) (*saml.ServiceProvider, error) {
	base, err := s.ssoBase(ctx, c, r)
	if err != nil {
		return nil, err
	}
	s.sso.mu.Lock()
	if s.sso.key != c.cacheKey() || s.sso.idp == nil || time.Since(s.sso.at) > time.Hour {
		var md *saml.EntityDescriptor
		var err error
		if c.MetadataXML != "" {
			md, err = parseIDPMetadata([]byte(c.MetadataXML))
		} else {
			md, err = fetchIDPMetadata(ctx, c.client(), c.MetadataURL)
		}
		if err != nil {
			s.sso.mu.Unlock()
			return nil, uiErrf("The metadata of the identity provider cannot be read: %v", err)
		}
		s.sso.key, s.sso.at, s.sso.idp = c.cacheKey(), time.Now(), md
	}
	idp := s.sso.idp
	s.sso.mu.Unlock()
	keyPEM := s.ssoSecret(c.SPKey, "settings.sso.spkey")
	blk, _ := pem.Decode([]byte(keyPEM))
	cblk, _ := pem.Decode([]byte(c.SPCert))
	if blk == nil || cblk == nil {
		return nil, errors.New("the console's SAML key is missing; save the settings again")
	}
	key, err := x509.ParsePKCS1PrivateKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(cblk.Bytes)
	if err != nil {
		return nil, err
	}
	md, _ := url.Parse(base + "/login/sso/metadata")
	acs, _ := url.Parse(base + "/login/sso/saml")
	return &saml.ServiceProvider{EntityID: md.String(), Key: key, Certificate: cert, MetadataURL: *md, AcsURL: *acs, IDPMetadata: idp,
		AuthnNameIDFormat: saml.UnspecifiedNameIDFormat, HTTPClient: c.client()}, nil
}

// newSPKey makes the console's SAML signing key and certificate.
func newSPKey() (keyPEM, certPEM string, err error) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", "", err
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "RMMZit console (SAML)"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(20, 0, 0), KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(k)})),
		string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), nil
}

// ---- sign-in

func (s *Server) handleSSOStart(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c := s.SSO(ctx)
	next := safeNext(r.FormValue("next"))
	if c.Protocol != "" && c.Address != "" && c.Address != baseURL(r) && r.FormValue("at") == "" {
		// The answer comes to the console's address, and only there the
		// browser has the cookie of this sign-in. Once only: a proxy may
		// send another name on.
		http.Redirect(w, r, c.Address+"/login/sso?at=1&next="+url.QueryEscape(next), http.StatusSeeOther)
		return
	}
	switch c.Protocol {
	case "oidc":
		cfg, _, err := s.oidcFor(ctx, c, r)
		if err != nil {
			s.ssoFailed(w, r, err)
			return
		}
		state, nonce, verifier := auth.RandomToken(16), auth.RandomToken(16), oauth2.GenerateVerifier()
		setSSOCookie(w, r, signState("oidc", state, nonce, verifier, next), 600)
		http.Redirect(w, r, cfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusSeeOther)
	case "saml":
		sp, err := s.serviceProvider(ctx, c, r)
		if err != nil {
			s.ssoFailed(w, r, err)
			return
		}
		req, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
		if err != nil {
			s.ssoFailed(w, r, err)
			return
		}
		relay := auth.RandomToken(12)
		u, err := req.Redirect(relay, sp)
		if err != nil {
			s.ssoFailed(w, r, err)
			return
		}
		setSSOCookie(w, r, signState("saml", req.ID, relay, next), 600)
		http.Redirect(w, r, u.String(), http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/login", http.StatusSeeOther)
	}
}

func (s *Server) handleOIDCCallback(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c := s.SSO(ctx)
	ck, err := r.Cookie(ssoCookie)
	if err != nil || c.Protocol != "oidc" {
		s.ssoFailed(w, r, uiErr("The sign-in took too long or was started elsewhere. Try again."))
		return
	}
	v, ok := parseState(ck.Value)
	if !ok || len(v) != 5 || v[0] != "oidc" || r.FormValue("state") != v[1] {
		s.ssoFailed(w, r, uiErr("The sign-in took too long or was started elsewhere. Try again."))
		return
	}
	if e := r.FormValue("error"); e != "" {
		s.ssoFailed(w, r, uiErrf("The identity provider refused the sign-in: %s", clipText(e+" "+r.FormValue("error_description"), 200)))
		return
	}
	cfg, verifier, err := s.oidcFor(ctx, c, r)
	if err != nil {
		s.ssoFailed(w, r, err)
		return
	}
	tok, err := cfg.Exchange(oidc.ClientContext(ctx, c.client()), r.FormValue("code"), oauth2.VerifierOption(v[3]))
	if err != nil {
		s.ssoFailed(w, r, uiErrf("The identity provider did not confirm the sign-in: %v", err))
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := verifier.Verify(ctx, raw)
	if err != nil || idt.Nonce != v[2] {
		s.ssoFailed(w, r, uiErrf("The identity token is not valid: %v", err))
		return
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		s.ssoFailed(w, r, err)
		return
	}
	nameKeys := []string{"preferred_username", "upn", "email"}
	if c.UsernameClaim != "" {
		// The administrator chose it: another claim may hold a name that
		// belongs to somebody else.
		nameKeys = []string{c.UsernameClaim}
	}
	name := claimString(claims, nameKeys...)
	if firstClaim(claims, nameKeys...) == "email" && emailUnverified(claims) {
		// The user name is the email address, and the provider says nobody
		// proved owning it (anyone can type any address at many providers).
		s.ssoFailed(w, r, uiErr("The identity provider has not verified the email address that would be your user name."))
		return
	}
	groups := claimStrings(claims[orDefault(c.GroupsClaim, "groups")])
	// The same person has another sub for another client at some providers.
	who := ssoPerson{issuer: idt.Issuer + " " + c.ClientID, subject: idt.Subject, groupsCut: groupsCut(claims)}
	s.ssoSignIn(w, r, c, who, name, claimString(claims, "name"), claimString(claims, "email"), groups, v[4])
}

func (s *Server) handleSAMLACS(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c := s.SSO(ctx)
	ck, err := r.Cookie(ssoCookie)
	if err != nil || c.Protocol != "saml" {
		s.ssoFailed(w, r, uiErr("The sign-in took too long or was started elsewhere. Try again."))
		return
	}
	v, ok := parseState(ck.Value)
	if !ok || len(v) != 4 || v[0] != "saml" {
		s.ssoFailed(w, r, uiErr("The sign-in took too long or was started elsewhere. Try again."))
		return
	}
	sp, err := s.serviceProvider(ctx, c, r)
	if err != nil {
		s.ssoFailed(w, r, err)
		return
	}
	if err := r.ParseForm(); err != nil || r.PostForm.Get("RelayState") != v[2] {
		s.ssoFailed(w, r, uiErr("The sign-in took too long or was started elsewhere. Try again."))
		return
	}
	// Only the HTTP-POST binding the console asks for (no artifact
	// resolution), checked before the library reads it (GO-2026-6909, see
	// samlcheck.go).
	raw, err := base64.StdEncoding.DecodeString(r.PostForm.Get("SAMLResponse"))
	if err == nil && r.PostForm.Get("SAMLart") != "" {
		err = samlErr("SAML artifact binding is not used")
	}
	if err == nil {
		err = checkSAMLResponse(raw, sp.Key)
	}
	if err != nil {
		s.log.Warn("SAML response refused", "err", err.Error())
		s.ssoFailed(w, r, uiErr("The response of the identity provider is not valid."))
		return
	}
	// Signed by the identity provider and the answer to our own request.
	a, err := parseSAMLResponse(func() (*saml.Assertion, error) { return sp.ParseResponse(r, []string{v[1]}) })
	if err != nil {
		detail := err.Error()
		var ie *saml.InvalidResponseError
		if errors.As(err, &ie) {
			detail = ie.PrivateErr.Error()
		}
		s.log.Warn("SAML response refused", "err", detail)
		s.ssoFailed(w, r, uiErr("The response of the identity provider is not valid."))
		return
	}
	attrs := map[string][]string{}
	for _, st := range a.AttributeStatements {
		for _, at := range st.Attributes {
			for _, val := range at.Values {
				attrs[at.Name] = append(attrs[at.Name], val.Value)
				if at.FriendlyName != "" {
					attrs[at.FriendlyName] = append(attrs[at.FriendlyName], val.Value)
				}
			}
		}
	}
	first := func(keys ...string) string {
		for _, k := range keys {
			if vs := attrs[k]; len(vs) > 0 && vs[0] != "" {
				return vs[0]
			}
		}
		return ""
	}
	name, who := "", ssoPerson{issuer: a.Issuer.Value + " " + sp.EntityID, groupsCut: len(attrs["http://schemas.microsoft.com/claims/groups.link"]) > 0}
	if c.UsernameClaim != "" {
		name = first(c.UsernameClaim)
	}
	if a.Subject != nil && a.Subject.NameID != nil {
		id := a.Subject.NameID
		if c.UsernameClaim == "" {
			name = id.Value
		}
		// Only this format promises that the value stays with the person.
		if id.Format == string(saml.PersistentNameIDFormat) {
			who.subject = id.Value
		}
	}
	groups := attrs[orDefault(c.GroupsClaim, "http://schemas.microsoft.com/ws/2008/06/identity/claims/groups")]
	if len(groups) == 0 {
		groups = append(attrs["groups"], attrs["Group"]...)
	}
	display := first("http://schemas.microsoft.com/identity/claims/displayname", "displayName", "name", "cn")
	email := first("http://schemas.xmlsoap.org/ws/2005/05/identity/claims/emailaddress", "email", "mail")
	s.ssoSignIn(w, r, c, who, name, display, email, groups, v[3])
}

// handleSAMLMetadata is the console's SAML metadata for the identity
// provider.
func (s *Server) handleSAMLMetadata(w http.ResponseWriter, r *http.Request) {
	c := s.SSO(r.Context())
	if c.Protocol != "saml" {
		http.NotFound(w, r)
		return
	}
	sp, err := s.serviceProvider(r.Context(), c, r)
	if err != nil {
		http.Error(w, s.errText(r, err), http.StatusServiceUnavailable)
		return
	}
	b, err := xmlMarshal(sp.Metadata())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(b)
}

// ssoPerson is who signed in as the identity provider knows them for good
// (no subject: it sends nothing lasting, only the user name counts).
type ssoPerson struct {
	issuer, subject string
	groupsCut       bool // the provider says that it left the groups out
}

// groupsCut: Microsoft Entra ID leaves the groups out of the token of
// somebody with very many and names a place to ask for them instead.
func groupsCut(claims map[string]any) bool {
	n, _ := claims["_claim_names"].(map[string]any)
	return n["groups"] != nil || claims["hasgroups"] != nil
}

// ssoSignIn creates or updates the user and starts the session.
func (s *Server) ssoSignIn(w http.ResponseWriter, r *http.Request, c SSOSettings, who ssoPerson, name, display, email string, groups []string, next string) {
	ctx := r.Context()
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 64 {
		s.ssoFailed(w, r, uiErr("The identity provider sent no usable user name (check the user name claim)."))
		return
	}
	if len(who.subject) > 500 || len(who.issuer) > 1000 {
		s.ssoFailed(w, r, errors.New("the identity provider names the person with a text that is too long"))
		return
	}
	person := store.DirectoryUser{Source: "sso", Username: name, DisplayName: display, Email: email, Issuer: who.issuer, Subject: who.subject}
	role, all, ids, err := s.resolve(ctx, c.Groups, groups)
	if err != nil {
		if !who.groupsCut {
			s.refusedByDirectory(ctx, err, person)
		}
		s.auditAs(r, clipText(name, 64), "login.failed", "user:"+clipText(name, 64), "single sign-on refused for groups %s: %v", clipText(strings.Join(groups, ", "), 300), err)
		s.ssoFailed(w, r, err)
		return
	}
	person.Role, person.AllCustomers, person.CustomerIDs = role, all, ids
	u, err := s.store.UpsertDirectoryUser(ctx, person)
	if errors.Is(err, store.ErrOtherPerson) {
		s.auditAs(r, name, "login.failed", "user:"+name, "single sign-on refused: the account belongs to another person at the identity provider")
		s.ssoFailed(w, r, uiErrf("The user %s in RMMZit belongs to another person at the identity provider. An administrator can release the account under Users.", name))
		return
	}
	if errors.Is(err, store.ErrOtherSource) {
		s.auditAs(r, name, "login.failed", "user:"+name, "single sign-on for an account of another sign-in method")
		s.ssoFailed(w, r, uiErrf("The user %s exists in RMMZit with another sign-in method.", name))
		return
	}
	if err != nil {
		s.ssoFailed(w, r, err)
		return
	}
	if u.Disabled {
		s.ssoFailed(w, r, uiErr("This account is disabled."))
		return
	}
	setSSOCookie(w, r, "", -1)
	tok, x, err := s.store.CreateSessionFor(ctx, u, store.StageMFA, store.MFATimeout, clientIP(r), r.UserAgent())
	if errors.Is(err, store.ErrSessionEnded) {
		goOn(w, "/login") // a reset came in between
		return
	}
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	if c.RequireTOTP && !s.DevNo2FA {
		s.setSessionCookie(w, r, tok, store.MFATimeout)
		to := "/login/2fa"
		if !u.TOTPEnabled {
			to = "/login/enroll"
		}
		goOn(w, to+"?next="+url.QueryEscape(next))
		return
	}
	if s.finishLogin(w, r, x, u, "single sign-on") {
		goOn(w, next)
	}
}

func (s *Server) ssoFailed(w http.ResponseWriter, r *http.Request, err error) {
	s.log.Warn("single sign-on failed", "err", err, "ip", clientIP(r))
	p := &Page{Title: "Sign in", Data: &loginData{Next: "/"}}
	p.Error = translate(s.lang(r, nil), "Single sign-on failed:") + " " + s.errText(r, err)
	s.render(w, r, http.StatusUnauthorized, "login", p)
}

func orDefault(s, def string) string {
	if s != "" {
		return s
	}
	return def
}

func claimString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return v
		}
	}
	return ""
}

// firstClaim is the key claimString takes its value from ("" for none).
func firstClaim(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k].(string); ok && v != "" {
			return k
		}
	}
	return ""
}

// emailUnverified: the token says the email address is not verified
// (email_verified false, also as a string). A token without the claim
// (Microsoft Entra ID, for one) is not refused.
func emailUnverified(m map[string]any) bool {
	switch v := m["email_verified"].(type) {
	case bool:
		return !v
	case string:
		return strings.EqualFold(strings.TrimSpace(v), "false")
	}
	return false
}

func claimStrings(v any) []string {
	switch x := v.(type) {
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case string:
		return []string{x}
	}
	return nil
}

// clipText cuts s to at most n bytes, never inside a character.
func clipText(s string, n int) string {
	s, _ = capOutput(s, n)
	return s
}

func xmlMarshal(v any) ([]byte, error) {
	b, err := xml.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil, err
	}
	return append([]byte(xml.Header), b...), nil
}

// parseIDPMetadata reads an EntityDescriptor, or the first one of an
// EntitiesDescriptor (federation metadata).
func parseIDPMetadata(b []byte) (*saml.EntityDescriptor, error) {
	var ed saml.EntityDescriptor
	if err := xml.Unmarshal(b, &ed); err == nil && len(ed.IDPSSODescriptors) > 0 {
		return &ed, nil
	}
	var eds saml.EntitiesDescriptor
	if err := xml.Unmarshal(b, &eds); err != nil {
		return nil, err
	}
	for i := range eds.EntityDescriptors {
		if len(eds.EntityDescriptors[i].IDPSSODescriptors) > 0 {
			return &eds.EntityDescriptors[i], nil
		}
	}
	return nil, errors.New("no identity provider in the metadata")
}

func fetchIDPMetadata(ctx context.Context, hc *http.Client, u string) (*saml.EntityDescriptor, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	return parseIDPMetadata(b)
}

// ---- Settings → Single sign-on

type ssoData struct {
	S         SSOSettings
	HasSecret bool
	Groups    string
	Base      string
	NoAddress bool // switched on, but no address saved (from before 0.30)
}

func (s *Server) handleSSOSettings(w http.ResponseWriter, r *http.Request) {
	c := s.SSO(r.Context())
	d := &ssoData{S: c, HasSecret: c.ClientSecret != "", Groups: strings.Join(c.Groups.CustomerGroups, "\n"), Base: orDefault(c.Address, baseURL(r)),
		NoAddress: c.Protocol != "" && c.Address == ""}
	if c.Protocol == "" && c.Address == "" {
		d.S.Address = baseURL(r)
	}
	d.S.ClientSecret, d.S.SPKey = "", ""
	s.render(w, r, http.StatusOK, "sso", &Page{Title: "Single sign-on", Nav: "settings", Data: d})
}

func (s *Server) handleSSOSave(w http.ResponseWriter, r *http.Request) {
	var stored SSOSettings
	if err := s.store.GetSetting(r.Context(), settingSSO, &stored); err != nil {
		s.serverError(w, r, err)
		return
	}
	old := s.SSO(r.Context())
	c := SSOSettings{Protocol: r.FormValue("protocol"), Label: strings.TrimSpace(r.FormValue("label")), Issuer: strings.TrimSpace(r.FormValue("issuer")),
		ClientID: strings.TrimSpace(r.FormValue("client_id")), ClientSecret: old.ClientSecret, MetadataURL: strings.TrimSpace(r.FormValue("metadata_url")),
		MetadataXML: strings.TrimSpace(r.FormValue("metadata_xml")), CACert: strings.TrimSpace(r.FormValue("ca_cert")), SPKey: old.SPKey, SPCert: old.SPCert,
		UsernameClaim: strings.TrimSpace(r.FormValue("username_claim")), GroupsClaim: strings.TrimSpace(r.FormValue("groups_claim")),
		RequireTOTP: r.FormValue("require_totp") == "1", Groups: mappingFromForm(r.FormValue)}
	if v := r.FormValue("client_secret"); v != "" {
		c.ClientSecret = s.store.SealSecret("settings.sso.client", v)
	}
	if old.ClientSecret != "" && c.Issuer != old.Issuer && r.FormValue("client_secret") == "" {
		if c.Protocol == "oidc" {
			s.redirectErr(w, r, "/settings/sso", errSecretAgain)
			return
		}
		c.ClientSecret = "" // it belongs to the provider it was entered for
	}
	switch v := strings.TrimSpace(r.FormValue("address")); {
	case v != "" && r.TLS == nil && v == baseURL(r): // the loopback development listener
	case v != "":
		a, err := parseConsoleAddress(v)
		if err != nil {
			s.redirectErr(w, r, "/settings/sso", err)
			return
		}
		c.Address = a
	case old.Address != "":
		c.Address = old.Address // never lost by an empty field
	case c.Protocol != "" && c.Protocol != old.Protocol && r.TLS != nil:
		c.Address = baseURL(r)
	}
	if err := c.Validate(); err != nil {
		s.redirectErr(w, r, "/settings/sso", err)
		return
	}
	if c.Protocol == "" && userFrom(r).Source == "sso" {
		// Switched off, the accounts of single sign-on are signed out.
		s.redirectErr(w, r, "/settings/sso", uiErr("You signed in with single sign-on: switching it off would sign you out. Switch it off with a local administrator account."))
		return
	}
	if !s.confirmed(w, r, "single sign-on settings", func(err error) { s.redirectErr(w, r, "/settings/sso", err) }) {
		return
	}
	if c.Protocol == "saml" && c.SPKey == "" {
		k, cert, err := newSPKey()
		if err != nil {
			s.serverError(w, r, err)
			return
		}
		c.SPKey, c.SPCert = s.store.SealSecret("settings.sso.spkey", k), cert
	}
	if err := s.store.SetSetting(r.Context(), settingSSO, c); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.sso.mu.Lock()
	s.sso.key = "" // read the provider again
	s.sso.mu.Unlock()
	s.audit(r, "settings.sso", "settings", "single sign-on: %q %s%s, console address %q, groups admin %q technician %q read-only %q default %q, own second factor %v",
		c.Protocol, c.Issuer, c.MetadataURL, c.Address, c.Groups.AdminGroup, c.Groups.TechnicianGroup, c.Groups.ReadOnlyGroup, c.Groups.DefaultRole, c.RequireTOTP)
	s.redirect(w, r, "/settings/sso", "Saved.")
}
