package web

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/crewjam/saml"
)

// testIDP is an identity provider that signs in "ana" for whatever console
// is registered.
type testIDP struct {
	idp *saml.IdentityProvider
	sp  *saml.EntityDescriptor
}

func (p *testIDP) GetServiceProvider(_ *http.Request, id string) (*saml.EntityDescriptor, error) {
	if p.sp == nil || id != p.sp.EntityID {
		return nil, os.ErrNotExist
	}
	return p.sp, nil
}

func (p *testIDP) GetSession(http.ResponseWriter, *http.Request, *saml.IdpAuthnRequest) *saml.Session {
	now := time.Now()
	return &saml.Session{ID: "s", CreateTime: now, ExpireTime: now.Add(time.Hour), Index: "1", NameID: "ana", UserName: "ana", Groups: []string{"g"}}
}

func newTestIDP(t *testing.T) *testIDP {
	t.Helper()
	k, c, err := newSPKey()
	if err != nil {
		t.Fatal(err)
	}
	kb, _ := pem.Decode([]byte(k))
	cb, _ := pem.Decode([]byte(c))
	var key *rsa.PrivateKey
	if key, err = x509.ParsePKCS1PrivateKey(kb.Bytes); err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(cb.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	p := &testIDP{}
	md, _ := url.Parse("https://idp.example.com/metadata")
	sso, _ := url.Parse("https://idp.example.com/sso")
	p.idp = &saml.IdentityProvider{Key: key, Certificate: cert, MetadataURL: *md, SSOURL: *sso, ServiceProviderProvider: p, SessionProvider: p}
	return p
}

var hiddenRE = regexp.MustCompile(`name="(SAMLResponse|RelayState)" value="([^"]*)"`)

// A whole SAML sign-in: the console's request, the provider's signed answer
// and the session. An answer made for another console is refused, also when
// the request that brings it names that console in the Host header.
func TestSAMLSignIn(t *testing.T) {
	e := newRestartEnv(t)
	e.srv.SetClock(time.Now)
	e.st.SetClock(time.Now)
	if err := e.st.UseSecretKey([]byte(strings.Repeat("k", 32))); err != nil {
		t.Fatal(err)
	}
	idp := newTestIDP(t)
	xmlMD, err := xmlMarshal(idp.idp.Metadata())
	if err != nil {
		t.Fatal(err)
	}
	k, c, err := newSPKey()
	if err != nil {
		t.Fatal(err)
	}
	conf := SSOSettings{Protocol: "saml", MetadataXML: string(xmlMD), SPKey: e.st.SealSecret("settings.sso.spkey", k), SPCert: c,
		Groups: GroupMapping{DefaultRole: "technician", AllByDefault: true}}
	save := func(address string) {
		t.Helper()
		conf.Address = address
		if err := e.st.SetSetting(e.ctx, settingSSO, conf); err != nil {
			t.Fatal(err)
		}
	}
	// signIn goes through it: the console answers at madeFor when it asks,
	// and at configured when the answer comes, which the browser posts to
	// the address postTo.
	signIn := func(madeFor, configured, postTo string) *httptest.ResponseRecorder {
		t.Helper()
		save("https://" + madeFor)
		r := httptest.NewRequest(http.MethodGet, "https://"+madeFor+"/login/sso?next=/devices", nil)
		sp, err := e.srv.serviceProvider(e.ctx, conf, r)
		if err != nil {
			t.Fatal(err)
		}
		idp.sp = sp.Metadata()
		w := httptest.NewRecorder()
		e.srv.handleSSOStart(w, r)
		if w.Code != http.StatusSeeOther || len(w.Result().Cookies()) == 0 {
			t.Fatalf("start: %d %s", w.Code, w.Body)
		}
		cookie, to := w.Result().Cookies()[0], w.Header().Get("Location")
		w = httptest.NewRecorder()
		idp.idp.ServeSSO(w, httptest.NewRequest(http.MethodGet, to, nil))
		form := url.Values{}
		for _, m := range hiddenRE.FindAllStringSubmatch(w.Body.String(), -1) {
			form.Set(m[1], html.UnescapeString(m[2]))
		}
		if form.Get("SAMLResponse") == "" {
			t.Fatalf("the provider answers %d %s", w.Code, w.Body)
		}
		save("https://" + configured)
		p := httptest.NewRequest(http.MethodPost, "https://"+postTo+"/login/sso/saml", strings.NewReader(form.Encode()))
		p.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		p.AddCookie(cookie)
		w = httptest.NewRecorder()
		e.srv.handleSAMLACS(w, p)
		return w
	}
	const own, other = "rmm.example.com", "other.example.net"
	if w := signIn(own, own, own); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "url=/devices") {
		t.Fatalf("sign-in: %d %s", w.Code, w.Body)
	}
	if u, err := e.st.UserByName(e.ctx, "ana"); err != nil || u.Source != "sso" || u.Role != "technician" {
		t.Fatal(u, err)
	}
	// Behind a proxy that sends another name on.
	if w := signIn(own, own, "backend:8443"); w.Code != http.StatusOK {
		t.Fatalf("another name in the Host header: %d", w.Code)
	}
	for _, postTo := range []string{own, other} {
		if w := signIn(other, own, postTo); w.Code != http.StatusUnauthorized || strings.Contains(strings.Join(w.Header().Values("Set-Cookie"), ";"), "SameSite=Strict") {
			t.Fatalf("an answer for another console, posted to %s: %d", postTo, w.Code)
		}
	}
}
