package web

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/tlsutil"
)

const testIDPMetadata = `<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://idp.example.com/md"><IDPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol"><SingleSignOnService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-Redirect" Location="https://idp.example.com/sso"/></IDPSSODescriptor></EntityDescriptor>`

// The addresses an answer of the identity provider is compared with come
// from the settings, never from the Host header of the request.
func TestSSOAddressIsNotTheHostHeader(t *testing.T) {
	e := newRestartEnv(t)
	if err := e.st.UseSecretKey([]byte(strings.Repeat("k", 32))); err != nil {
		t.Fatal(err)
	}
	key, cert, err := newSPKey()
	if err != nil {
		t.Fatal(err)
	}
	c := SSOSettings{Protocol: "saml", Address: "https://rmm.example.com:8443", MetadataXML: testIDPMetadata,
		SPKey: e.st.SealSecret("settings.sso.spkey", key), SPCert: cert, Groups: GroupMapping{AllByDefault: true}}
	req := func(host string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, "https://"+host+"/login/sso?next=/devices", nil)
		if r.TLS == nil {
			t.Fatal("no TLS")
		}
		return r
	}
	for _, host := range []string{"rmm.example.com:8443", "other.example.net", "192.168.1.5:8443"} {
		sp, err := e.srv.serviceProvider(e.ctx, c, req(host))
		if err != nil {
			t.Fatalf("%s: %v", host, err)
		}
		if sp.AcsURL.String() != "https://rmm.example.com:8443/login/sso/saml" || sp.EntityID != "https://rmm.example.com:8443/login/sso/metadata" {
			t.Fatalf("%s: %s, %s", host, sp.AcsURL.String(), sp.EntityID)
		}
	}

	// At another address the sign-in starts again at the console's, once.
	if err := e.st.SetSetting(e.ctx, settingSSO, c); err != nil {
		t.Fatal(err)
	}
	w := httptest.NewRecorder()
	e.srv.handleSSOStart(w, req("192.168.1.5:8443"))
	if l := w.Header().Get("Location"); l != "https://rmm.example.com:8443/login/sso?at=1&next=%2Fdevices" {
		t.Fatalf("goes on at %q", l)
	}
	r := req("192.168.1.5:8443")
	r.URL.RawQuery = "at=1&next=/devices"
	w = httptest.NewRecorder()
	e.srv.handleSSOStart(w, r)
	if l := w.Header().Get("Location"); !strings.HasPrefix(l, "https://idp.example.com/sso?") {
		t.Fatalf("second time: %q", l)
	}

	// A set-up without an address goes on, but only at a name the console
	// knows: in its certificate (no wildcard) or used by an administrator.
	c.Address = ""
	self, err := tlsutil.LoadOrCreate(t.TempDir(), "console", "rmm.example.com", 1)
	if err != nil {
		t.Fatal(err)
	}
	e.srv.TLS = NewConsoleTLS(t.TempDir(), self, slog.New(slog.NewTextHandler(io.Discard, nil)))
	base := func(host string) string {
		sp, err := e.srv.serviceProvider(e.ctx, c, req(host))
		if err != nil {
			if err != errSSOAddress { //nolint:errorlint // the very error
				t.Fatal(err)
			}
			return "refused"
		}
		return strings.TrimSuffix(sp.EntityID, "/login/sso/metadata")
	}
	if b := base("localhost:8443"); b != "https://localhost:8443" {
		t.Fatalf("certificate name: %s", b)
	}
	if b := base("proxy.example.org"); b != "refused" {
		t.Fatalf("unknown name: %s", b)
	}
	e.srv.learnHost(e.ctx, req("proxy.example.org"))
	if b := base("proxy.example.org"); b != "https://proxy.example.org" {
		t.Fatalf("name of an administrator: %s", b)
	}
	e.srv.ssoHosts = ssoHostList{} // after a restart
	if b := base("proxy.example.org"); b != "https://proxy.example.org" {
		t.Fatalf("after a restart: %s", b)
	}
	if b := base("other.example.net"); b != "refused" {
		t.Fatalf("still unknown: %s", b)
	}

	for n, want := range map[string]bool{"*.example.com rmm.example.com": true, "*.example.com a.b.example.com": false, "*.example.com example.com": false, "RMM.example.com rmm.example.com": true, "*.0.0.1 127.0.0.1": false} {
		name, host, _ := strings.Cut(n, " ")
		if certNames(name, host) != want {
			t.Errorf("%s: want %v", n, want)
		}
	}
	// The address agents are told is the console's own too.
	if b := base("agents.example.org"); b != "refused" {
		t.Fatal(b)
	}
	if err := e.st.SetSetting(e.ctx, "network", NetworkSettings{MgmtListen: ":8443", AgentListen: ":8444", PublicAgentURL: "https://agents.example.org:8444"}); err != nil {
		t.Fatal(err)
	}
	if b := base("agents.example.org"); b != "https://agents.example.org" {
		t.Fatal(b)
	}

	// OpenID Connect: the provider itself refuses an address that is not
	// registered; a saved address wins there too.
	if b, err := e.srv.ssoBase(e.ctx, SSOSettings{Protocol: "oidc"}, req("other.example.net")); err != nil || b != "https://other.example.net" {
		t.Fatalf("OIDC without an address: %s, %v", b, err)
	}
	if b, _ := e.srv.ssoBase(e.ctx, SSOSettings{Protocol: "oidc", Address: "https://rmm.example.com"}, req("other.example.net")); b != "https://rmm.example.com" {
		t.Fatalf("OIDC with an address: %s", b)
	}
}

func TestParseConsoleAddress(t *testing.T) {
	for in, want := range map[string]string{
		"https://RMM.example.com:8443/": "https://rmm.example.com:8443",
		" https://rmm.example.com:443 ": "https://rmm.example.com",
		"https://rmmserver:8443":        "https://rmmserver:8443",
		"https://192.168.1.5:8443":      "https://192.168.1.5:8443",
		"https://[fd00::5]":             "https://[fd00::5]",
		"http://rmm.example.com":        "",
		"rmm.example.com":               "",
		"https://a@rmm.example.com":     "",
		"https://rmm.example.com/x":     "",
		"https://rmm.example.com?x=1":   "",
		"https://":                      "",
		"https://*.example.com":         "",
	} {
		got, err := parseConsoleAddress(in)
		if got != want || (err == nil) != (want != "") {
			t.Errorf("%q: %q, %v; want %q", in, got, err, want)
		}
	}
}
