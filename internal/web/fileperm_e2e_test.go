package web_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"html"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/max-zit/rmmzit/internal/agent"
	"github.com/max-zit/rmmzit/internal/proto"
)

// Permissions and owner in the file manager: shown in the listing, set on
// upload and changed with fs.chmod, only for Linux and macOS agents of
// proto.FSChmodVersion and newer, with the upload rights and audited.
func TestFilePermissions(t *testing.T) {
	e := newEnv(t)
	e.useRealClock()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	e.srv.CommandKey = key
	var mu sync.Mutex
	var chmods []proto.FSChmod
	var writes []proto.FSWrite
	swap := func(kind string, h func(context.Context, json.RawMessage) (any, error)) {
		old := agent.SetHandler(kind, h)
		t.Cleanup(func() { agent.SetHandler(kind, old) })
	}
	swap(proto.KindFSList, func(context.Context, json.RawMessage) (any, error) {
		return proto.FSListing{Path: "/srv/www", Entries: []proto.FSEntry{
			{Name: "conf", Dir: true, Mode: "drwxr-x---", Owner: "www-data", Group: "www-data"},
			{Name: "index.php", Mode: "-rw-r--r--", Owner: "root", Group: "root"},
			{Name: "run.sh", Mode: "-rwsr-xr-x", Owner: "root", Group: "adm"},
			{Name: "tool", Mode: "-rwx--x--x", Owner: "1001", Group: "1001"},
			{Name: "share", Dir: true, Mode: "drwxrwx---", Owner: `CORP\anna`, Group: "domain users"}, // names from a directory (SSSD)
			{Name: "latest", Link: true, Mode: "lrwxrwxrwx", Owner: "root", Group: "root", Target: "/srv/releases/42"},
		}}, nil
	})
	swap(proto.KindFSChmod, func(_ context.Context, raw json.RawMessage) (any, error) {
		var a proto.FSChmod
		_ = json.Unmarshal(raw, &a)
		mu.Lock()
		chmods = append(chmods, a)
		mu.Unlock()
		return nil, nil
	})
	swap(proto.KindFSWrite, func(_ context.Context, raw json.RawMessage) (any, error) {
		var a proto.FSWrite
		_ = json.Unmarshal(raw, &a)
		mu.Lock()
		writes = append(writes, a)
		mu.Unlock()
		return nil, nil
	})
	counts := func() (int, int) {
		mu.Lock()
		defer mu.Unlock()
		return len(chmods), len(writes)
	}
	d, stop := startAgent(t, e)
	defer stop()
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := t.Context()
	waitFor(t, "hello", func() bool { x, err := e.st.Device(ctx, d.ID); return err == nil && x.AgentVersion != "" })
	seen := func(v, osName string) {
		t.Helper()
		if err := e.st.AgentSeen(ctx, d.ID, &proto.Hello{AgentVersion: v, Hostname: d.Hostname, OS: osName}, "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	base := "/devices/" + itoa(d.ID) + "/files"
	list := base + "?path=" + url.QueryEscape("/srv/www")
	upload := func(c *client, kv ...string) resp {
		t.Helper()
		var mb bytes.Buffer
		mw := multipart.NewWriter(&mb)
		mw.WriteField("dir", "/srv/www")
		for i := 0; i+1 < len(kv); i += 2 {
			mw.WriteField(kv[i], kv[i+1])
		}
		fw, _ := mw.CreateFormFile("file", "index.php")
		fw.Write([]byte("<?php echo 1;"))
		mw.Close()
		req := httptest.NewRequest(http.MethodPost, "http://cz.test"+base+"/upload", &mb)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		req.Header.Set("Origin", "http://cz.test")
		req.RemoteAddr = c.ip + ":1"
		for k, v := range c.cookies {
			req.AddCookie(&http.Cookie{Name: k, Value: v})
		}
		w := httptest.NewRecorder()
		e.h.ServeHTTP(w, req)
		for _, ck := range w.Result().Cookies() {
			c.cookies[ck.Name] = ck.Value
		}
		return resp{code: w.Code, loc: w.Header().Get("Location")}
	}
	flash := func(c *client, r resp) string {
		t.Helper()
		if r.code != http.StatusSeeOther {
			t.Fatalf("no redirect: %d", r.code)
		}
		return c.get(r.loc).body
	}

	// Linux with a 0.23 agent: columns, fields and the current values.
	seen("0.23.0", "Ubuntu 24.04 LTS")
	b := admin.get(list).body
	for _, want := range []string{`title="0644">-rw-r--r--</span>`, `title="4755">-rwsr-xr-x</span>`, "www-data:www-data", "root:adm", `CORP\anna:domain users`, "→ /srv/releases/42",
		`<option selected>0644</option>`, `<option selected>0750</option>`, `value="custom" selected`, `value="0711"`, `value="www-data:www-data"`, `value="1001:1001"`, `name="owner_was" value="CORP\anna:domain users"`} {
		if !strings.Contains(b, want) {
			t.Errorf("listing lacks %q", want)
		}
	}
	if n := strings.Count(b, `action="`+base+`/chmod"`); n != 5 {
		t.Errorf("%d permission forms, want 5 (not for the link)", n)
	}
	if strings.Contains(b, `value="4755"`) {
		t.Error("a setuid mode is filled in")
	}
	if i, j := strings.Index(b, `name="overwrite"`), strings.Index(b, `name="file"`); i < 0 || j < i || strings.Index(b, `name="owner"`) > j {
		t.Error("the upload form's fields do not come before the file")
	}

	// Change permissions; the server refuses bad values without asking
	// the agent.
	if b := flash(admin, admin.post(base+"/chmod", "path", "/srv/www/index.php", "mode", "custom", "mode_custom", "0640", "owner", "www-data:www-data")); !strings.Contains(b, "Permissions changed.") {
		t.Fatal("no confirmation")
	}
	admin.post(base+"/chmod", "path", "/srv/www/conf", "mode", "0750")
	for _, bad := range [][]string{
		{"mode", "custom", "mode_custom", "4755"},
		{"mode", "custom", "mode_custom", "2750"},
		{"mode", "custom", "mode_custom", ""},
		{"mode", "0644; rm"},
		{"owner", "Root;id"},
		{"owner", "a:b:c"},
		{},
	} {
		r := admin.post(base+"/chmod", append([]string{"path", "/srv/www/index.php"}, bad...)...)
		if r.code != http.StatusSeeOther {
			t.Errorf("%v: %d", bad, r.code)
		}
	}
	if c, _ := counts(); c != 2 {
		t.Fatalf("%d permission changes reached the agent, want 2", c)
	}
	mu.Lock()
	if chmods[0] != (proto.FSChmod{Path: "/srv/www/index.php", Mode: "0640", Owner: "www-data:www-data"}) || chmods[1] != (proto.FSChmod{Path: "/srv/www/conf", Mode: "0750"}) {
		t.Errorf("chmods %+v", chmods)
	}
	mu.Unlock()
	// Owner names the console would refuse (from a directory): only the
	// changed part is sent, an unchanged owner not at all.
	share := []string{"path", "/srv/www/share", "owner_was", `CORP\anna:domain users`}
	if b := flash(admin, admin.post(base+"/chmod", append(share, "owner", `CORP\anna:web`)...)); !strings.Contains(b, "Permissions changed.") {
		t.Fatal("group change next to a directory user refused")
	}
	if b := flash(admin, admin.post(base+"/chmod", append(share, "mode", "0770", "owner", `CORP\anna:domain users`)...)); !strings.Contains(b, "Permissions changed.") {
		t.Fatal("mode change with a directory owner refused")
	}
	if b := flash(admin, admin.post(base+"/chmod", append(share, "owner", `CORP\anna:domain users`)...)); !strings.Contains(b, "Choose permissions or an owner.") {
		t.Fatal("unchanged owner sent")
	}
	mu.Lock()
	if c := chmods[2:]; len(c) != 2 || c[0] != (proto.FSChmod{Path: "/srv/www/share", Owner: ":web"}) || c[1] != (proto.FSChmod{Path: "/srv/www/share", Mode: "0770"}) {
		t.Errorf("directory owner chmods %+v", c)
	}
	mu.Unlock()
	if b := flash(admin, admin.post(base+"/chmod", "path", "/srv/www/index.php", "mode", "custom", "mode_custom", "4755")); !strings.Contains(b, "setuid, setgid and sticky bits cannot be set") {
		t.Error("no message for a setuid mode")
	}

	// Upload with mode and owner; a setuid mode stops it before any data.
	if r := upload(admin, "overwrite", "1", "mode", "0644", "owner", "root:adm"); r.code != http.StatusSeeOther {
		t.Fatalf("upload: %d", r.code)
	}
	upload(admin, "mode", "custom", "mode_custom", "6755")
	if _, w := counts(); w != 1 {
		t.Fatalf("%d writes, want 1", w)
	}
	mu.Lock()
	if w := writes[0]; w.Mode != "0644" || w.Owner != "root:adm" || !w.Overwrite || !w.Final || w.Path != "/srv/www/index.php" {
		t.Errorf("write %+v", w)
	}
	mu.Unlock()

	// An older agent would ignore them: the console does not offer or send them.
	seen("0.22.0", "Ubuntu 24.04 LTS")
	b = admin.get(list).body
	if !strings.Contains(b, "Update the agent to 0.23 or newer to set permissions.") || strings.Contains(b, `name="mode"`) || strings.Contains(b, "/chmod") {
		t.Error("an old agent is offered permissions")
	}
	if b := flash(admin, admin.post(base+"/chmod", "path", "/srv/www/index.php", "mode", "0644")); !strings.Contains(b, "Update the agent to 0.23 or newer") {
		t.Error("no message for an old agent")
	}
	upload(admin, "mode", "0644")
	upload(admin) // without permissions as before
	if c, w := counts(); c != 4 || w != 2 {
		t.Fatalf("old agent: %d chmods, %d writes", c, w)
	}

	// Windows: no fields, refused.
	seen("0.23.0", "Microsoft Windows 11 Pro")
	if b := admin.get(list).body; strings.Contains(b, `name="mode"`) || strings.Contains(b, "Update the agent to 0.23") {
		t.Error("Windows is offered permissions")
	}
	if b := flash(admin, admin.post(base+"/chmod", "path", `C:\x.txt`, "mode", "0644")); !strings.Contains(b, "Permissions can be set on Linux and macOS only.") {
		t.Error("no message for Windows")
	}
	seen("0.23.0", "Ubuntu 24.04 LTS")

	// Roles: read-only users and technicians of other customers cannot;
	// technicians of the device's customer can.
	viewer := e.signedIn(t, admin, "permviewer", "readonly", "192.168.1.41")
	if r := viewer.post(base+"/chmod", "path", "/srv/www/index.php", "mode", "0600"); r.code != http.StatusForbidden {
		t.Errorf("read-only user: %d", r.code)
	}
	if r := upload(viewer, "mode", "0600"); r.code != http.StatusForbidden {
		t.Errorf("read-only upload: %d", r.code)
	}
	other, _ := e.st.CreateCustomer(ctx, "Other Ltd", "")
	stranger := e.signedInFor(t, admin, "permstranger", other, "192.168.1.42")
	if r := stranger.post(base+"/chmod", "path", "/srv/www/index.php", "mode", "0600"); r.code == http.StatusSeeOther {
		t.Errorf("technician of another customer: %d", r.code)
	}
	tech := e.signedInFor(t, admin, "permtech", d.CustomerID, "192.168.1.43")
	if r := tech.post(base+"/chmod", "path", "/srv/www/run.sh", "owner", ":adm"); r.code != http.StatusSeeOther {
		t.Errorf("technician: %d", r.code)
	}
	if c, _ := counts(); c != 5 {
		t.Fatalf("%d chmods after the role checks, want 5", c)
	}

	b = admin.get("/audit").body
	for _, want := range []string{"file.chmod", "changed permissions of /srv/www/index.php", "mode 0640, owner www-data:www-data", "uploaded /srv/www/index.php", "mode 0644, owner root:adm"} {
		if !strings.Contains(html.UnescapeString(b), want) {
			t.Errorf("audit lacks %q", want)
		}
	}
}
