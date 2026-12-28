package web_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/agent"
	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/web"
)

// slowUpload posts a file in two halves and calls between after the first.
func slowUpload(e *env, c *client, path string, half []byte, between func(), fields ...string) resp {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		for i := 0; i+1 < len(fields); i += 2 {
			_ = mw.WriteField(fields[i], fields[i+1])
		}
		fw, _ := mw.CreateFormFile("file", "setup.exe")
		_, _ = fw.Write(half)
		between()
		_, _ = fw.Write(half)
		_ = mw.Close()
		_ = pw.Close()
	}()
	req := httptest.NewRequest(http.MethodPost, "http://cz.test"+path, pr)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Origin", "http://cz.test")
	req.RemoteAddr = c.ip + ":1"
	for k, v := range c.cookies {
		req.AddCookie(&http.Cookie{Name: k, Value: v})
	}
	w := httptest.NewRecorder()
	e.h.ServeHTTP(w, req)
	_ = pr.Close()
	return resp{code: w.Code, loc: w.Header().Get("Location"), body: w.Body.String()}
}

// A package whose upload ends after the user stopped being an administrator
// is not added to the library.
func TestSoftwareUploadAfterDemotion(t *testing.T) {
	e := newEnv(t)
	e.srv.DataDir = t.TempDir()
	admin, _ := e.setupAdmin("192.168.1.10")
	second := e.signedIn(t, admin, "secondadmin", "admin", "192.168.1.43")
	half := append([]byte("MZ"), make([]byte, 100<<10)...)
	count := func() (n int) {
		t.Helper()
		if err := e.st.Pool().QueryRow(context.Background(), `SELECT count(*) FROM software_packages`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if r := slowUpload(e, second, "/software/new", half, func() {}, "name", "First", "args", "/S"); count() != 1 {
		t.Fatalf("an administrator's upload: %d %s", r.code, r.loc)
	}
	r := slowUpload(e, second, "/software/new", half, func() {
		if _, err := e.st.Pool().Exec(context.Background(), `UPDATE users SET role='readonly' WHERE username='secondadmin'`); err != nil {
			t.Error(err)
		}
	}, "name", "Second", "args", "/S")
	if n := count(); n != 1 || r.code == http.StatusSeeOther && strings.HasPrefix(r.loc, "/software/") && r.loc != "/software/new" {
		t.Fatalf("stored after the role was taken away: %d packages, %d %s", n, r.code, r.loc)
	}
	if des, err := os.ReadDir(e.srv.DataDir + "/library"); err == nil {
		for _, de := range des {
			if strings.Contains(de.Name(), "tmp") {
				t.Fatalf("left over: %s", de.Name())
			}
		}
	}
}

// Pasting files into a remote desktop ends when the user signs out.
func TestPasteEndsWithAccess(t *testing.T) {
	t.Cleanup(web.SetAccessRecheckForTest(20 * time.Millisecond))
	e := newEnv(t)
	e.useRealClock()
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	e.srv.CommandKey = key
	var writes, finals atomic.Int32
	old := agent.SetHandler(proto.KindFSWrite, func(_ context.Context, raw json.RawMessage) (any, error) {
		var a proto.FSWrite
		_ = json.Unmarshal(raw, &a)
		writes.Add(1)
		if a.Final {
			finals.Add(1)
		}
		return nil, nil
	})
	t.Cleanup(func() { agent.SetHandler(proto.KindFSWrite, old) })
	d, stop := startAgent(t, e)
	defer stop()
	admin, _ := e.setupAdmin("192.168.1.10")
	waitFor(t, "hello", func() bool { x, err := e.st.Device(t.Context(), d.ID); return err == nil && x.AgentVersion != "" })
	if err := e.st.AgentSeen(t.Context(), d.ID, &proto.Hello{AgentVersion: "0.31.0", Hostname: d.Hostname, OS: "Microsoft Windows 11 Pro"}, "127.0.0.1"); err != nil {
		t.Fatal(err)
	}
	half := make([]byte, proto.FSChunk+1)
	path, dir := "/devices/"+itoa(d.ID)+"/rd/upload", `C:\ProgramData\RMMZit\stage\1`
	if r := slowUpload(e, admin, path, half, func() {}, "dir", dir); r.code != http.StatusOK || finals.Load() != 1 {
		t.Fatalf("paste: %d %s", r.code, r.body)
	}
	before := writes.Load()
	r := slowUpload(e, admin, path, half, func() {
		for i := 0; writes.Load() == before && i < 500; i++ {
			time.Sleep(10 * time.Millisecond)
		}
		if _, err := e.st.Pool().Exec(context.Background(), `DELETE FROM sessions`); err != nil {
			t.Error(err)
		}
		time.Sleep(300 * time.Millisecond)
	}, "dir", dir)
	if r.code == http.StatusOK || finals.Load() != 1 {
		t.Fatalf("the paste went on after the session ended: %d %s, %d finished files", r.code, r.body, finals.Load())
	}
}
