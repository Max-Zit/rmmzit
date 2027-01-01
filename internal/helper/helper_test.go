package helper

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/update"
)

type fakeSys struct {
	mu   sync.Mutex
	cmds []string
	ver  string
}

func (f *fakeSys) run(_ context.Context, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	line := name + " " + strings.Join(args, " ")
	f.cmds = append(f.cmds, line)
	if strings.HasSuffix(name, "rmmzit-server") && len(args) == 1 && args[0] == "-version" {
		return []byte("rmmzit-server " + f.ver), nil
	}
	return nil, nil
}

func (f *fakeSys) ran(sub string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, c := range f.cmds {
		if strings.Contains(c, sub) {
			return true
		}
	}
	return false
}

func newHelper(t *testing.T) (*Helper, *fakeSys) {
	t.Helper()
	root := t.TempDir()
	data := filepath.Join(root, "var/lib/rmmzit")
	_ = os.MkdirAll(filepath.Join(root, "usr/bin"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "usr/bin/rmmzit-server"), []byte("old program"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "usr/bin/dpkg"), nil, 0o755)
	_ = os.MkdirAll(filepath.Join(root, "etc/rmmzit"), 0o755)
	_ = os.WriteFile(filepath.Join(root, "etc/rmmzit/server.env"), []byte("# config\nRMMZIT_DB=postgres://cz:pw@localhost/cz\n"), 0o600)
	fs := &fakeSys{ver: "0.3.0"}
	h := &Helper{DataDir: data, CacheDir: filepath.Join(root, "var/cache/rmmzit"), Root: root, EnvFile: "/etc/rmmzit/server.env",
		Binary: "/usr/bin/rmmzit-server", Run: fs.run,
		Dump: func(_ context.Context, url, path string) error {
			return os.WriteFile(path, []byte("dump of "+url), 0o600)
		},
		Restore: func(context.Context, string, string) error { return nil }}
	return h, fs
}

func (h *Helper) submit(t *testing.T, req Request) *Result {
	t.Helper()
	if err := Submit(h.DataDir, req); err != nil {
		t.Fatal(err)
	}
	if err := h.Handle(context.Background()); err != nil {
		t.Fatal(err)
	}
	if Pending(h.DataDir) {
		t.Fatal("request not removed")
	}
	r, err := ReadResult(h.DataDir)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func releaseServer(t *testing.T, version string, pkg []byte) (string, func()) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sum := sha256.Sum256(pkg)
	name := "rmmzit-server_" + version + "_" + runtime.GOARCH + ".deb"
	m := update.Manifest{Product: "rmmzit", Version: version, Files: []update.File{{Name: name, SHA256: hex.EncodeToString(sum[:]), Size: int64(len(pkg)), Kind: "server", Format: "deb", Platform: "linux-" + runtime.GOARCH}}}
	raw, _ := json.Marshal(m)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, "manifest.json"):
			_, _ = w.Write(raw)
		case strings.HasSuffix(r.URL.Path, "manifest.json.sig"):
			_, _ = w.Write(update.Sign(raw, priv))
		case strings.HasSuffix(r.URL.Path, name):
			_, _ = w.Write(pkg)
		default:
			http.NotFound(w, r)
		}
	}))
	old := update.TrustedKeys
	update.TrustedKeys = []string{base64.StdEncoding.EncodeToString(pub)}
	return srv.URL, func() { srv.Close(); update.TrustedKeys = old }
}

func TestUpdateInstalls(t *testing.T) {
	h, fs := newHelper(t)
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	defer done()
	_ = os.WriteFile(filepath.Join(h.Root, "etc/rmmzit/server.env"), []byte("RMMZIT_DB=postgres://cz:pw@localhost/cz\nRMMZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	h.Healthy = func(context.Context) error { return nil }
	r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0", RequestedBy: "admin"})
	if r.Status != "done" {
		t.Fatalf("result %+v", r)
	}
	if !fs.ran("apt-get install -y -q -o DPkg::Lock::Timeout=300 --allow-downgrades --reinstall "+filepath.Join(h.CacheDir, "packages")) || !fs.ran("systemctl restart rmmzit-server") {
		t.Fatalf("commands %v", fs.cmds)
	}
	backups, _ := os.ReadDir(filepath.Join(h.CacheDir, "backups"))
	if len(backups) != 2 {
		t.Fatalf("backups %v", backups)
	}
}

func TestUpdateRollsBack(t *testing.T) {
	h, fs := newHelper(t)
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	defer done()
	_ = os.WriteFile(filepath.Join(h.Root, "etc/rmmzit/server.env"), []byte("RMMZIT_DB=postgres://cz:pw@localhost/cz\nRMMZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	h.Healthy = func(context.Context) error { return errors.New("no answer") }
	restored := false
	h.Restore = func(context.Context, string, string) error {
		// The database goes back before the program: cut off in between, the
		// old program must not meet the new database.
		if b, _ := os.ReadFile(filepath.Join(h.Root, "usr/bin/rmmzit-server")); string(b) != "new program" {
			t.Errorf("the program was put back before the database: %q", b)
		}
		restored = true
		return nil
	}
	// The package "installs" a new program; the rollback puts the old one back.
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "env" {
			_ = os.WriteFile(filepath.Join(h.Root, "usr/bin/rmmzit-server"), []byte("new program"), 0o755)
		}
		return fs.run(ctx, name, args...)
	}
	r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"})
	if r.Status != "rolled-back" || !restored {
		t.Fatalf("result %+v (restored %v)", r, restored)
	}
	if !fs.ran("NEEDRESTART_SUSPEND=1 apt-get install") {
		t.Fatalf("needrestart may restart the helper: %v", fs.cmds)
	}
	if b, _ := os.ReadFile(filepath.Join(h.Root, "usr/bin/rmmzit-server")); string(b) != "old program" {
		t.Fatalf("program after the rollback: %q", b)
	}
}

// A package script that hangs (0.20–0.22 appliance postinst deadlock): the
// installation is stopped at its own limit, and the rollback runs to the
// end with a live context, also when the helper itself is being stopped.
func TestUpdateHangingInstallRollsBack(t *testing.T) {
	for _, stop := range []bool{false, true} {
		h, fs := newHelper(t)
		src, done := releaseServer(t, "0.4.0", []byte("new package"))
		_ = os.WriteFile(filepath.Join(h.Root, "etc/rmmzit/server.env"), []byte("RMMZIT_DB=postgres://cz:pw@localhost/cz\nRMMZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
		h.InstallTimeout = 200 * time.Millisecond
		h.Healthy = func(context.Context) error { return nil }
		ctx, cancel := context.WithCancel(context.Background())
		var restoreErr error
		restored := false
		h.Restore = func(c context.Context, _, _ string) error { restored = true; restoreErr = c.Err(); return nil }
		h.Run = func(c context.Context, name string, args ...string) ([]byte, error) {
			if name == "env" && strings.Contains(strings.Join(args, " "), "apt-get") {
				_ = os.WriteFile(filepath.Join(h.Root, "usr/bin/rmmzit-server"), []byte("new program"), 0o755)
				if stop {
					cancel() // systemd stops the helper while the package hangs
				}
				<-c.Done()
				return nil, fmt.Errorf("apt-get: %v (%v)", c.Err(), context.Cause(c))
			}
			if c.Err() != nil {
				return nil, c.Err()
			}
			return fs.run(c, name, args...)
		}
		if err := Submit(h.DataDir, Request{Action: ActionUpdate, Version: "0.4.0"}); err != nil {
			t.Fatal(err)
		}
		if err := h.Handle(ctx); err != nil {
			t.Fatal(err)
		}
		r, err := ReadResult(h.DataDir)
		cancel()
		done()
		if err != nil {
			t.Fatal(err)
		}
		if r.Status != "rolled-back" || !restored || restoreErr != nil {
			t.Fatalf("stop=%v: result %+v (restored %v, context %v)", stop, r, restored, restoreErr)
		}
		if !stop && !strings.Contains(r.Message, "did not finish in time") {
			t.Fatalf("message %q", r.Message)
		}
		if !fs.ran("dpkg --configure -a") {
			t.Fatalf("stop=%v: dpkg not finished: %v", stop, fs.cmds)
		}
		if !fs.ran("systemctl stop rmmzit-server") || !fs.ran("systemctl start rmmzit-server") {
			t.Fatalf("stop=%v: commands %v", stop, fs.cmds)
		}
		if b, _ := os.ReadFile(filepath.Join(h.Root, "usr/bin/rmmzit-server")); string(b) != "old program" {
			t.Fatalf("program after the rollback: %q", b)
		}
	}
}

func TestUpdateRefused(t *testing.T) {
	h, fs := newHelper(t)
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.2.0"}); r.Status != "failed" || !strings.Contains(r.Message, "not newer") {
		t.Fatalf("downgrade: %+v", r)
	}
	src, done := releaseServer(t, "0.4.0", []byte("pkg"))
	defer done()
	update.TrustedKeys = []string{base64.StdEncoding.EncodeToString(make([]byte, 32))} // another key
	_ = os.WriteFile(filepath.Join(h.Root, "etc/rmmzit/server.env"), []byte("RMMZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	if r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"}); r.Status != "failed" || !strings.Contains(r.Message, "not signed") {
		t.Fatalf("unsigned: %+v", r)
	}
	if fs.ran("apt-get") {
		t.Fatal("installed something")
	}
}

func TestTimeZoneAndNetwork(t *testing.T) {
	h, fs := newHelper(t)
	if r := h.submit(t, Request{Action: ActionTimeZone, TimeZone: "Europe/Belgrade"}); r.Status != "done" || !fs.ran("timedatectl set-timezone Europe/Belgrade") {
		t.Fatalf("time zone: %+v", r)
	}
	if r := h.submit(t, Request{Action: ActionTimeZone, TimeZone: "Europe/Belgrade; reboot"}); r.Status != "failed" {
		t.Fatalf("bad zone: %+v", r)
	}
	net := &NetworkConfig{Address: "192.168.1.20/24", Gateway: "192.168.1.1", DNS: []string{"1.1.1.1"}}
	if r := h.submit(t, Request{Action: ActionNetwork, Network: net}); r.Status != "failed" || !strings.Contains(r.Message, "appliance") {
		t.Fatalf("network outside the appliance: %+v", r)
	}
	_ = os.WriteFile(filepath.Join(h.Root, ApplianceMarker), nil, 0o644)
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		if name == "ip" {
			return []byte(`[{"dst":"default","gateway":"192.168.1.1","dev":"ens18"}]`), nil
		}
		return fs.run(ctx, name, args...)
	}
	if r := h.submit(t, Request{Action: ActionNetwork, Network: net}); r.Status != "done" {
		t.Fatalf("network: %+v", r)
	}
	b, _ := os.ReadFile(filepath.Join(h.Root, NetworkFile))
	if !strings.Contains(string(b), "Name=ens18") || !strings.Contains(string(b), "Address=192.168.1.20/24") || !strings.Contains(string(b), "DNS=1.1.1.1") {
		t.Fatalf("network file:\n%s", b)
	}
	if r := h.submit(t, Request{Action: ActionNetwork, Network: &NetworkConfig{Address: "192.168.1.20/24", Gateway: "10.0.0.1", DNS: []string{"1.1.1.1"}}}); r.Status != "failed" {
		t.Fatalf("gateway outside the network: %+v", r)
	}
}

// A package left half-installed (dpkg --audit names it) is finished with
// dpkg --configure -a before the new one is installed.
func TestUpdateFinishesInterruptedDpkg(t *testing.T) {
	h, fs := newHelper(t)
	src, done := releaseServer(t, "0.4.0", []byte("new package"))
	defer done()
	_ = os.WriteFile(filepath.Join(h.Root, "etc/rmmzit/server.env"), []byte("RMMZIT_DB=postgres://cz:pw@localhost/cz\nRMMZIT_UPDATE_SOURCE="+src+"\n"), 0o600)
	h.Healthy = func(context.Context) error { return nil }
	var order []string
	h.Run = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		line := name + " " + strings.Join(args, " ")
		if strings.Contains(line, "dpkg --configure -a") || strings.Contains(line, "apt-get install") {
			order = append(order, line)
		}
		if name == "dpkg" && len(args) == 1 && args[0] == "--audit" {
			return []byte("The following packages are only half configured\n rmmzit-server\n"), nil
		}
		return fs.run(ctx, name, args...)
	}
	r := h.submit(t, Request{Action: ActionUpdate, Version: "0.4.0"})
	if r.Status != "done" || len(order) != 2 || !strings.Contains(order[0], "dpkg --configure -a") || !strings.Contains(order[1], "apt-get install") {
		t.Fatalf("result %+v, order %v", r, order)
	}
}
