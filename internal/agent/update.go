package agent

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

// self is the running agent (set by Run) for commands that need its
// identity, such as downloading an update.
var self *Agent

var updating atomic.Bool

// replacing: the installer is about to replace this agent (after the
// download); no installation or script starts any more.
var replacing atomic.Bool

// errUpdateWaits: an install or script that outlives a connection runs.
var errUpdateWaits = errors.New("a command is still running; the update waits")

// RunInstaller starts the downloaded installer (tests replace it).
var RunInstaller = startInstaller

// UpdateResult tells the server what the agent did with agent.update.
type UpdateResult struct {
	Started bool   `json:"started"`
	Current string `json:"current"`
}

func init() {
	register(proto.KindAgentUpdate, func(ctx context.Context, raw json.RawMessage) (any, error) {
		var a proto.AgentUpdate
		if err := args(raw, &a); err != nil {
			return nil, err
		}
		return selfUpdate(ctx, a)
	})
}

func selfUpdate(ctx context.Context, a proto.AgentUpdate) (*UpdateResult, error) {
	want, err := hex.DecodeString(a.SHA256)
	if !proto.ValidVersion(a.Version) || err != nil || len(want) != sha256.Size || a.Size <= 0 || a.Size > proto.MaxPackageSize {
		return nil, errors.New("bad update request")
	}
	if proto.CompareVersions(a.Version, Version) <= 0 {
		return &UpdateResult{Current: Version}, nil // already this version or newer
	}
	if self == nil {
		return nil, errors.New("the agent is not running")
	}
	// The update stops the service and with it an install or script that
	// outlived a lost connection (an installer killed halfway can break a
	// program); the server tries again later.
	if self.kept.busy() || self.installingPatches() {
		return nil, errUpdateWaits
	}
	if !updating.CompareAndSwap(false, true) {
		return nil, errors.New("an update is already running")
	}
	path, err := self.downloadPackage(ctx, a, want)
	if err != nil {
		updating.Store(false)
		return nil, err
	}
	replacing.Store(true)
	if self.kept.busy() || (self.patch != nil && !self.patch.beginUpdate()) { // one started during the download
		replacing.Store(false)
		updating.Store(false)
		return nil, errUpdateWaits
	}
	again := func() { // the agent was not replaced
		if self.patch != nil {
			self.patch.endUpdate()
		}
		replacing.Store(false)
		updating.Store(false)
	}
	self.Log.Info("installing agent update", "version", a.Version, "file", path)
	self.updateFailed.Store(nil) // what follows is about this try
	logFile := filepath.Join(filepath.Dir(path), "update-"+a.Version+".log")
	if err := self.writePending(pendingUpdate{Version: a.Version, SHA256: strings.ToLower(a.SHA256), Log: filepath.Base(logFile), At: time.Now()}); err != nil {
		self.Log.Warn("cannot note the update", "err", err)
	}
	if err := RunInstaller(path, logFile); err != nil {
		_ = os.Remove(self.pendingPath())
		again()
		return nil, fmt.Errorf("cannot start the installer: %w", err)
	}
	// The installer stops and replaces this service; if that does not
	// happen, allow another attempt later.
	time.AfterFunc(15*time.Minute, again)
	return &UpdateResult{Started: true, Current: Version}, nil
}

// installingPatches reports whether updates of the system are being installed.
func (a *Agent) installingPatches() bool {
	if a.patch == nil {
		return false
	}
	a.patch.mu.Lock()
	defer a.patch.mu.Unlock()
	return a.patch.installing
}

// downloadPackage fetches the installer over the pinned channel identity and
// checks it against the signed hash.
func (a *Agent) downloadPackage(ctx context.Context, u proto.AgentUpdate, want []byte) (string, error) {
	dir := filepath.Join(a.Dir, "updates")
	_ = os.RemoveAll(dir) // older downloads
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	path := filepath.Join(dir, "rmmzit-agent-"+u.Version+packageExt)
	return path, a.fetchVerified(ctx, proto.PathPackage+"?platform="+proto.Platform(runtime.GOOS, runtime.GOARCH), path, u.Size, want, 10*time.Minute)
}

// fetchVerified downloads a file of the agent endpoint (pinned TLS identity,
// client certificate) to path and checks its size and the signed SHA-256.
func (a *Agent) fetchVerified(ctx context.Context, urlPath, path string, size int64, want []byte, limit time.Duration) error {
	cert, err := clientCert(a.key)
	if err != nil {
		return err
	}
	hc := serverClient(a.Dir, a.Cfg.ServerURL, pinnedTLS(a.Cfg.Fingerprint, cert))
	hc.Timeout = limit
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, a.Cfg.ServerURL+urlPath, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "rmmzit-agent/"+Version)
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("download: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download: server answered %s", resp.Status)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600) // #nosec G304 -- our own directory, validated names
	if err != nil {
		return err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(resp.Body, size+1))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil && n != size {
		err = fmt.Errorf("the file has %d bytes, expected %d", n, size)
	}
	if err == nil && subtle.ConstantTimeCompare(h.Sum(nil), want) != 1 {
		err = errors.New("the file does not match the signed command (SHA-256)")
	}
	if err != nil {
		_ = os.Remove(path)
	}
	return err
}
