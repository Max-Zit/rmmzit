package web

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Agent updates: the installer in <data-dir>/downloads is the version the
// agents should run. Its version is in a small JSON file next to it (written
// when it is uploaded in the console or by the release scripts); its hash is
// computed here. Agents get a signed agent.update command with the version
// and the hash, download the installer from the agent endpoint and check it.

const (
	settingAgentUpdate = "agent_update"
	// autoRetry is how long the server waits before offering the same
	// device an update again.
	autoRetry = time.Hour
)

// AgentUpdateSettings control automatic updates.
type AgentUpdateSettings struct {
	// Auto updates outdated agents when they connect (default on).
	Auto bool `json:"auto"`
}

// AgentUpdate loads the update settings.
func (s *Server) AgentUpdate(ctx context.Context) AgentUpdateSettings {
	x := AgentUpdateSettings{Auto: true}
	if err := s.store.GetSetting(ctx, settingAgentUpdate, &x); err != nil {
		return AgentUpdateSettings{Auto: true}
	}
	return x
}

// AgentPackage is the installer of one platform offered to agents.
type AgentPackage struct {
	Platform string
	File     string
	Version  string
	SHA256   string
	Size     int64
	Modified time.Time
	path     string
}

// packageFiles are the installer and its version file per platform.
var packageFiles = map[string][2]string{
	proto.PlatformWindows:    {AgentMSIName, "rmmzit-agent-x64.json"},
	proto.PlatformLinuxAMD64: {"rmmzit-agent-linux-amd64", "rmmzit-agent-linux-amd64.json"},
	proto.PlatformLinuxARM64: {"rmmzit-agent-linux-arm64", "rmmzit-agent-linux-arm64.json"},
}

var platformOrder = []string{proto.PlatformWindows, proto.PlatformLinuxAMD64, proto.PlatformLinuxARM64}

type packageCache struct {
	mu   sync.Mutex
	pkgs map[string]*AgentPackage
	keys map[string]string // path + size + modification time of the cached hash
	last map[int64]time.Time
	// gen counts the automatic-update offers per device: only the waiter of
	// the newest connection goes on, so reconnects during a wait do not
	// queue several updates.
	gen map[int64]uint64
	// downloads counts the open downloads per device, loading limits them
	// for all.
	downloads map[int64]int
}

const (
	// packageTime is how long an agent has for the installer; it is also the
	// agent's own limit.
	packageTime = 10 * time.Minute
	// packageWait is how long a download waits for its turn.
	packageWait = 6 * time.Minute
)

// packageSlots are the downloads of the installer at once: after an update of
// the console every agent wants it, and all together would take longer than
// each may.
var packageSlots = make(chan struct{}, 24)

// download registers a download of a device (false: it has two already) and
// returns the function that ends it.
func (p *packageCache) download(id int64) (func(), bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.downloads[id] >= 2 { // a broken one may still be open
		return nil, false
	}
	if p.downloads == nil {
		p.downloads = map[int64]int{}
	}
	p.downloads[id]++
	return func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if p.downloads[id]--; p.downloads[id] <= 0 {
			delete(p.downloads, id)
		}
	}, true
}

// packageFor returns the installer of a platform with its version and hash,
// or nil when there is none (or no version is known for it).
func (s *Server) packageFor(platform string) *AgentPackage {
	names, ok := packageFiles[platform]
	if !ok {
		return nil
	}
	p := s.download(names[0])
	if p == "" {
		return nil
	}
	fi, err := os.Stat(p)
	if err != nil {
		return nil
	}
	var meta struct {
		Version string `json:"version"`
	}
	raw, err := os.ReadFile(filepath.Join(s.DownloadsDir, names[1])) // #nosec G304 -- fixed name in the data directory
	if err != nil || json.Unmarshal(raw, &meta) != nil || !proto.ValidVersion(meta.Version) {
		return nil
	}
	key := p + "|" + strconv.FormatInt(fi.Size(), 10) + "|" + fi.ModTime().String() + "|" + meta.Version
	s.pkg.mu.Lock()
	defer s.pkg.mu.Unlock()
	if s.pkg.pkgs == nil {
		s.pkg.pkgs, s.pkg.keys = map[string]*AgentPackage{}, map[string]string{}
	}
	if s.pkg.keys[platform] == key && s.pkg.pkgs[platform] != nil {
		return s.pkg.pkgs[platform]
	}
	f, err := os.Open(p) // #nosec G304 -- the installer in the data directory
	if err != nil {
		return nil
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return nil
	}
	pk := &AgentPackage{Platform: platform, File: names[0], Version: meta.Version, SHA256: hex.EncodeToString(h.Sum(nil)), Size: fi.Size(), Modified: fi.ModTime(), path: p}
	s.pkg.pkgs[platform], s.pkg.keys[platform] = pk, key
	return pk
}

// Outdated reports whether an agent version is older than the package.
func (p *AgentPackage) Outdated(v string) bool {
	return p != nil && v != "" && proto.CompareVersions(v, p.Version) < 0
}

// Packages are the installers of all platforms (console views).
type Packages struct {
	List []*AgentPackage
	by   map[string]*AgentPackage
}

func (s *Server) packages() *Packages {
	ps := &Packages{by: map[string]*AgentPackage{}}
	for _, pl := range platformOrder {
		if pk := s.packageFor(pl); pk != nil {
			ps.List = append(ps.List, pk)
			ps.by[pl] = pk
		}
	}
	return ps
}

// For is the package a device updates to (Linux: the x86-64 one stands for
// the version of both architectures).
func (p *Packages) For(d *store.Device) *AgentPackage {
	if p == nil {
		return nil
	}
	if d.IsWindows() {
		return p.by[proto.PlatformWindows]
	}
	if pk := p.by[proto.PlatformLinuxAMD64]; pk != nil {
		return pk
	}
	return p.by[proto.PlatformLinuxARM64]
}

// Offers reports whether a newer agent is available for the device.
func (p *Packages) Offers(d *store.Device) bool { return p.For(d).Outdated(d.AgentVersion) }

// devicePlatform is the package platform of a device (Linux: from the CPU
// architecture in its inventory).
func (s *Server) devicePlatform(ctx context.Context, d *store.Device) string {
	if d.IsWindows() {
		return proto.PlatformWindows
	}
	if full, err := s.store.Device(ctx, d.ID); err == nil && full.Inventory != nil && full.Inventory.OS.Arch == "arm64" {
		return proto.PlatformLinuxARM64
	}
	return proto.PlatformLinuxAMD64
}

// handlePackage serves the installer to enrolled agents (agent endpoint);
// agents name their platform (older Windows agents do not).
func (s *Server) handlePackage(w http.ResponseWriter, r *http.Request) {
	pub := peerKey(r)
	if pub == nil {
		agentError(w, http.StatusUnauthorized, "an ed25519 client certificate is required")
		return
	}
	d, err := s.store.DeviceByKey(r.Context(), pub)
	if err != nil {
		agentError(w, http.StatusUnauthorized, "unknown agent")
		return
	}
	platform := r.URL.Query().Get("platform")
	if platform == "" {
		platform = proto.PlatformWindows
	}
	pkg := s.packageFor(platform)
	if pkg == nil {
		agentError(w, http.StatusNotFound, "no agent installer for "+platform+" on the server")
		return
	}
	end, ok := s.pkg.download(d.ID)
	if !ok {
		agentError(w, http.StatusTooManyRequests, "this device already downloads the installer")
		return
	}
	defer end()
	// The server's own write limit (two minutes) is too short when many
	// agents download at once.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(packageTime))
	file, err := os.Open(pkg.path)
	if err != nil {
		agentError(w, http.StatusNotFound, "no agent installer for "+platform+" on the server")
		return
	}
	defer file.Close()
	st, err := file.Stat()
	if err != nil {
		agentError(w, http.StatusInternalServerError, "internal error")
		return
	}
	// The answer begins before the wait: agents give up when they hear
	// nothing for half a minute.
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	w.WriteHeader(http.StatusOK)
	_ = http.NewResponseController(w).Flush()
	turn := time.NewTimer(packageWait)
	defer turn.Stop()
	select {
	case packageSlots <- struct{}{}:
		defer func() { <-packageSlots }()
	case <-r.Context().Done():
		return
	case <-turn.C:
		s.log.Warn("too many agents download the installer; one waited too long", "device", d.ID)
		panic(http.ErrAbortHandler) // the agent sees a broken download, not an empty installer
	}
	_, _ = io.Copy(w, file)
}

// updateDevice sends agent.update to a connected device.
func (s *Server) updateDevice(ctx context.Context, d *store.Device, issuer string) error {
	pkg := s.packageFor(s.devicePlatform(ctx, d))
	if pkg == nil {
		return errors.New("there is no agent installer with a known version for this device on the server")
	}
	if !pkg.Outdated(d.AgentVersion) {
		return errors.New("the agent already runs this version")
	}
	if s.installingUpdates(d.ID) {
		return errors.New("the device is installing system updates; update the agent when that is done")
	}
	var res struct {
		Started bool `json:"started"`
	}
	if !s.Connected(d.ID) {
		return ErrOffline
	}
	err := s.call(ctx, d.ID, issuer, proto.KindAgentUpdate, proto.AgentUpdate{Version: pkg.Version, SHA256: pkg.SHA256, Size: pkg.Size}, &res, 10*time.Minute)
	if err == nil && !res.Started {
		return errors.New("the agent did not start the update")
	}
	// Only an installation that began is a try. When the answer is lost, an
	// agent that comes back undone names the package itself (noteTry).
	if err == nil {
		if err := s.store.SaveUpdateTry(context.WithoutCancel(ctx), d.ID, pkg.Version, pkg.SHA256); err != nil {
			s.log.Warn("cannot note the agent update", "device", d.ID, "err", err)
		}
	}
	return err
}

// RunAgentUpdates offers the update again to connected devices that still
// run an older agent (monitor loop): one whose download failed would
// otherwise wait for its next connection, which may be weeks away.
func (s *Server) RunAgentUpdates(ctx context.Context) {
	if !s.AgentUpdate(ctx).Auto {
		return
	}
	list, err := s.store.AgentVersions(ctx, s.hub.connectedIDs())
	if err != nil {
		s.log.Warn("agent updates: cannot read the devices", "err", err)
		return
	}
	pkgs, now := s.packages(), s.now()
	for i := range list {
		d := &list[i]
		s.pkg.mu.Lock()
		t, ok := s.pkg.last[d.ID]
		s.pkg.mu.Unlock()
		if !pkgs.Offers(d) || ok && now.Sub(t) < autoRetry {
			continue
		}
		if x, err := s.store.Device(ctx, d.ID); err == nil {
			go s.autoUpdate(x, x.AgentVersion) // #nosec G118 -- outlives this round; own timeouts inside
		}
	}
}

// autoUpdate offers the package to a connected device with an older agent
// (at most once per autoRetry, and a package that did not stay not again
// and again, see updatefail.go).
func (s *Server) autoUpdate(d *store.Device, version string) {
	pkg := s.packages().For(d)
	if !pkg.Outdated(version) || s.held(context.Background()) {
		return
	}
	s.pkg.mu.Lock()
	if s.pkg.gen == nil {
		s.pkg.gen = map[int64]uint64{}
	}
	s.pkg.gen[d.ID]++
	mine := s.pkg.gen[d.ID]
	s.pkg.mu.Unlock()
	// The update stops the agent and with it an install or script that may
	// still run on the device: it waits until they are done. The agent
	// reports installations of system updates shortly after it connected.
	time.Sleep(settleAfter)
	// A later connection offers it itself: this one stops waiting, or a
	// device that connects again and again would collect waiters.
	newest := func() bool {
		s.pkg.mu.Lock()
		defer s.pkg.mu.Unlock()
		return s.pkg.gen[d.ID] == mine
	}
	if !newest() || !s.waitIdle(d.ID, newest) || !newest() {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Minute)
	defer cancel()
	if !s.AgentUpdate(ctx).Auto {
		return
	}
	if t, err := s.store.UpdateTry(ctx, d.ID); err != nil || s.packages().triedAlready(d, t, s.now()) {
		return
	}
	s.pkg.mu.Lock()
	if s.pkg.last == nil {
		s.pkg.last = map[int64]time.Time{}
	}
	if t, ok := s.pkg.last[d.ID]; ok && s.now().Sub(t) < autoRetry {
		s.pkg.mu.Unlock()
		return
	}
	s.pkg.last[d.ID] = s.now()
	s.pkg.mu.Unlock()
	if _, err := s.queueTask(ctx, d, "system", "agent.update", "Update the agent to %s (automatic)", []string{pkg.Version}, struct{}{}); err != nil {
		s.log.Warn("automatic agent update failed", "device", d.ID, "err", err)
	}
}

// idleEvery is how often waitIdle looks again (a variable for tests).
var idleEvery = 30 * time.Second

// settleAfter lets a new connection settle (welcome, first heartbeat, the
// state of the system updates).
var settleAfter = 5 * time.Second

// installingUpdates reports whether the device says it installs system
// updates now (agents before 0.29 do not protect them themselves).
func (s *Server) installingUpdates(id int64) bool {
	if s.store == nil {
		return false // tests
	}
	rep, _, err := s.store.PatchReport(context.Background(), id)
	return err == nil && rep != nil && rep.State == proto.PatchInstalling
}

// waitIdle waits, up to five hours (an installation of system updates may
// take four), until no call waits for a result of the device (false: the
// device went offline, the time is up or still is false; the next connection
// tries again).
func (s *Server) waitIdle(id int64, still ...func() bool) bool {
	calls := s.hub.callsOf(id)
	for end := time.Now().Add(5 * time.Hour); calls.busy() || s.installingUpdates(id); {
		if !s.Connected(id) || time.Now().After(end) {
			return false
		}
		for _, f := range still {
			if !f() {
				return false
			}
		}
		time.Sleep(idleEvery)
	}
	return true
}

// ---- console

type agentUpdatesData struct {
	Settings AgentUpdateSettings
	Packages *Packages
	Devices  []*store.Device
	Outdated int
	Online   map[int64]bool
	Failed   map[int64]*store.UpdateTry
	GivenUp  bool // a device is left out of "update all"
}

func (s *Server) handleAgentUpdates(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Devices(r.Context(), userFrom(r), store.DeviceFilter{Limit: 2000})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	tries, err := s.store.UpdateTries(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	d := &agentUpdatesData{Settings: s.AgentUpdate(r.Context()), Packages: s.packages(), Devices: list, Online: map[int64]bool{}, Failed: map[int64]*store.UpdateTry{}}
	for _, dev := range list {
		d.Online[dev.ID] = s.Connected(dev.ID)
		if d.Packages.Offers(dev) {
			d.Outdated++
		}
		if t := d.Packages.failedTry(dev, tries[dev.ID], s.now()); t != nil {
			d.Failed[dev.ID] = t
			d.GivenUp = d.GivenUp || givenUp(t)
		}
	}
	s.render(w, r, http.StatusOK, "agentupdates", &Page{Title: "Agent updates", Nav: "settings", Data: d})
}

func (s *Server) handleAgentUpdatesSave(w http.ResponseWriter, r *http.Request) {
	x := AgentUpdateSettings{Auto: r.FormValue("auto") == "1"}
	if err := s.store.SetSetting(r.Context(), settingAgentUpdate, x); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.agent_update", "settings", "automatic agent updates: %v", x.Auto)
	s.redirect(w, r, "/settings/agents", "Saved.")
}

var msiVersionRE = regexp.MustCompile(`(\d+\.\d+\.\d+)`)

// packagePlatform tells the platform of an uploaded installer from its
// first bytes: an MSI (OLE file) or a Linux program (ELF, x86-64 or ARM64).
func packagePlatform(head []byte) string {
	switch {
	case len(head) >= 8 && string(head[:8]) == "\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
		return proto.PlatformWindows
	case len(head) >= 20 && string(head[:4]) == "\x7fELF" && head[4] == 2 && head[5] == 1: // 64-bit, little-endian
		switch uint16(head[18]) | uint16(head[19])<<8 { // e_machine
		case 0x3e:
			return proto.PlatformLinuxAMD64
		case 0xb7:
			return proto.PlatformLinuxARM64
		}
	}
	return ""
}

// handlePackageUpload replaces an installer: the MSI or a Linux agent of a
// release.
func (s *Server) handlePackageUpload(w http.ResponseWriter, r *http.Request) {
	back := "/settings/agents"
	if s.DownloadsDir == "" {
		s.redirect(w, r, back, "The server has no downloads folder.")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, proto.MaxPackageSize+1<<20)
	file, hdr, err := r.FormFile("file")
	if err != nil {
		s.redirect(w, r, back, "Choose the agent installer (.msi).")
		return
	}
	defer file.Close()
	version := strings.TrimSpace(r.FormValue("version"))
	if version == "" {
		version = msiVersionRE.FindString(hdr.Filename)
	}
	if !proto.ValidVersion(version) {
		s.redirect(w, r, back, "Enter the version of the installer (for example 0.2.8).")
		return
	}
	head := make([]byte, 20)
	n, _ := io.ReadFull(file, head)
	head = head[:n]
	platform := packagePlatform(head)
	if platform == "" {
		s.redirect(w, r, back, "This is neither the Windows installer (.msi) nor a Linux agent.")
		return
	}
	names := packageFiles[platform]
	if err := os.MkdirAll(s.DownloadsDir, 0o750); err != nil {
		s.serverError(w, r, err)
		return
	}
	tmp, err := os.CreateTemp(s.DownloadsDir, ".upload-*")
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(head)
	if err == nil {
		_, err = io.Copy(tmp, file)
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		s.redirect(w, r, back, "The upload failed.")
		return
	}
	meta, _ := json.Marshal(map[string]string{"version": version})
	if err := os.Rename(tmp.Name(), filepath.Join(s.DownloadsDir, names[0])); err != nil {
		s.serverError(w, r, err)
		return
	}
	if err := os.WriteFile(filepath.Join(s.DownloadsDir, names[1]), meta, 0o600); err != nil {
		s.serverError(w, r, err)
		return
	}
	pkg := s.packageFor(platform)
	if pkg == nil {
		s.redirect(w, r, back, "The upload failed.")
		return
	}
	s.audit(r, "agent.package", "settings", "uploaded agent installer %s for %s (%s, %d bytes, SHA-256 %s)", pkg.Version, platform, hdr.Filename, pkg.Size, pkg.SHA256)
	s.redirect(w, r, back, translate(s.lang(r, userFrom(r)), "Agent installer %s uploaded.", pkg.Version))
}

// handleUpdateAll updates every connected, outdated agent now, except where
// this package was given up (tried again on the page of the device).
func (s *Server) handleUpdateAll(w http.ResponseWriter, r *http.Request) {
	list, err := s.store.Devices(r.Context(), userFrom(r), store.DeviceFilter{Limit: 2000})
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	tries, err := s.store.UpdateTries(r.Context())
	if err != nil {
		s.serverError(w, r, err)
		return
	}
	pkgs := s.packages()
	issuer := s.issuer(r)
	queued := 0
	for _, d := range list {
		if !pkgs.Offers(d) || !s.Connected(d.ID) || pkgs.failedTry(d, tries[d.ID], s.now()) != nil && givenUp(tries[d.ID]) {
			continue
		}
		if _, err := s.queueTask(r.Context(), d, issuer, "agent.update", "Update the agent to %s", []string{pkgs.For(d).Version}, struct{}{}); err != nil {
			s.serverError(w, r, err)
			return
		}
		queued++
	}
	s.audit(r, "agent.update", "agents", "update of %d online agents queued", queued)
	s.redirect(w, r, "/settings/agents", translate(s.lang(r, userFrom(r)), "Update started on %d agents; each device shows it under Activity.", queued))
}

// handleDeviceUpdate updates one device's agent (device page).
func (s *Server) handleDeviceUpdate(w http.ResponseWriter, r *http.Request) {
	d := s.deviceForFiles(w, r)
	if d == nil {
		return
	}
	back := s.deviceURL(d, "")
	pkg := s.packageFor(s.devicePlatform(r.Context(), d))
	if pkg == nil {
		s.redirect(w, r, back, "there is no agent installer with a known version for this device on the server")
		return
	}
	s.startTask(w, r, d, "agent.update", "Update the agent to %s", []string{pkg.Version}, struct{}{})
}
