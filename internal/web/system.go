package web

import (
	"bufio"
	"context"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/max-zit/rmmzit/internal/helper"
	"github.com/max-zit/rmmzit/internal/legacy"
	"github.com/max-zit/rmmzit/internal/update"
)

// The parts of the server's own system the console manages through the
// root helper (Linux packages): the time zone, the appliance's network, a
// restart for new ports, and new RMMZit versions.

// helperOK reports whether this installation has the root helper.
func (s *Server) helperOK() bool {
	if s.HelperAvailable != nil {
		return s.HelperAvailable()
	}
	return helper.Available()
}

// submit hands a request to the root helper.
func (s *Server) submit(r *http.Request, req helper.Request) error {
	if !s.helperOK() || s.DataDir == "" {
		return uiErr("This installation has no RMMZit helper (it comes with the Linux packages). Change it on the server itself.")
	}
	if helper.Pending(s.DataDir) {
		return uiErr("The server is still busy with the previous request. Try again in a minute.")
	}
	req.RequestedBy = userFrom(r).Username
	return helper.Submit(s.DataDir, req)
}

// lastHelperResult is the result of the last request, if any.
func (s *Server) lastHelperResult() *helper.Result {
	if s.DataDir == "" {
		return nil
	}
	res, err := helper.ReadResult(s.DataDir)
	if err != nil {
		return nil
	}
	return res
}

// ---- time zone

// timeZones lists the zone names of the system (zone1970.tab), else a few.
func timeZones() []string {
	f, err := os.Open("/usr/share/zoneinfo/zone1970.tab")
	if err != nil {
		return []string{"UTC", "Europe/Belgrade", "Europe/Berlin", "Europe/London", "America/New_York"}
	}
	defer f.Close()
	set := map[string]bool{"UTC": true}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		l := sc.Text()
		if strings.HasPrefix(l, "#") {
			continue
		}
		if p := strings.Split(l, "\t"); len(p) >= 3 && helper.ValidTimeZone(p[2]) == nil {
			set[p[2]] = true
		}
	}
	out := make([]string, 0, len(set))
	for z := range set {
		out = append(out, z)
	}
	sort.Strings(out)
	return out
}

func (s *Server) handleTimeZone(w http.ResponseWriter, r *http.Request) {
	z := strings.TrimSpace(r.FormValue("timezone"))
	if err := helper.ValidTimeZone(z); err != nil {
		s.redirectErr(w, r, "/settings/network", uiErr("Choose a time zone from the list."))
		return
	}
	if err := s.submit(r, helper.Request{Action: helper.ActionTimeZone, TimeZone: z}); err != nil {
		s.redirectErr(w, r, "/settings/network", err)
		return
	}
	s.audit(r, "settings.timezone", "settings", "time zone of the server set to %s", z)
	s.redirect(w, r, "/settings/network", "The time zone is being set; the console restarts and is back in a few seconds.")
}

// ---- restart (new ports)

func (s *Server) handleRestart(w http.ResponseWriter, r *http.Request) {
	if err := s.submit(r, helper.Request{Action: helper.ActionRestart}); err != nil {
		s.redirectErr(w, r, "/settings/network", err)
		return
	}
	s.audit(r, "server.restart", "settings", "console restarted from the console (listen addresses %s / %s)", s.RunningMgmt, s.RunningAgent)
	s.redirect(w, r, "/settings/network", "The console restarts and is back in a few seconds; if you changed its port, open it on the new port.")
}

// ---- network of the appliance

// serverNetwork is the current network of the server (for the page).
type serverNetwork struct {
	Appliance bool
	Interface string
	Addresses []string
	Hostname  string
	Config    helper.NetworkConfig
	Saved     bool // RMMZit's network file exists
}

func readServerNetwork() serverNetwork {
	n := serverNetwork{Appliance: helper.IsAppliance("")}
	n.Hostname, _ = os.Hostname()
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if i.Flags&net.FlagLoopback != 0 || i.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if ipn, ok := a.(*net.IPNet); ok && ipn.IP.To4() != nil {
				if n.Interface == "" {
					n.Interface = i.Name
				}
				n.Addresses = append(n.Addresses, ipn.String())
			}
		}
	}
	n.Config.DHCP = true
	if b, err := os.ReadFile(helper.NetworkFile); err == nil {
		n.Saved = true
		for _, l := range strings.Split(string(b), "\n") {
			k, v, _ := strings.Cut(strings.TrimSpace(l), "=")
			switch k {
			case "Address":
				n.Config.DHCP, n.Config.Address = false, v
			case "Gateway":
				n.Config.Gateway = v
			case "DNS":
				n.Config.DNS = append(n.Config.DNS, v)
			}
		}
	}
	n.Config.Hostname = n.Hostname
	return n
}

func (s *Server) handleServerNetwork(w http.ResponseWriter, r *http.Request) {
	if !helper.IsAppliance("") {
		s.redirectErr(w, r, "/settings/network", uiErr("The network of this server is managed by its operating system; it can be changed here only on the RMMZit appliance."))
		return
	}
	c := helper.NetworkConfig{DHCP: r.FormValue("ipmode") == "dhcp", Hostname: strings.TrimSpace(r.FormValue("hostname"))}
	if !c.DHCP {
		c.Address = strings.TrimSpace(r.FormValue("address"))
		c.Gateway = strings.TrimSpace(r.FormValue("gateway"))
		for _, d := range strings.FieldsFunc(r.FormValue("dns"), func(r rune) bool { return r == ',' || r == ' ' || r == '\n' }) {
			c.DNS = append(c.DNS, strings.TrimSpace(d))
		}
	}
	if err := c.Validate(); err != nil {
		s.redirectErr(w, r, "/settings/network", uiErr(sentence(err.Error())))
		return
	}
	if err := s.submit(r, helper.Request{Action: helper.ActionNetwork, Network: &c}); err != nil {
		s.redirectErr(w, r, "/settings/network", err)
		return
	}
	what := "DHCP"
	if !c.DHCP {
		what = c.Address + " via " + c.Gateway + ", DNS " + strings.Join(c.DNS, " ")
	}
	s.audit(r, "settings.server-network", "settings", "server network: %s, name %s", what, c.Hostname)
	s.redirect(w, r, "/settings/network", "The network settings are being applied. If the address changed, open the console on the new address; settings that cut the server off are undone after 30 seconds.")
}

// sentence makes a helper message ("enter …") a sentence for the page.
func sentence(s string) string {
	if s == "" {
		return s
	}
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

// ---- RMMZit updates

const settingUpdates = "server_updates"

// UpdateSettings: automatic installation of new versions.
type UpdateSettings struct {
	Auto bool `json:"auto"`
	Hour int  `json:"hour"` // server time, 0–23
	// Channel is "" (official releases) or "testing" (release candidates).
	Channel string `json:"channel,omitempty"`
}

// updateState is the last check for a new version.
type updateState struct {
	mu      sync.Mutex
	checked time.Time
	latest  *update.Manifest
	err     string
}

// updateChannel is the chosen update channel ("" or "testing").
func (s *Server) updateChannel(ctx context.Context) string {
	var u UpdateSettings
	_ = s.store.GetSetting(ctx, settingUpdates, &u)
	if u.Channel == "testing" {
		return u.Channel
	}
	return ""
}

// updateSource is where new versions come from: RMMZIT_UPDATE_SOURCE,
// else the chosen channel.
func (s *Server) updateSource(ctx context.Context) string {
	if v := legacy.Getenv("UPDATE_SOURCE"); v != "" {
		return v
	}
	return update.ChannelSource(s.updateChannel(ctx))
}

// updateInterval is how often the console looks for a new version.
const updateInterval = 6 * time.Hour

// settingUpdateCheck keeps the last release check across restarts, so a
// restart does not fetch the release source again (nothing is sent with a
// check; the manifest is only read).
const settingUpdateCheck = "server_update_check"

// savedUpdateCheck is the stored last check: the signed manifest is kept as
// fetched and verified again when it is loaded.
type savedUpdateCheck struct {
	Checked  time.Time `json:"checked"`
	Source   string    `json:"source"`
	Manifest string    `json:"manifest,omitempty"`
	Sig      string    `json:"sig,omitempty"`
	Err      string    `json:"err,omitempty"`
}

// CheckUpdate looks for a newer signed release.
func (s *Server) CheckUpdate(ctx context.Context) {
	src := s.updateSource(ctx)
	m, raw, sig, err := update.Fetch(ctx, &http.Client{Timeout: 30 * time.Second}, src, "")
	now := s.now()
	saved := savedUpdateCheck{Checked: now, Source: src}
	s.upd.mu.Lock()
	s.upd.checked = now
	if err != nil {
		s.upd.err = err.Error()
		saved.Err = s.upd.err
		// The last good manifest stays known (as in memory).
	} else {
		s.upd.err, s.upd.latest = "", m
		saved.Manifest, saved.Sig = string(raw), string(sig)
	}
	s.upd.mu.Unlock()
	if err != nil {
		var old savedUpdateCheck
		if s.store.GetSetting(ctx, settingUpdateCheck, &old) == nil && old.Source == src {
			saved.Manifest, saved.Sig = old.Manifest, old.Sig
		}
	}
	if e := s.store.SetSetting(ctx, settingUpdateCheck, saved); e != nil {
		s.log.Warn("saving the update check", "err", e)
	}
}

// restoreUpdateCheck loads the stored last check. It returns how long to
// wait until the next check: zero when the check is due now (none stored,
// older than the interval, another source, a clock that went back, or a
// manifest that no longer verifies).
func (s *Server) restoreUpdateCheck(ctx context.Context) time.Duration {
	var c savedUpdateCheck
	if err := s.store.GetSetting(ctx, settingUpdateCheck, &c); err != nil || c.Checked.IsZero() || c.Source != s.updateSource(ctx) {
		return 0
	}
	now := s.now()
	age := now.Sub(c.Checked)
	if age < -time.Minute || age >= updateInterval {
		return 0
	}
	var m *update.Manifest
	if c.Manifest != "" {
		var err error
		if m, err = update.Verify([]byte(c.Manifest), []byte(c.Sig), update.TrustedKeys); err != nil {
			return 0
		}
	}
	s.upd.mu.Lock()
	s.upd.checked, s.upd.err = c.Checked, c.Err
	if m != nil {
		s.upd.latest = m
	}
	s.upd.mu.Unlock()
	if age < 0 {
		age = 0
	}
	return updateInterval - age
}

// startUpdateCheck runs at start: it restores the last check, or checks now
// when it is due. It returns the wait until the next check.
func (s *Server) startUpdateCheck(ctx context.Context) time.Duration {
	if wait := s.restoreUpdateCheck(ctx); wait > 0 {
		return wait
	}
	s.CheckUpdate(ctx)
	return updateInterval
}

// RunUpdates checks for new versions every six hours (counted from the last
// check, also across restarts) and installs them in the chosen hour when
// automatic updates are on.
func (s *Server) RunUpdates(ctx context.Context) {
	t := time.NewTimer(s.startUpdateCheck(ctx))
	defer t.Stop()
	hourly := time.NewTicker(time.Hour)
	defer hourly.Stop()
	// The helper writes its result after the old version runs again.
	early := time.NewTimer(5 * time.Minute)
	defer early.Stop()
	s.noteFailedUpdate(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// A manual check in between moves the next one.
			s.upd.mu.Lock()
			left := updateInterval - s.now().Sub(s.upd.checked)
			s.upd.mu.Unlock()
			if left > time.Minute && left <= updateInterval {
				t.Reset(left)
				continue
			}
			s.CheckUpdate(ctx)
			t.Reset(updateInterval)
		case <-early.C:
			s.noteFailedUpdate(ctx)
		case <-hourly.C:
			s.autoInstall(ctx)
		}
	}
}

// settingUpdateFailed holds the last version that was installed and did not
// work, so it is not tried again every night (each try restarts the console
// and loses what was stored since the database backup).
const settingUpdateFailed = "update-failed"

type failedUpdate struct {
	Version string    `json:"version"`
	Started time.Time `json:"started"`
	Message string    `json:"message"`
	Tries   int       `json:"tries"`
	// Stop: not installed automatically again. An installation that failed
	// before the new version ran (the package manager was busy) is tried
	// once more.
	Stop bool `json:"stop"`
}

// noteFailedUpdate remembers an update that was rolled back and tells the
// administrators once it is not tried again.
func (s *Server) noteFailedUpdate(ctx context.Context) {
	res := s.lastHelperResult()
	if res == nil || res.Action != helper.ActionUpdate || res.Version == "" || !(res.RolledBack || res.Status == "rolled-back") {
		// "failed" with nothing changed is tried again.
		return
	}
	var f failedUpdate
	if err := s.store.GetSetting(ctx, settingUpdateFailed, &f); err != nil || f.Version == res.Version && f.Started.Equal(res.Started) {
		return
	}
	tries := 1
	if f.Version == res.Version {
		tries = f.Tries + 1
	}
	f = failedUpdate{Version: res.Version, Started: res.Started, Message: clip(res.Message, 500), Tries: tries, Stop: res.RolledBack || tries >= 2}
	if err := s.store.SetSetting(ctx, settingUpdateFailed, f); err != nil {
		s.log.Warn("cannot store the failed update", "err", err)
		return
	}
	_ = s.store.Audit(ctx, "-", "local", "server.update", "settings", "RMMZit "+res.Version+" was rolled back: "+f.Message)
	if !f.Stop {
		return
	}
	s.mailAdmins(ctx, "RMMZit: the update to "+res.Version+" was rolled back", "RMMZit "+res.Version+" did not work after its installation:\n\n"+f.Message+
		"\n\nThe version before it runs again. This version is not installed automatically again; you can try it again under Settings → RMMZit updates.\n")
}

// autoInstall starts the installation of a newer checked version in the
// chosen hour when automatic updates are on.
func (s *Server) autoInstall(ctx context.Context) bool {
	s.noteFailedUpdate(ctx)
	if s.held(ctx) {
		return false
	}
	var u UpdateSettings
	_ = s.store.GetSetting(ctx, settingUpdates, &u)
	s.upd.mu.Lock()
	latest := s.upd.latest
	s.upd.mu.Unlock()
	var bad failedUpdate
	if err := s.store.GetSetting(ctx, settingUpdateFailed, &bad); err != nil || latest != nil && bad.Stop && bad.Version == latest.Version {
		return false // rolled back before: only by hand
	}
	if !u.Auto || latest == nil || s.now().Hour() != u.Hour || !update.Newer(latest.Version, s.Version) || !s.helperOK() || helper.Pending(s.DataDir) {
		return false
	}
	if err := helper.Submit(s.DataDir, helper.Request{Action: helper.ActionUpdate, Version: latest.Version, Channel: u.Channel, RequestedBy: "automatic"}); err != nil {
		return false
	}
	_ = s.store.Audit(ctx, "-", "local", "server.update", "settings", "automatic installation of RMMZit "+latest.Version+" started")
	return true
}

type versionData struct {
	Version    string
	Latest     *update.Manifest
	Newer      bool
	Checked    time.Time
	CheckErr   string
	S          UpdateSettings
	Hours      []int
	HelperOK   bool
	Pending    bool
	Last       *helper.Result
	Source     string
	Unofficial bool
	Container  bool
	Failed     bool // Latest was rolled back before
}

func (s *Server) handleVersion(w http.ResponseWriter, r *http.Request) {
	d := &versionData{Version: s.Version, HelperOK: s.helperOK() && !s.Container, Container: s.Container, Source: s.updateSource(r.Context())}
	d.Unofficial = d.Source != update.DefaultSource
	_ = s.store.GetSetting(r.Context(), settingUpdates, &d.S)
	for h := 0; h < 24; h++ {
		d.Hours = append(d.Hours, h)
	}
	s.upd.mu.Lock()
	d.Latest, d.Checked, d.CheckErr = s.upd.latest, s.upd.checked, s.upd.err
	s.upd.mu.Unlock()
	d.Newer = d.Latest != nil && update.Newer(d.Latest.Version, s.Version)
	if s.DataDir != "" {
		d.Pending = helper.Pending(s.DataDir)
	}
	var bad failedUpdate
	if s.store.GetSetting(r.Context(), settingUpdateFailed, &bad) == nil && d.Newer {
		d.Failed = bad.Stop && bad.Version == d.Latest.Version
	}
	if res := s.lastHelperResult(); res != nil && res.Action == helper.ActionUpdate {
		d.Last = res
	}
	s.render(w, r, http.StatusOK, "version", &Page{Title: "RMMZit updates", Nav: "settings", Data: d})
}

func (s *Server) handleVersionCheck(w http.ResponseWriter, r *http.Request) {
	s.CheckUpdate(r.Context())
	s.upd.mu.Lock()
	err := s.upd.err
	s.upd.mu.Unlock()
	if err != "" {
		s.redirectErr(w, r, "/settings/version", uiErrf("The check for a new version failed: %s", err))
		return
	}
	s.redirect(w, r, "/settings/version", "Checked.")
}

func (s *Server) handleVersionInstall(w http.ResponseWriter, r *http.Request) {
	s.upd.mu.Lock()
	latest := s.upd.latest
	s.upd.mu.Unlock()
	v := r.FormValue("version")
	if latest == nil || latest.Version != v || !update.Newer(v, s.Version) {
		s.redirectErr(w, r, "/settings/version", uiErr("There is no newer version to install."))
		return
	}
	if err := s.submit(r, helper.Request{Action: helper.ActionUpdate, Version: v, Channel: s.updateChannel(r.Context())}); err != nil {
		s.redirectErr(w, r, "/settings/version", err)
		return
	}
	s.audit(r, "server.update", "settings", "installation of RMMZit %s started (running %s)", v, s.Version)
	s.redirect(w, r, "/settings/version", "The installation has started. The console restarts in a minute or two; reload this page then.")
}

func (s *Server) handleVersionSettings(w http.ResponseWriter, r *http.Request) {
	u := UpdateSettings{Auto: r.FormValue("auto") == "1"}
	if r.FormValue("channel") == "testing" {
		u.Channel = "testing"
	}
	changed := u.Channel != s.updateChannel(r.Context())
	u.Hour, _ = strconv.Atoi(r.FormValue("hour"))
	if u.Hour < 0 || u.Hour > 23 {
		u.Hour = 3
	}
	if err := s.store.SetSetting(r.Context(), settingUpdates, u); err != nil {
		s.serverError(w, r, err)
		return
	}
	s.audit(r, "settings.server-updates", "settings", "automatic RMMZit updates: %v at %02d:00, channel %s", u.Auto, u.Hour, map[bool]string{true: "testing", false: "official"}[u.Channel == "testing"])
	if changed {
		s.CheckUpdate(r.Context())
	}
	s.redirect(w, r, "/settings/version", "Saved.")
}
