package web

import (
	"context"
	"errors"
	"io/fs"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/update"
)

// CallForTest sends a command without arguments (tests).
func (s *Server) CallForTest(ctx context.Context, deviceID int64, kind string) error {
	return s.call(ctx, deviceID, "test", kind, nil, nil, 10*time.Second)
}

// MayOpenForTest and DocLinkPaths expose the guide's link rule (tests).
var MayOpenForTest = mayOpen

// DocLinkPaths lists the console pages the guide links to, in all languages.
func DocLinkPaths() map[string]bool {
	paths := map[string]bool{}
	_ = fs.WalkDir(docsFS, "docs", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, _ := fs.ReadFile(docsFS, p)
		for _, m := range docLink.FindAllStringSubmatch(string(b), -1) {
			if !strings.HasPrefix(m[1], "/docs") {
				paths[m[1]] = true
			}
		}
		return nil
	})
	return paths
}

// VulnFindingsForTest is how many of the findings a scan would keep.
func VulnFindingsForTest(list []store.DeviceVuln) (n int, first string) {
	var f vulnFindings
	for _, v := range list {
		f.add(v)
	}
	return len(f.list), f.list[0].Version
}

// DecodeFirewallForTest decodes a heartbeat: the number of firewall
// profiles kept and the length of the longest name.
func DecodeFirewallForTest(heartbeat []byte) (n, longest int, err error) {
	m, err := decodeAgentMessage(proto.Envelope{Type: proto.TypeHeartbeat, Data: heartbeat})
	if err != nil {
		return 0, 0, err
	}
	for _, f := range m.Heartbeat.Metrics.Security.Firewall {
		n, longest = n+1, max(longest, len(f.Profile))
	}
	return n, longest, nil
}

// SetLatestForTest sets the result of the last release check (tests).
func (s *Server) SetLatestForTest(version string) {
	s.upd.mu.Lock()
	defer s.upd.mu.Unlock()
	s.upd.latest = &update.Manifest{Product: update.ManifestProduct, Version: version}
}

// RDConsentForTest exposes the remote desktop consent decision (tests).
func (s *Server) RDConsentForTest(ctx context.Context, d *store.Device) (bool, error) {
	return s.rdConsent(ctx, d)
}

// StartUpdateCheckForTest runs the start of the update loop once: restore
// the stored check or check now; it returns the wait until the next check.
func (s *Server) StartUpdateCheckForTest(ctx context.Context) time.Duration {
	return s.startUpdateCheck(ctx)
}

// LatestForTest is the version of the last release check ("" for none).
func (s *Server) LatestForTest() string {
	s.upd.mu.Lock()
	defer s.upd.mu.Unlock()
	if s.upd.latest == nil {
		return ""
	}
	return s.upd.latest.Version
}

// AutoInstallForTest runs the hourly automatic-install step once.
func (s *Server) AutoInstallForTest(ctx context.Context) bool { return s.autoInstall(ctx) }

// AccessStillForTest runs the check of an open terminal or remote desktop
// (needWrite: the connection needs a technician or administrator).
func (s *Server) AccessStillForTest(ctx context.Context, hash string, deviceID int64, needWrite bool) bool {
	return s.accessStill(ctx, hash, deviceID, func(u *store.User) bool { return !needWrite || u.CanWrite() })
}

// EnrollFailForTest counts a failed enrollment from ip (agent port).
func (s *Server) EnrollFailForTest(ctx context.Context, ip string) {
	s.guard.failIn(ctx, scopeAgent, ip, "", "enrollment token")
}

// EnrollBlockedForTest reports an agent-port block of ip.
func (s *Server) EnrollBlockedForTest(ctx context.Context, ip string) bool {
	return !s.guard.blockedIn(ctx, scopeAgent, ip).IsZero()
}

// GuardSizeForTest is the number of address and username counters.
func (s *Server) GuardSizeForTest() (ips, users int) {
	s.guard.mu.Lock()
	defer s.guard.mu.Unlock()
	return len(s.guard.ips), len(s.guard.users)
}

// BackupPassphraseSet reports whether the console backup has a passphrase (tests).
func (s *Server) BackupPassphraseSet(ctx context.Context) bool {
	return s.backupSettings(ctx).Passphrase != ""
}

// AgentIsolationForTest records an isolation state as an agent reports it.
func (s *Server) AgentIsolationForTest(ctx context.Context, d *store.Device, iso *proto.Isolation) error {
	return s.agentIsolation(ctx, d, iso)
}

// SetLDAPForTest replaces the directory: check tells whether a password
// is right for a username (tests). The account is in no group.
func (s *Server) SetLDAPForTest(check func(username, password string) bool) {
	s.ldapAuth = func(_ LDAPSettings, _, username, password string) (*ldapAccount, error) {
		if !check(username, password) {
			return nil, errLDAPCredentials
		}
		return &ldapAccount{DN: "cn=" + username, Username: username}, nil
	}
}

// MarkStartedForTest records the start of the background work now (the
// offline alerts wait offlineStartGrace).
func (s *Server) MarkStartedForTest() {
	s.alerts.Lock()
	s.started = s.now()
	s.alerts.Unlock()
}

// NotifyChannelsForTest sends opened alerts to the channels; the posts of
// one channel follow each other without a pause.
func (s *Server) NotifyChannelsForTest(ctx context.Context, opened []store.Alert) {
	channelBatchPause = 0
	s.notifyChannels(ctx, opened, nil, nil)
}

// SetAlertMailForTest replaces the sending of alert emails.
func (s *Server) SetAlertMailForTest(fn func(ctx context.Context, e EmailSettings, to []string, subject, body string) error) {
	s.alertMail = fn
}

// AlertMailRetryBusyForTest reports whether an email is being sent again.
func (s *Server) AlertMailRetryBusyForTest() bool {
	s.mailRetry.Lock()
	defer s.mailRetry.Unlock()
	return s.mailRetry.busy
}

// CallKindForTest sends a command without arguments with a time limit.
func (s *Server) CallKindForTest(ctx context.Context, deviceID int64, kind string, timeout time.Duration) error {
	return s.call(ctx, deviceID, "test", kind, nil, nil, timeout)
}

// DropAgentForTest ends the channel of a device as a lost network would.
func (s *Server) DropAgentForTest(deviceID int64) {
	if c := s.hub.get(deviceID); c != nil {
		c.cancel()
		_ = c.ws.CloseNow()
	}
}

// ErrInterruptedForTest: a command that outlives the channel was lost with it.
var ErrInterruptedForTest = errInterrupted

// SetAlertMailTimeoutForTest shortens the time of one alert email.
func SetAlertMailTimeoutForTest(d time.Duration) { alertMailTimeout = d }

// CallArgsForTest sends a command with arguments and a time limit.
func (s *Server) CallArgsForTest(ctx context.Context, deviceID int64, kind string, args any, timeout time.Duration) error {
	return s.call(ctx, deviceID, "test", kind, args, nil, timeout)
}

// TaskCtxForTest is the context of a task and its Stop from the console.
func TaskCtxForTest() (context.Context, func()) {
	ctx, cancel := context.WithCancelCause(context.Background())
	return ctx, func() { cancel(errTaskCancelled) }
}

// PendingStopsForTest is how many stops wait for a device to come back.
func (s *Server) PendingStopsForTest(deviceID int64) int {
	cs := s.hub.callsOf(deviceID)
	cs.mu.Lock()
	defer cs.mu.Unlock()
	return len(cs.stops)
}

// SetAPIVulnMaxForTest changes how many findings one API answer carries;
// the returned function puts it back.
func SetAPIVulnMaxForTest(n int) func() {
	old := apiVulnMax
	apiVulnMax = n
	return func() { apiVulnMax = old }
}

// ChecksAtOnceForTest starts the first runs of script checks without
// spreading them.
func (s *Server) ChecksAtOnceForTest() { s.checksAtOnce = true }

// RunTaskForTest runs a claimed task to its end.
func (s *Server) RunTaskForTest(t *store.DeviceTask) { s.runTask(t) }

// HoldAlertChecksForTest keeps alert checks (also those started in the
// background) waiting until release is called.
func (s *Server) HoldAlertChecksForTest() (release func()) {
	s.alerts.Lock()
	return s.alerts.Unlock
}

// SetLDAPDownForTest makes the directory refuse its service account.
func (s *Server) SetLDAPDownForTest() {
	s.ldapAuth = func(LDAPSettings, string, string, string) (*ldapAccount, error) {
		return nil, &ldapServiceError{errors.New("secret detail of the directory: data 532")}
	}
}

// SetLanRecheck shortens the check of open passages.
func SetLanRecheck(d time.Duration) { lanRecheck = d }

// ClearGuardForTest forgets all failures and blocks.
func (s *Server) ClearGuardForTest() {
	s.guard.mu.Lock()
	clear(s.guard.ips)
	clear(s.guard.users)
	clear(s.guard.steps)
	clear(s.guard.codes)
	s.guard.mu.Unlock()
	bs, _ := s.store.Blocks(context.Background())
	for _, b := range bs {
		_, _ = s.store.Unblock(context.Background(), b.IP)
	}
}

// ClearUserThrottleForTest lets the 15 minutes of the username pass.
func (s *Server) ClearUserThrottleForTest(username string) {
	s.guard.mu.Lock()
	defer s.guard.mu.Unlock()
	delete(s.guard.users, username)
}

// WrongCodesForTest is how many wrong codes are counted for a user.
func (s *Server) WrongCodesForTest(username string) int {
	s.guard.mu.Lock()
	defer s.guard.mu.Unlock()
	return len(s.guard.codes[username])
}

// AutoUpdateForTest is the automatic update check of a device that connects.
func (s *Server) AutoUpdateForTest(d *store.Device) {
	was := settleAfter
	settleAfter = 0
	defer func() { settleAfter = was }()
	s.autoUpdate(d, d.AgentVersion)
}

// NoteTryForTest handles what a hello says about the last update.
func (s *Server) NoteTryForTest(id int64, h *proto.Hello) { s.noteTry(context.Background(), id, h) }

// PackageSumForTest is the hash of the package offered to a device.
func (s *Server) PackageSumForTest(d *store.Device) string { return s.packages().For(d).SHA256 }

// TriedAlreadyForTest: the package is not offered by itself after this try.
func (s *Server) TriedAlreadyForTest(d *store.Device, t *store.UpdateTry) bool {
	return s.packages().triedAlready(d, t, s.now())
}

// SetAccessRecheckForTest shortens how often open transfers and streams
// check their user, until the returned function is called.
func SetAccessRecheckForTest(d time.Duration) func() {
	old := accessRecheck
	accessRecheck = d
	return func() { accessRecheck = old }
}

// RingPicksForTest is how many updates of a report a policy with an update
// ring would install now.
func (s *Server) RingPicksForTest(ctx context.Context, deviceID int64, r *proto.PatchReport, delayDays int) int {
	p := PatchPolicy{DelayDays: delayDays}
	return len(p.pick(r, s.windowsUpdatesSeen(ctx, deviceID, r), s.now()))
}

// ForgetRestoredForTest lets the server read again whether it was restored,
// as at its start.
func ForgetRestoredForTest(s *Server) {
	s.restored.mu.Lock()
	s.restored.loaded = false
	s.restored.mu.Unlock()
}
