package agent

import (
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

// Status is what the service publishes for the tray icon. It holds no
// secrets; the file is readable by all users of the machine.
type Status struct {
	Version     string    `json:"version"`
	Server      string    `json:"server"` // host only
	Customer    string    `json:"customer"`
	Site        string    `json:"site"`
	Connected   bool      `json:"connected"`
	Since       time.Time `json:"since"`
	LastContact time.Time `json:"last_contact"`
	Updated     time.Time `json:"updated"`
	// LastError is why the last connection attempt failed (short; empty
	// while connected).
	LastError string `json:"last_error,omitempty"`
	// For the agent window.
	Hostname string         `json:"hostname"`
	OS       string         `json:"os"`
	DeviceID int64          `json:"device_id"`
	BootTime time.Time      `json:"boot_time,omitzero"`
	Updates  *UpdateSummary `json:"updates,omitempty"`
	// A restart the administrator asks for (the tray icon asks the user).
	Restart *proto.RestartNotice `json:"restart,omitempty"`
}

// UpdateSummary is the Windows Update / package state for the window.
type UpdateSummary struct {
	ScannedAt      time.Time `json:"scanned_at,omitzero"`
	Missing        int       `json:"missing"`
	Security       int       `json:"security"`
	RebootRequired bool      `json:"reboot_required"`
	State          string    `json:"state"`
}

const statusFile = "agent-status.json"

// StatusPath is where the service writes its status: a folder all users can
// read (ProgramData\RMMZit) when running as the service, else the data
// directory (test runs).
func StatusPath(dir string) string {
	if p := publicStatusDir(); p != "" {
		return filepath.Join(p, statusFile)
	}
	return filepath.Join(dir, statusFile)
}

var statusMu sync.Mutex

// publishStatus updates the status file (best effort).
func (a *Agent) publishStatus(connected bool) {
	statusMu.Lock()
	defer statusMu.Unlock()
	now := time.Now().UTC()
	if connected != a.status.Connected || a.status.Since.IsZero() {
		a.status.Since = now
	}
	a.status.Connected = connected
	if connected {
		a.status.LastContact = now
		a.status.LastError = ""
	}
	a.status.Version = Version
	if u, err := url.Parse(a.Cfg.ServerURL); err == nil {
		a.status.Server = u.Hostname()
	}
	a.status.Customer, a.status.Site, a.status.Updated = a.Cfg.Customer, a.Cfg.Site, now
	a.status.DeviceID = a.Cfg.DeviceID
	if a.Info != nil {
		si := a.Info()
		a.status.OS, a.status.BootTime = si.OS, si.BootTime
	}
	a.status.Hostname, _ = os.Hostname()
	if a.patch != nil {
		a.patch.mu.Lock()
		r := a.patch.report
		a.patch.mu.Unlock()
		u := &UpdateSummary{ScannedAt: r.ScannedAt, Missing: len(r.Updates), RebootRequired: r.RebootRequired, State: r.State}
		for i := range r.Updates {
			if r.Updates[i].Security() {
				u.Security++
			}
		}
		a.status.Updates = u
	}
	b, _ := json.MarshalIndent(a.status, "", "  ")
	p := StatusPath(a.Dir)
	tmp := p + ".tmp"
	_ = os.Remove(tmp)
	// Only a new file: never through something that has this name.
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644) // #nosec G302 G304 -- public status, no secrets; fixed name
	if err != nil {
		return
	}
	_, err = f.Write(b)
	if cerr := f.Close(); err == nil && cerr == nil {
		_ = os.Rename(tmp, p)
	}
}

// ReadStatus reads the status file (tray icon).
func ReadStatus(path string) (Status, error) {
	var s Status
	b, err := os.ReadFile(path) // #nosec G304 -- fixed status file
	if err != nil {
		return s, err
	}
	return s, json.Unmarshal(b, &s)
}

// publishOffline publishes that the agent runs but is not connected, with
// why the last attempt failed. It is called after every failed attempt and
// every StatusEvery while waiting for the next, so the tray icon does not
// take a running agent for a stopped one (it looks at Updated).
func (a *Agent) publishOffline(err error) {
	msg := "" // no reason: an old one would mislead
	if err != nil {
		msg = err.Error()
		if r := []rune(msg); len(r) > 200 {
			msg = string(r[:200]) + "…"
		}
	}
	statusMu.Lock()
	a.status.LastError = msg
	statusMu.Unlock()
	a.publishStatus(false)
}

// StatusEvery is how often the status is refreshed while the agent waits
// to connect again (a variable for tests; the tray takes a status older
// than 3 minutes for a stopped agent).
var StatusEvery = time.Minute
