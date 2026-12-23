package web

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/mail"
	"slices"
	"strings"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

const settingMonitoring = "monitoring"

// MonitoringSettings are the alert rules (one policy for all devices).
type MonitoringSettings struct {
	CPUPercent     int      `json:"cpu_percent"`
	CPUMinutes     int      `json:"cpu_minutes"`
	MemPercent     int      `json:"mem_percent"`
	MemMinutes     int      `json:"mem_minutes"`
	DiskPercent    int      `json:"disk_percent"`
	DiskMinFreeGB  int      `json:"disk_min_free_gb"`
	OfflineMinutes int      `json:"offline_minutes"`
	RebootDays     int      `json:"reboot_days"`
	DefenderOff    bool     `json:"defender_off"`
	FirewallOff    bool     `json:"firewall_off"`
	WatchServices  []string `json:"watch_services"`
	AnyService     bool     `json:"any_service,omitempty"`     // alert on every automatic service that is not running
	IgnoreServices []string `json:"ignore_services,omitempty"` // ... except these (a * at the end stands for the rest)
	DiskHealthOff  bool     `json:"disk_health_off,omitempty"`
	VulnAlerts     bool     `json:"vuln_alerts,omitempty"`
	DiskFullDays   int      `json:"disk_full_days,omitempty"` // alert when a disk will be full within this many days (0 = off)
	ScriptFailed   bool     `json:"script_failed,omitempty"`
	ScriptRuns     int      `json:"script_runs,omitempty"` // failed runs in a row before the alert (0 = 1)
	ScriptExpired  bool     `json:"script_expired,omitempty"`
	EmailOnOpen    bool     `json:"email_on_open"`
	EmailOnResolve bool     `json:"email_on_resolve"`
	Recipients     []string `json:"recipients"`
}

func defaultMonitoring() MonitoringSettings {
	return MonitoringSettings{CPUPercent: 90, CPUMinutes: 15, MemPercent: 90, MemMinutes: 15, DiskPercent: 90, DiskMinFreeGB: 5,
		OfflineMinutes: 15, RebootDays: 7, DefenderOff: true, FirewallOff: true, DiskFullDays: 14}
}

// Validate checks the ranges.
func (m *MonitoringSettings) Validate() error {
	switch {
	case m.CPUPercent < 50 || m.CPUPercent > 100 || m.MemPercent < 50 || m.MemPercent > 100:
		return errors.New("CPU and memory thresholds must be 50–100 %")
	case m.CPUMinutes < 2 || m.CPUMinutes > 240 || m.MemMinutes < 2 || m.MemMinutes > 240:
		return errors.New("the load period must be 2–240 minutes")
	case m.DiskPercent < 50 || m.DiskPercent > 100 || m.DiskMinFreeGB < 0 || m.DiskMinFreeGB > 10000:
		return errors.New("disk thresholds are out of range")
	case m.OfflineMinutes != 0 && (m.OfflineMinutes < 3 || m.OfflineMinutes > 10080):
		return errors.New("the offline time must be 0 (off) or 3–10080 minutes")
	case m.DiskFullDays < 0 || m.DiskFullDays > 365:
		return errors.New("the disk-full forecast must be 0–365 days")
	case m.ScriptRuns < 0 || m.ScriptRuns > 20:
		return errors.New("the failed runs in a row must be 1–20")
	case m.RebootDays < 0 || m.RebootDays > 365:
		return errors.New("the restart days must be 0–365")
	case len(m.IgnoreServices) > 200:
		return errors.New("at most 200 services can be left out")
	case len(m.WatchServices) > 100 || len(m.Recipients) > 50:
		return errors.New("too many services or recipients")
	}
	for _, l := range [][]string{m.WatchServices, m.IgnoreServices} {
		for _, n := range l {
			if len(n) > 256 {
				return errors.New("a service name is too long (one service per line)")
			}
		}
	}
	for _, r := range m.Recipients {
		if _, err := mail.ParseAddress(r); err != nil {
			return fmt.Errorf("%q is not an email address", r)
		}
	}
	return nil
}

// Monitoring loads the rules.
func (s *Server) Monitoring(ctx context.Context) MonitoringSettings {
	m := defaultMonitoring()
	if err := s.store.GetSetting(ctx, settingMonitoring, &m); err != nil || m.Validate() != nil {
		return defaultMonitoring()
	}
	return m
}

// Alert kinds.
const (
	AlertOffline  = "offline"
	AlertCPU      = "cpu"
	AlertMemory   = "memory"
	AlertDisk     = "disk"
	AlertReboot   = "reboot"
	AlertDefender = "defender"
	AlertFirewall = "firewall"
	AlertService  = "service"
)

// alertTitles name the kinds (translated in the console).
var alertTitles = map[string]string{
	AlertOffline: "Device offline", AlertCPU: "High CPU load", AlertMemory: "High memory use", AlertDisk: "Low disk space",
	AlertReboot: "Restart pending", AlertDefender: "Microsoft Defender off", AlertFirewall: "Firewall off", AlertService: "Service stopped",
}

func gb(b uint64) string { return fmt.Sprintf("%.1f GB", float64(b)/(1<<30)) }

// anyServiceAfter is how long an automatic service must be stopped before
// the rule for every service alerts: services that start late or are being
// restarted do not count.
const anyServiceAfter = 9 * time.Minute // the agent looks every 5 minutes: seen stopped three times

// defaultIgnoreServices are automatic services that stop by themselves when
// they have nothing to do.
var defaultIgnoreServices = []string{"GoogleUpdater*", "gupdate*", "edgeupdate*", "MapsBroker", "sppsvc", "RemoteRegistry", "WbioSrvc", "clr_optimization*", "CDPSvc", "DoSvc", "BITS", "wuauserv", "TrustedInstaller", "ShellHWDetection"}

// serviceIgnored reports whether a service is left out of the rule for
// every service; a * at the end of an entry stands for the rest of the name.
func serviceIgnored(list []string, name string) bool {
	name = strings.ToLower(name)
	for _, x := range list {
		x = strings.ToLower(strings.TrimSpace(x))
		if p, ok := strings.CutSuffix(x, "*"); ok && p != "" && strings.HasPrefix(name, p) || x == name {
			return true
		}
	}
	return false
}

// evaluate applies the rules to the devices. Offline devices keep their
// other open alerts (the data is old, not good news); keep lists them.
func evaluate(m MonitoringSettings, states []store.MonitorState, now time.Time) (conds []store.Condition, keep map[int64]bool) {
	keep = map[int64]bool{}
	watch := map[string]bool{}
	for _, w := range m.WatchServices {
		watch[strings.ToLower(strings.TrimSpace(w))] = true
	}
	for _, d := range states {
		add := func(kind, key, sev, msg string) {
			conds = append(conds, store.Condition{DeviceID: d.ID, Kind: kind, Key: key, Severity: sev, Message: msg})
		}
		if d.LastSeen == nil {
			continue // never connected
		}
		// An isolated computer: open until it is released (also while offline).
		if d.Isolated {
			msg := "isolated from the network"
			if d.IsolatedAt != nil {
				msg += " since " + d.IsolatedAt.UTC().Format("2006-01-02 15:04 UTC")
			}
			if d.IsolationError != "" {
				msg += "; " + d.IsolationError
			}
			add(AlertIsolated, "", "critical", msg)
		}
		if !d.Connected || now.Sub(*d.LastSeen) > 3*time.Minute {
			// 0 = no offline alerts; the device still counts as offline below.
			if m.OfflineMinutes > 0 && now.Sub(*d.LastSeen) >= time.Duration(m.OfflineMinutes)*time.Minute {
				add(AlertOffline, "", "critical", "last seen "+d.LastSeen.UTC().Format("2006-01-02 15:04 UTC"))
			}
			keep[d.ID] = true
			continue
		}
		// Sustained load needs most of the window covered by samples.
		if d.Samples >= m.CPUMinutes*2/3 && d.AvgCPU >= float64(m.CPUPercent) {
			add(AlertCPU, "", "warning", fmt.Sprintf("%.0f %% average over %d min", d.AvgCPU, m.CPUMinutes))
		}
		if d.Samples >= m.MemMinutes*2/3 && d.AvgMem >= float64(m.MemPercent) {
			add(AlertMemory, "", "warning", fmt.Sprintf("%.0f %% average over %d min", d.AvgMem, m.MemMinutes))
		}
		if d.Metrics != nil {
			for _, dk := range d.Metrics.Disks {
				if dk.Size == 0 {
					continue
				}
				used := float64(dk.Size-dk.Free) / float64(dk.Size) * 100
				// The GB limit is for larger disks; small ones go by the percentage.
				minFree := uint64(m.DiskMinFreeGB) << 30 // #nosec G115 -- bounded by Validate
				lowFree := minFree > 0 && dk.Size > 2*minFree && dk.Free < minFree
				if used >= float64(m.DiskPercent) || lowFree {
					sev := "warning"
					if dk.Free < 1<<30 || used >= 98 {
						sev = "critical"
					}
					add(AlertDisk, dk.Drive, sev, fmt.Sprintf("%s free of %s (%.0f %% used)", gb(dk.Free), gb(dk.Size), used))
				}
			}
		}
		if sec := d.Security; sec != nil {
			if sec.PendingReboot && d.BootTime != nil && now.Sub(*d.BootTime) >= time.Duration(m.RebootDays)*24*time.Hour {
				add(AlertReboot, "", "warning", fmt.Sprintf("up for %d days", int(now.Sub(*d.BootTime).Hours()/24)))
			}
			if m.DefenderOff && sec.DefenderPresent && (!sec.DefenderAV || !sec.DefenderRealTime) {
				add(AlertDefender, "", "critical", "antivirus or real-time protection is off")
			}
			if m.FirewallOff {
				for _, f := range sec.Firewall {
					if !f.Enabled {
						add(AlertFirewall, f.Profile, "warning", f.Profile+" profile is off")
					}
				}
			}
		}
		named := map[string]bool{} // alerted already
		for _, svc := range d.StoppedAuto {
			if watch[strings.ToLower(svc)] {
				named[strings.ToLower(svc)] = true
				add(AlertService, svc, "critical", svc+" is not running")
			}
		}
		if m.AnyService {
			for _, svc := range slices.Sorted(maps.Keys(d.StoppedServices)) {
				since := d.StoppedServices[svc]
				// Counted to the last look of the agent, not to now: without a
				// new look nothing is known about the time since.
				if named[strings.ToLower(svc)] || serviceIgnored(m.IgnoreServices, svc) || d.StoppedAt == nil || d.StoppedAt.Sub(since) < anyServiceAfter {
					continue
				}
				add(AlertService, svc, "warning", svc+" is not running since "+since.UTC().Format("2006-01-02 15:04 UTC"))
			}
		}
	}
	return conds, keep
}
