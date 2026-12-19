package web_test

import (
	"context"
	"net/http"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// Offline time 0 in a policy switches the offline alert off (#36): an open
// one closes, the device's other alerts stay as they are while it is offline.
func TestOfflineAlertSwitchedOff(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	d := e.device(t, "PC-AWAY", "Microsoft Windows 11 Pro")
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET connected=false, last_seen_at=$2 WHERE id=$1`, d.ID, e.clock().Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	rules := func(offline string) []string {
		return []string{"name", "Alerts", "alerts_set", "1", "cpu_percent", "90", "cpu_minutes", "15", "mem_percent", "90", "mem_minutes", "15",
			"disk_percent", "90", "disk_min_free_gb", "5", "offline_minutes", offline, "reboot_days", "7"}
	}
	pid := customerPolicy(t, admin, d.CustomerID, rules("15")...)
	// An alert from before the device went offline (its data is old now).
	if _, _, err := e.st.SyncAlerts(ctx, []store.Condition{{DeviceID: d.ID, Kind: "cpu", Severity: "warning", Message: "busy"}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	open := func() string {
		list, err := e.st.Alerts(ctx, &store.User{Role: store.RoleAdmin}, store.AlertFilter{Open: true})
		if err != nil {
			t.Fatal(err)
		}
		var k []string
		for _, a := range list {
			k = append(k, a.Kind)
		}
		sort.Strings(k)
		return strings.Join(k, ",")
	}
	e.srv.CheckAlerts(ctx)
	if got := open(); got != "cpu,offline" {
		t.Fatalf("open alerts with offline 15: %q", got)
	}
	for _, bad := range []string{"1", "2", "10081"} {
		if r := admin.post("/policies/"+pid, rules(bad)...); r.code != http.StatusBadRequest || !strings.Contains(r.body, "0 (off) or 3–10080 minutes") {
			t.Fatalf("offline %s: %d", bad, r.code)
		}
	}
	if r := admin.post("/policies/"+pid, rules("0")...); r.code != http.StatusSeeOther {
		t.Fatalf("offline 0: %d", r.code)
	}
	if b := admin.get("/policies/" + pid).body; !strings.Contains(b, `name="offline_minutes" value="0"`) {
		t.Fatal("offline 0 not kept in the form")
	}
	e.srv.CheckAlerts(ctx)
	if got := open(); got != "cpu" {
		t.Fatalf("open alerts with offline 0: %q", got)
	}
	e.srv.CheckAlerts(ctx)
	if got := open(); got != "cpu" {
		t.Fatalf("open alerts with offline 0, second check: %q", got)
	}
	// Back to 15: the offline alert opens again.
	if r := admin.post("/policies/"+pid, rules("15")...); r.code != http.StatusSeeOther {
		t.Fatalf("offline 15: %d", r.code)
	}
	e.srv.CheckAlerts(ctx)
	if got := open(); got != "cpu,offline" {
		t.Fatalf("open alerts with offline 15 again: %q", got)
	}
}
