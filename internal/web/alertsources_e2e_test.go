package web_test

import (
	"context"
	"sort"
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/store"
)

// A source of alerts that cannot be read (a failed query) keeps its open
// alerts as they are; a source that reads well resolves them as before (L1).
func TestAlertSourceFailureKeepsAlerts(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	d := e.device(t, "PC-SRC", "Microsoft Windows 11 Pro")
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET connected=true, last_seen_at=$2 WHERE id=$1`, d.ID, e.clock()); err != nil {
		t.Fatal(err)
	}
	// A check the policy save starts in the background waits until the sources
	// are broken and the alerts exist: read before, it would resolve them.
	release := e.srv.HoldAlertChecksForTest()
	// The blocked-program source reads only devices with blocked programs.
	customerPolicy(t, admin, d.CustomerID, "name", "Blocked", "software_set", "1", "blk_match", "torrent", "blk_action", "alert")
	exec := func(sql string) {
		t.Helper()
		if _, err := e.st.Pool().Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	broken := map[string]string{"net_check_state": "x_net", "device_disk_health": "x_disk", "script_streaks": "x_streaks",
		"monitor_state": "x_monitor", "device_vulns": "x_vulns"}
	for from, to := range broken {
		exec(`ALTER TABLE ` + from + ` RENAME TO ` + to)
	}
	exec(`ALTER TABLE devices RENAME COLUMN inventory TO x_inventory`)
	kinds := []string{"netcheck", "certificate", "diskhealth", "raid", "blocked", "vulnerability", "script", "event", "process"}
	var conds []store.Condition
	for _, k := range kinds {
		conds = append(conds, store.Condition{DeviceID: d.ID, Kind: k, Key: "x", Severity: "warning", Message: "old"})
	}
	opened, _, err := e.st.SyncAlerts(ctx, conds, nil, nil, nil)
	if err != nil || len(opened) != len(kinds) {
		t.Fatalf("seed: %d %v", len(opened), err)
	}
	ids := map[string]int64{}
	for _, a := range opened {
		ids[a.Kind] = a.ID
	}
	open := func() string {
		list, err := e.st.Alerts(ctx, &store.User{Role: store.RoleAdmin}, store.AlertFilter{Open: true})
		if err != nil {
			t.Fatal(err)
		}
		var k []string
		for _, a := range list {
			if a.ID != ids[a.Kind] {
				t.Fatalf("%s alert reopened as a new row", a.Kind)
			}
			k = append(k, a.Kind)
		}
		sort.Strings(k)
		return strings.Join(k, ",")
	}
	release()
	// Every source fails: nothing is resolved.
	e.srv.CheckAlerts(ctx)
	all := append([]string(nil), kinds...)
	sort.Strings(all)
	if got := open(); got != strings.Join(all, ",") {
		t.Fatalf("open alerts with failed sources: %q", got)
	}
	// All but the vulnerabilities read again: the others resolve.
	for from, to := range broken {
		if from != "device_vulns" {
			exec(`ALTER TABLE ` + to + ` RENAME TO ` + from)
		}
	}
	exec(`ALTER TABLE devices RENAME COLUMN x_inventory TO inventory`)
	e.srv.CheckAlerts(ctx)
	if got := open(); got != "vulnerability" {
		t.Fatalf("open alerts with only the vulnerabilities failing: %q", got)
	}
	exec(`ALTER TABLE x_vulns RENAME TO device_vulns`)
	e.srv.CheckAlerts(ctx)
	if got := open(); got != "" {
		t.Fatalf("open alerts after all sources read: %q", got)
	}
}

// A source that fails ten alert checks in a row gets one audit entry, and
// one more when it reads again; no entry a minute.
func TestAlertSourceFailureAudited(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	e.device(t, "PC-AUD", "Microsoft Windows 11 Pro")
	count := func(action string) int {
		t.Helper()
		var n int
		if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action=$1 AND detail LIKE '%vulnerabilities%'`, action).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	exec := func(sql string) {
		t.Helper()
		if _, err := e.st.Pool().Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`ALTER TABLE device_vulns RENAME TO x_vulns`)
	for range 9 {
		e.srv.CheckAlerts(ctx)
	}
	if n := count("alert.source.failed"); n != 0 {
		t.Fatalf("audited after 9 failed checks: %d", n)
	}
	for range 6 {
		e.srv.CheckAlerts(ctx)
	}
	if n := count("alert.source.failed"); n != 1 {
		t.Fatalf("audit entries after 15 failed checks: %d", n)
	}
	exec(`ALTER TABLE x_vulns RENAME TO device_vulns`)
	e.srv.CheckAlerts(ctx)
	e.srv.CheckAlerts(ctx)
	if f, r := count("alert.source.failed"), count("alert.source.recovered"); f != 1 || r != 1 {
		t.Fatalf("after recovery: %d failed, %d recovered entries", f, r)
	}
	// A short failure is not audited.
	exec(`ALTER TABLE device_vulns RENAME TO x_vulns`)
	e.srv.CheckAlerts(ctx)
	exec(`ALTER TABLE x_vulns RENAME TO device_vulns`)
	e.srv.CheckAlerts(ctx)
	if f, r := count("alert.source.failed"), count("alert.source.recovered"); f != 1 || r != 1 {
		t.Fatalf("after a short failure: %d failed, %d recovered entries", f, r)
	}
}
