package store_test

import (
	"bytes"
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/testdb"
)

// Migration 032 on a 0.25 database: the findings there keep their data,
// count as first seen at the upgrade, and the next scan keeps that.
func TestVulnAPIMigration(t *testing.T) {
	ctx := context.Background()
	url := testdb.URL(t)
	s, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cid, err := s.CreateCustomer(ctx, "Lab", "")
	if err != nil {
		t.Fatal(err)
	}
	site, err := s.CreateSite(ctx, cid, "HQ", "", "")
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.CreateEnrollToken(ctx, site, "test", "admin", time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.EnrollDevice(ctx, tok, bytes.Repeat([]byte{7}, 32), "pc-1", "", "Microsoft Windows 11 Pro", "0.25.0", "127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	db, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	// Back to the table of 0.25, with a finding in it.
	if _, err := db.Exec(ctx, `DROP INDEX device_vulns_last_changed;
		ALTER TABLE device_vulns DROP COLUMN vector, DROP COLUMN kev, DROP COLUMN kev_due, DROP COLUMN first_seen, DROP COLUMN last_changed`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `INSERT INTO device_vulns(device_id, vuln_id, product, version, severity, score, summary, source, fix)
		VALUES($1, 'CVE-2099-0001', 'Google Chrome', '120.0.1', 'critical', 9.8, 'old', 'nvd', '')`, d.ID); err != nil {
		t.Fatal(err)
	}
	sqlText, err := os.ReadFile("migrations/032_vuln_api.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, string(sqlText)); err != nil {
		t.Fatal(err)
	}
	list, err := s.DeviceVulns(ctx, d.ID)
	if err != nil || len(list) != 1 {
		t.Fatalf("%v %+v", err, list)
	}
	v := list[0]
	if v.ID != "CVE-2099-0001" || v.Score < 9.79 || v.Vector != "" || v.KEV || v.KEVDue != "" || v.FirstSeen.IsZero() || !v.LastChanged.Equal(v.FirstSeen) {
		t.Fatalf("migrated finding: %+v", v)
	}
	upgraded := v.FirstSeen

	// The next scan finds it again: first_seen stays, the new vector is a change.
	s.SetClock(func() time.Time { return upgraded.Add(6 * time.Hour) })
	if err := s.ReplaceDeviceVulns(ctx, d.ID, []store.DeviceVuln{{ID: "CVE-2099-0001", Product: "Google Chrome", Version: "120.0.1", Severity: "critical",
		Score: 9.8, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Summary: "old", Source: "nvd"}}); err != nil {
		t.Fatal(err)
	}
	list, _ = s.DeviceVulns(ctx, d.ID)
	if len(list) != 1 || !list[0].FirstSeen.Equal(upgraded) || !list[0].LastChanged.Equal(upgraded.Add(6*time.Hour)) || list[0].Vector == "" {
		t.Fatalf("after a scan: %+v", list)
	}
	// A scan without findings drops them.
	if err := s.ReplaceDeviceVulns(ctx, d.ID, nil); err != nil {
		t.Fatal(err)
	}
	if list, _ = s.DeviceVulns(ctx, d.ID); len(list) != 0 {
		t.Fatalf("not dropped: %+v", list)
	}
}
