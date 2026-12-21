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
	if _, err := db.Exec(ctx, `DROP INDEX device_vulns_changed_order;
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
		Score: 9.8, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Summary: "old", Source: "nvd"}}, true); err != nil {
		t.Fatal(err)
	}
	list, _ = s.DeviceVulns(ctx, d.ID)
	if len(list) != 1 || !list[0].FirstSeen.Equal(upgraded) || !list[0].LastChanged.Equal(upgraded.Add(6*time.Hour)) || list[0].Vector == "" {
		t.Fatalf("after a scan: %+v", list)
	}
	xmin := func() string {
		t.Helper()
		var x string
		if err := db.QueryRow(ctx, `SELECT xmin::text FROM device_vulns WHERE device_id=$1 AND vuln_id='CVE-2099-0001'`, d.ID).Scan(&x); err != nil {
			t.Fatal(err)
		}
		return x
	}
	chrome := func(summary string, score float64, kev bool, due string) store.DeviceVuln {
		return store.DeviceVuln{ID: "CVE-2099-0001", Product: "Google Chrome", Version: "120.0.1", Severity: "critical",
			Score: score, Vector: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", Summary: summary, Source: "nvd", KEV: kev, KEVDue: due}
	}
	replace := func(v store.DeviceVuln, kevKnown bool) store.DeviceVuln {
		t.Helper()
		if err := s.ReplaceDeviceVulns(ctx, d.ID, []store.DeviceVuln{v}, kevKnown); err != nil {
			t.Fatal(err)
		}
		list, _ := s.DeviceVulns(ctx, d.ID)
		if len(list) != 1 {
			t.Fatalf("%+v", list)
		}
		return list[0]
	}
	// The same finding again: the row is not written at all.
	before := xmin()
	s.SetClock(func() time.Time { return upgraded.Add(12 * time.Hour) })
	replace(chrome("old", 9.8, false, ""), true)
	if xmin() != before {
		t.Fatal("an unchanged finding was rewritten")
	}
	// Only the summary changed: written, but last_changed stays.
	if v := replace(chrome("new text", 9.8, false, ""), true); v.Summary != "new text" || !v.LastChanged.Equal(upgraded.Add(6*time.Hour)) || xmin() == before {
		t.Fatalf("summary change: %+v", v)
	}
	// A KEV list marks it; a scan without a list keeps the mark (and
	// last_changed); a real list without it clears it.
	s.SetClock(func() time.Time { return upgraded.Add(18 * time.Hour) })
	if v := replace(chrome("new text", 9.8, true, "2099-02-01"), true); !v.KEV || v.KEVDue != "2099-02-01" || !v.LastChanged.Equal(upgraded.Add(18*time.Hour)) {
		t.Fatalf("marked: %+v", v)
	}
	s.SetClock(func() time.Time { return upgraded.Add(24 * time.Hour) })
	if v := replace(chrome("new text", 9.8, false, ""), false); !v.KEV || v.KEVDue != "2099-02-01" || !v.LastChanged.Equal(upgraded.Add(18*time.Hour)) {
		t.Fatalf("mark lost without a list: %+v", v)
	}
	if v := replace(chrome("new text", 9.8, false, ""), true); v.KEV || v.KEVDue != "" || !v.LastChanged.Equal(upgraded.Add(24*time.Hour)) {
		t.Fatalf("mark not cleared by a list: %+v", v)
	}
	// No score: no vector either.
	if v := replace(chrome("new text", 0, false, ""), true); v.Vector != "" {
		t.Fatalf("vector without a score: %+v", v)
	}
	// A scan without findings drops them.
	if err := s.ReplaceDeviceVulns(ctx, d.ID, nil, true); err != nil {
		t.Fatal(err)
	}
	if list, _ = s.DeviceVulns(ctx, d.ID); len(list) != 0 {
		t.Fatalf("not dropped: %+v", list)
	}
}
