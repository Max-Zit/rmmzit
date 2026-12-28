package store_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/testdb"
)

// Migration 049: devices that moved to another customer before it get the
// time of that move from the audit log.
func TestMovedDevicesMigration(t *testing.T) {
	ctx := context.Background()
	s, err := store.Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	exec := func(sql string) {
		t.Helper()
		if _, err := s.Pool().Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`ALTER TABLE devices DROP COLUMN customer_since; ALTER TABLE api_tokens DROP COLUMN create_ad;
		INSERT INTO customers(id, name) VALUES(1, 'A');
		INSERT INTO sites(id, customer_id, name) VALUES(1, 1, 'S')`)
	at := time.Date(2026, 11, 5, 10, 0, 0, 0, time.UTC)
	for i, detail := range []string{ // devices 1, 2 …
		`moved "pc" from site "S" of "A" to site "T" of "B"`,
		`moved "pc" from site "S" of "A" to site "T" of "A"`,
		`moved "pc" from site "S \"of\" x" of "A \"1\"" to site "T" of "B" (device list)`,
		"",
	} {
		id := i + 1
		if _, err := s.Pool().Exec(ctx, `INSERT INTO devices(id, site_id, agent_id, hostname) VALUES($1, 1, gen_random_uuid(), 'pc')`, id); err != nil {
			t.Fatal(err)
		}
		if detail == "" {
			continue
		}
		for _, x := range []time.Time{at.Add(-time.Hour), at} {
			if _, err := s.Pool().Exec(ctx, `INSERT INTO audit_log(at, username, ip, action, target, detail, prev_hash, hash) VALUES($1, 'a', '', 'device.move', 'device:' || $2::int, $3, '', '')`, x, id, detail); err != nil {
				t.Fatal(err)
			}
		}
	}
	sqlText, err := os.ReadFile("migrations/049_moved_devices.sql")
	if err != nil {
		t.Fatal(err)
	}
	exec(string(sqlText))
	for id, moved := range []bool{true, false, true, false} {
		var since *time.Time
		if err := s.Pool().QueryRow(ctx, `SELECT customer_since FROM devices WHERE id=$1`, id+1).Scan(&since); err != nil {
			t.Fatal(err)
		}
		if (since != nil) != moved || moved && !since.Equal(at) {
			t.Errorf("device %d: %v", id+1, since)
		}
	}
}
