package store_test

import (
	"context"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// An update ring starts for a device when it saw the item first itself,
// or when a second device reported it: one agent reporting a version early
// does not shorten the ring of the others. Items nobody reports any more
// are purged.
func TestFirstSeenRings(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	now := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })
	// Devices 1 to 3 of one customer are old, 4 is new there, 5 is new at
	// another customer.
	if _, err := st.Pool().Exec(ctx, `INSERT INTO customers(id, name) VALUES(1, 'A'), (2, 'B')`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, `INSERT INTO sites(id, customer_id, name) VALUES(1, 1, 'x'), (2, 2, 'x')`); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Pool().Exec(ctx, `INSERT INTO devices(id, site_id, agent_id, hostname, enrolled_at)
		SELECT i, CASE WHEN i=5 THEN 2 ELSE 1 END, gen_random_uuid(), 'd'||i, $1::timestamptz + CASE WHEN i > 3 THEN interval '19 days' ELSE interval '-1 day' END FROM generate_series(1, 5) i`, now); err != nil {
		t.Fatal(err)
	}
	ff := []store.Seen{{ID: "Mozilla.Firefox", Version: "141.0"}, {ID: "Mozilla.Firefox", Version: "141.0"}} // twice: no error
	key := "Mozilla.Firefox\x00141.0"
	at := func(dev int64) time.Time {
		t.Helper()
		m, err := st.FirstSeen(ctx, "winget", dev, ff)
		if err != nil {
			t.Fatal(err)
		}
		return m[key]
	}
	t0 := now
	if got := at(1); !got.Equal(t0) { // the early (maybe hostile) reporter
		t.Fatalf("first reporter: %v", got)
	}
	now = now.Add(20 * 24 * time.Hour)
	if got := at(1); !got.Equal(t0) {
		t.Fatalf("first reporter later: %v", got)
	}
	// A new device of the same customer confirms nothing, one of another
	// customer does.
	if got := at(4); !got.Equal(now) {
		t.Fatalf("unconfirmed: %v", got)
	}
	other := []store.Seen{{ID: "7zip.7zip", Version: "26"}}
	for _, dev := range []int64{1, 5} {
		if _, err := st.FirstSeen(ctx, "winget", dev, other); err != nil {
			t.Fatal(err)
		}
	}
	confirmed := now
	now = now.Add(2 * time.Hour)
	if m, err := st.FirstSeen(ctx, "winget", 3, other); err != nil || !m["7zip.7zip\x0026"].Equal(confirmed) {
		t.Fatalf("confirmed by another customer: %v, %v", m, err)
	}
	t1 := now
	if got := at(2); !got.Equal(t1) { // the ring of the others starts now
		t.Fatalf("second device: %v", got)
	}
	now = now.Add(24 * time.Hour)
	if got := at(3); !got.Equal(t1) {
		t.Fatalf("third device: %v", got)
	}
	if got := at(1); !got.Equal(t0) {
		t.Fatalf("first reporter after confirmation: %v", got)
	}

	// Reported recently: kept; then no device reports it for 120 days.
	if err := st.PurgeFirstSeen(ctx, 120*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if got := at(3); !got.Equal(t1) {
		t.Fatal("a reported item was purged")
	}
	now = now.Add(121 * 24 * time.Hour)
	if err := st.PurgeFirstSeen(ctx, 120*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if got := at(3); !got.Equal(now) {
		t.Fatalf("old item not purged: %v", got)
	}
}
