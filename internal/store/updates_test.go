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
