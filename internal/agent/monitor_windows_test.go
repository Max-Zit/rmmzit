//go:build windows

package agent

import (
	"context"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

func TestEventQuery(t *testing.T) {
	q := eventQuery(proto.EventMonitor{Log: "Security", IDs: []int{4625, 4740}, Level: 2, Source: "Microsoft-Windows-Security-Auditing", Minutes: 10}, time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC))
	want := "*[System[TimeCreated[@SystemTime>='2027-01-01T11:50:00.000Z' and @SystemTime<='2027-01-01T12:01:00.000Z'] and (EventID=4625 or EventID=4740) and (Level=1 or Level=2) and Provider[@Name='Microsoft-Windows-Security-Auditing']]]"
	if q != want {
		t.Fatalf("query\n%s\nwant\n%s", q, want)
	}
}

// Events dated after the check (the clock was wrong when they were written)
// do not count: seen from ten years ago every event of the log is one.
func TestCountEventsFuture(t *testing.T) {
	e := proto.EventMonitor{Log: "System", Minutes: 1440}
	n, err := countEventsAt(context.Background(), e, time.Now().AddDate(-10, 0, 0))
	if err != nil || n != 0 {
		t.Fatalf("events from the future: %d %v", n, err)
	}
	old, err := countEventsAt(context.Background(), e, time.Now().Add(-24*time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	both, err := countEventsAt(context.Background(), proto.EventMonitor{Log: "System", Minutes: 2880}, time.Now())
	if err != nil || both < old {
		t.Fatalf("two days %d, the first of them %d, %v", both, old, err)
	}
}

// The System log of any Windows has events in the last day; a monitor for
// an ID nobody writes counts none.
func TestCountEvents(t *testing.T) {
	n, err := countEvents(context.Background(), proto.EventMonitor{Log: "System", Minutes: 1440})
	if err != nil || n == 0 {
		t.Fatalf("System log: %d %v", n, err)
	}
	n, err = countEvents(context.Background(), proto.EventMonitor{Log: "System", IDs: []int{65000}, Minutes: 60})
	if err != nil || n != 0 {
		t.Fatalf("unused ID: %d %v", n, err)
	}
	procs, err := processList()
	if err != nil || len(procs) == 0 {
		t.Fatal("no processes")
	}
}
