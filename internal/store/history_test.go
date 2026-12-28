package store_test

import (
	"bytes"
	"context"
	"math"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

// One device with odd disks (a drive listed twice, sizes beyond bigint)
// does not stop the disk history of the others.
func TestRollupMetricsOddDisks(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	cid, _ := st.CreateCustomer(ctx, "Disks Ltd", "")
	sid, _ := st.CreateSite(ctx, cid, "HQ", "", "")
	tok, err := st.CreateEnrollToken(ctx, sid, "", "admin", time.Hour, 10)
	if err != nil {
		t.Fatal(err)
	}
	odd, err := st.EnrollDevice(ctx, tok, bytes.Repeat([]byte{1}, 32), "ODD", "", "Linux", "0.21.0", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	good, err := st.EnrollDevice(ctx, tok, bytes.Repeat([]byte{2}, 32), "GOOD", "", "Windows 11", "0.21.0", "10.0.0.2")
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMetrics(ctx, odd.ID, &proto.Metrics{Disks: []proto.Disk{
		{Drive: "/data", Size: 100 << 30, Free: 10 << 30},
		{Drive: "/data", Size: 200 << 30, Free: 20 << 30},
		{Drive: "/huge", Size: math.MaxUint64, Free: math.MaxUint64},
	}}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveMetrics(ctx, good.ID, &proto.Metrics{Disks: []proto.Disk{{Drive: "C:", Size: 100 << 30, Free: 40 << 30}}}); err != nil {
		t.Fatal(err)
	}
	if err := st.RollupMetrics(ctx, time.Now().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	from := time.Now().Add(-2 * time.Hour)
	h, err := st.DiskHistory(ctx, good.ID, from, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if len(h["C:"]) == 0 {
		t.Fatalf("no history for the good device: %v", h)
	}
	if h, err = st.DiskHistory(ctx, odd.ID, from, time.Hour); err != nil || len(h["/data"]) == 0 || len(h["/huge"]) == 0 {
		t.Fatalf("odd device: %v %v", h, err)
	}
}

// A drive the device has not shown for a day has no forecast; one of a
// device that is off keeps it.
func TestDiskTrendsGoneDrive(t *testing.T) {
	ctx := context.Background()
	st := open(t)
	cid, _ := st.CreateCustomer(ctx, "Trend Ltd", "")
	sid, _ := st.CreateSite(ctx, cid, "HQ", "", "")
	tok, _ := st.CreateEnrollToken(ctx, sid, "", "admin", time.Hour, 10)
	d, err := st.EnrollDevice(ctx, tok, bytes.Repeat([]byte{1}, 32), "PC", "", "Windows 11", "0.31.0", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Truncate(time.Hour)
	add := func(drive string, last time.Duration) {
		for h := range 5 {
			if _, err := st.Pool().Exec(ctx, `INSERT INTO device_disk_hourly(device_id, hour, drive, size, free) VALUES($1,$2,$3,1000,$4)`,
				d.ID, now.Add(-last-time.Duration(h)*time.Hour), drive, 100+h); err != nil {
				t.Fatal(err)
			}
		}
	}
	add("C:", 72*time.Hour) // the device is off for three days
	add("E:", 98*time.Hour)
	list, err := st.DiskTrends(ctx, now.Add(-30*24*time.Hour))
	if err != nil || len(list) != 1 || list[0].Drive != "C:" {
		t.Fatalf("%+v %v", list, err)
	}
}
