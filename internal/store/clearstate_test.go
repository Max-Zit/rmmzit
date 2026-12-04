package store_test

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// With no device left to keep (the last policy part with checks or
// monitors removed), the old results are deleted: a nil list must not
// become NULL and delete nothing.
func TestClearStateWithEmptyKeep(t *testing.T) {
	ctx := context.Background()
	s := open(t)
	cid, _ := s.CreateCustomer(ctx, "Clear Ltd", "")
	sid, _ := s.CreateSite(ctx, cid, "HQ", "", "")
	tok, err := s.CreateEnrollToken(ctx, sid, "", "admin", time.Hour, 10)
	if err != nil {
		t.Fatal(err)
	}
	d, err := s.EnrollDevice(ctx, tok, bytes.Repeat([]byte{2}, 32), "PC-1", "", "Windows 11", "0.20.0", "10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SaveNetChecks(ctx, d.ID, []proto.NetCheck{{Name: "gw"}}, []proto.NetCheckResult{{OK: true}}); err != nil {
		t.Fatal(err)
	}
	if err := s.SaveMonitorResults(ctx, d.ID, []store.MonitorResult{{DeviceID: d.ID, Kind: "process", Key: "svc", OK: true, CheckedAt: time.Now()}}); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearNetChecks(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if err := s.ClearMonitorResults(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if n, _ := s.NetChecks(ctx, d.ID); len(n) != 0 {
		t.Fatalf("net check results left: %d", len(n))
	}
	if m, _ := s.MonitorResults(ctx, d.ID); len(m) != 0 {
		t.Fatalf("monitor results left: %d", len(m))
	}
}
