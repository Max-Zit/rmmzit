package web_test

import (
	"context"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

// A new version of a Linux package waits for the delay of its ring anew,
// although the update has the same ID.
func TestRingPerPackageVersion(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	d := e.device(t, "deb-ring", "Debian GNU/Linux 12 (bookworm)")
	report := func(v string) *proto.PatchReport {
		return &proto.PatchReport{State: proto.PatchIdle, Updates: []proto.PatchUpdate{{ID: "openssl", Title: "openssl 3.0.1 → " + v, Version: v}}}
	}
	if n := e.srv.RingPicksForTest(ctx, d.ID, report("3.0.2"), 7); n != 0 {
		t.Fatal("a new update did not wait")
	}
	e.advance(8 * 24 * time.Hour)
	if n := e.srv.RingPicksForTest(ctx, d.ID, report("3.0.2"), 7); n != 1 {
		t.Fatal("the update still waits after the delay")
	}
	if n := e.srv.RingPicksForTest(ctx, d.ID, report("3.0.3"), 7); n != 0 {
		t.Fatal("the next version did not wait")
	}
}
