package web_test

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// GET /api/v1/devices/{id}/patches: the stored Windows Update report for
// read-only tokens too; null before the first report; other customers 404.
func TestAPIDevicePatches(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	d := e.device(t, "patch-host", "Microsoft Windows 11 Pro")
	other, _ := e.st.CreateCustomer(ctx, "Other Ltd", "")
	admin.post("/users", "username", "viewb", "password", "viewb password 1", "role", "readonly", "customers", itoa(other))
	ro := storeToken(t, e, "admin", "reader", "readonly")
	roB := storeToken(t, e, "viewb", "other reader", "readonly")
	path := "/api/v1/devices/" + itoa(d.ID) + "/patches"

	type answer struct {
		DeviceID  int64              `json:"device_id"`
		Report    *proto.PatchReport `json:"report"`
		UpdatedAt *time.Time         `json:"updated_at"`
	}
	var a answer
	w := apiCallH(e, ro, "GET", path, "")
	_ = json.Unmarshal(w.Body.Bytes(), &a)
	if w.Code != http.StatusOK || a.DeviceID != d.ID || a.Report != nil || a.UpdatedAt != nil {
		t.Fatalf("before any report: %d %s", w.Code, w.Body.String())
	}

	rep := &proto.PatchReport{State: "ok", ScannedAt: e.clock(), RebootRequired: true,
		Updates: []proto.PatchUpdate{{ID: "u-1", Title: "2026-12 Cumulative Update", KB: "KB5099999", Severity: "Critical"}}}
	if _, err := e.st.SavePatchReport(ctx, d.ID, rep); err != nil {
		t.Fatal(err)
	}
	a = answer{}
	w = apiCallH(e, ro, "GET", path, "")
	_ = json.Unmarshal(w.Body.Bytes(), &a)
	if w.Code != http.StatusOK || a.Report == nil || len(a.Report.Updates) != 1 || a.Report.Updates[0].KB != "KB5099999" ||
		!a.Report.RebootRequired || a.UpdatedAt == nil {
		t.Fatalf("report: %d %s", w.Code, w.Body.String())
	}
	if w := apiCallH(e, roB, "GET", path, ""); w.Code != http.StatusNotFound {
		t.Fatalf("other customer's token: %d", w.Code)
	}
	if w := apiCallH(e, ro, "GET", "/api/v1/devices/999999/patches", ""); w.Code != http.StatusNotFound {
		t.Fatalf("missing device: %d", w.Code)
	}
	if w := apiCallH(e, ro, "POST", path, ""); w.Code == http.StatusOK {
		t.Fatalf("POST answered 200")
	}
}

// recent_users in GET /api/v1/devices/{id}: names from hellos and
// heartbeats, latest first, at most 10, older than 90 days left out and
// purged, deleted with the device.
func TestAPIDeviceRecentUsers(t *testing.T) {
	e := newEnv(t)
	e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	d := e.device(t, "users-host", "Microsoft Windows 11 Pro")
	ro := storeToken(t, e, "admin", "reader", "readonly")

	recent := func() []store.RecentUser {
		t.Helper()
		w := apiCallH(e, ro, "GET", "/api/v1/devices/"+itoa(d.ID), "")
		var a struct {
			RecentUsers []store.RecentUser `json:"recent_users"`
		}
		if err := json.Unmarshal(w.Body.Bytes(), &a); err != nil || w.Code != http.StatusOK || a.RecentUsers == nil {
			t.Fatalf("device: %d %s", w.Code, w.Body.String())
		}
		return a.RecentUsers
	}
	if got := recent(); len(got) != 0 {
		t.Fatalf("new device: %+v", got)
	}

	start := e.clock()
	if err := e.st.AgentSeen(ctx, d.ID, &proto.Hello{Hostname: "users-host", OS: "Windows", LoggedOnUser: `LAB\old`}, "192.168.1.50"); err != nil {
		t.Fatal(err)
	}
	e.advance(91 * 24 * time.Hour)
	for i := 0; i < 12; i++ {
		e.advance(time.Hour)
		if err := e.st.AgentHeartbeat(ctx, d.ID, proto.Heartbeat{LoggedOnUser: "user" + itoa(int64(i))}); err != nil {
			t.Fatal(err)
		}
	}
	ro = storeToken(t, e, "admin", "reader 2", "readonly") // the first one has expired by now
	// Nobody signed in: nothing recorded, the device still updated.
	if err := e.st.AgentHeartbeat(ctx, d.ID, proto.Heartbeat{}); err != nil {
		t.Fatal(err)
	}
	got := recent()
	if len(got) != store.MaxRecentUsers || got[0].Name != "user11" || got[9].Name != "user2" {
		t.Fatalf("recent users: %+v", got)
	}
	for _, u := range got {
		if u.Name == `LAB\old` {
			t.Fatal("a user older than 90 days is listed")
		}
	}

	// A heartbeat within 5 minutes does not move last_at; a later one does.
	last := got[0].LastAt
	e.advance(2 * time.Minute)
	_ = e.st.AgentHeartbeat(ctx, d.ID, proto.Heartbeat{LoggedOnUser: "user11"})
	if got := recent(); !got[0].LastAt.Equal(last) {
		t.Fatalf("last_at moved within 5 minutes: %v → %v", last, got[0].LastAt)
	}
	e.advance(10 * time.Minute)
	_ = e.st.AgentHeartbeat(ctx, d.ID, proto.Heartbeat{LoggedOnUser: "user0"})
	if got := recent(); got[0].Name != "user0" || !got[0].LastAt.After(last) {
		t.Fatalf("user0 not moved up: %+v", got)
	}

	var n int
	count := func() int {
		t.Helper()
		if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM device_users WHERE device_id=$1`, d.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if count() != 13 {
		t.Fatalf("%d rows before the purge", n)
	}
	if err := e.st.PurgeDeviceUsers(ctx); err != nil {
		t.Fatal(err)
	}
	if count() != 12 {
		t.Fatalf("%d rows after the purge (start %v)", n, start)
	}
	// At most 50 names per device: an agent sending a new name in every
	// heartbeat cannot grow the table, but a new name still gets in: it
	// replaces the name seen longest ago. Known names still move.
	for i := 0; i < 60; i++ {
		e.advance(time.Second)
		_ = e.st.AgentHeartbeat(ctx, d.ID, proto.Heartbeat{LoggedOnUser: "flood" + itoa(int64(i))})
	}
	if count() != 50 {
		t.Fatalf("%d rows after 60 new names", n)
	}
	has := func(name string) bool {
		t.Helper()
		var ok bool
		if err := e.st.Pool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_users WHERE device_id=$1 AND name=$2)`, d.ID, name).Scan(&ok); err != nil {
			t.Fatal(err)
		}
		return ok
	}
	// The 12 older names went first, then the oldest floods.
	if !has("flood59") || !has("flood10") || has("flood9") || has("user0") || has("user11") {
		t.Fatal("the newest names were not kept or the oldest not replaced")
	}
	if got := recent(); got[0].Name != "flood59" {
		t.Fatalf("the newest name is not listed first: %+v", got[0])
	}
	e.advance(10 * time.Minute)
	_ = e.st.AgentHeartbeat(ctx, d.ID, proto.Heartbeat{LoggedOnUser: "user5"})
	if got := recent(); got[0].Name != "user5" {
		t.Fatalf("a known name did not move at the cap: %+v", got[0])
	}
	if _, err := e.st.DeleteDevice(ctx, d.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if count() != 0 {
		t.Fatalf("%d rows left after deleting the device", n)
	}
}
