package web_test

import (
	"context"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// The device list filters by system, alerts and custom fields and starts
// actions on the chosen devices; the search finds devices by serial number
// and address, and programs; the report has the security and health part.
func TestDeviceListSearchReport(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	win := e.device(t, "PC-SALES", "Microsoft Windows 11 Pro")
	deb := e.device(t, "deb-web", "Debian GNU/Linux 12 (bookworm)")
	if err := e.st.SaveInventory(ctx, win.ID, &proto.Inventory{OS: proto.OSInfo{Name: "Microsoft Windows 11 Pro"},
		Hardware: proto.Hardware{Serial: "SN-4711"}, Network: []proto.NetAdapter{{Name: "Ethernet", IPs: []string{"10.1.2.3"}}},
		Software: []proto.Software{{Name: "Google Chrome", Version: "120.0"}}}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := e.st.SyncAlerts(ctx, []store.Condition{{DeviceID: win.ID, Kind: "cpu", Severity: "warning", Message: "busy"}}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	admin.post("/settings/fields", "action", "add", "scope", "device", "name", "Asset", "kind", "text")
	fid := fieldIDs(admin.get("/settings/fields").body)[0]
	admin.post("/devices/"+itoa(win.ID)+"/fields", "f"+fid, "INV-0042")

	// The table only: the bar above it lists the sites (named after the devices here).
	list := func(query string) string { return deviceTable(admin.get("/devices?" + query).body) }
	if b := list("os=linux"); !strings.Contains(b, "deb-web") || strings.Contains(b, "PC-SALES") {
		t.Fatal("system filter")
	}
	if b := list("alerts=1"); strings.Contains(b, "deb-web") || !strings.Contains(b, "PC-SALES") {
		t.Fatal("alert filter")
	}
	if b := list("field=" + fid + "&fval=inv-00"); strings.Contains(b, "deb-web") || !strings.Contains(b, "PC-SALES") {
		t.Fatal("field filter")
	}
	if b := list("status=online"); strings.Contains(b, "PC-SALES") || !strings.Contains(b, "No device matches.") {
		t.Fatal("status filter")
	}

	// Restart both (they wait for their agents, as tasks).
	if r := admin.post("/devices/bulk", "ids", itoa(win.ID), "ids", itoa(deb.ID), "action", "restart"); r.code != http.StatusSeeOther {
		t.Fatalf("bulk: %d", r.code)
	}
	for _, id := range []int64{win.ID, deb.ID} {
		if b := admin.get("/devices/" + itoa(id) + "/activity").body; !strings.Contains(b, "Restart in 300 seconds") {
			t.Fatalf("no restart task on %d", id)
		}
	}
	if r := admin.post("/devices/bulk", "ids", itoa(win.ID), "action", "nope"); !strings.Contains(admin.get(r.loc).body, "Unknown action.") {
		t.Fatal("unknown action accepted")
	}

	for q, want := range map[string]string{"sn-4711": "PC-SALES", "10.1.2": "PC-SALES", "chrome": "Google Chrome", "deb": "deb-web"} {
		if b := admin.get("/search?q=" + q).body; !strings.Contains(b, want) {
			t.Fatalf("search %q", q)
		}
	}
	if b := admin.get("/search?q=zzzz").body; !strings.Contains(b, "Nothing found.") {
		t.Fatal("empty search")
	}
	if b := admin.get("/reports/view?customer=" + itoa(win.CustomerID) + "&days=7").body; !strings.Contains(b, "Security and health") {
		t.Fatal("report part")
	}
}

// A technician of some customers cannot learn the tag names of other
// customers through the list's tag removal, and one form takes at most
// 2000 device IDs, seen or not.
func TestDeviceListBulkScope(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	mine := e.device(t, "bulk-mine", "Microsoft Windows 11 Pro")
	other, _ := e.st.CreateCustomer(ctx, "Other Ltd", "")
	theirs := e.deviceIn(t, other, "bulk-theirs")
	admin.post("/devices/"+itoa(theirs.ID)+"/tags", "name", "Secret Project")
	admin.post("/devices/"+itoa(mine.ID)+"/tags", "name", "Shared")
	tech := e.signedInFor(t, admin, "bulktech", mine.CustomerID, "192.168.1.52")

	msg := func(r resp) string { return tech.get(r.loc).body }
	if b := msg(tech.post("/devices/bulk", "ids", itoa(mine.ID), "action", "tag-remove", "tagname", "secret project")); strings.Contains(b, "Saved.") {
		t.Fatal("a tag of another customer answered Saved.")
	}
	if b := msg(tech.post("/devices/bulk", "ids", itoa(mine.ID), "action", "tag-remove", "tagname", "no such tag")); strings.Contains(b, "Saved.") {
		t.Fatal("a missing tag answered Saved.")
	}
	if b := msg(tech.post("/devices/bulk", "ids", itoa(mine.ID), "action", "tag-remove", "tagname", "shared")); !strings.Contains(b, "Saved.") {
		t.Fatal("the technician could not remove their own tag")
	}
	if tags, _ := e.st.TagsOf(ctx, theirs.ID); len(tags) != 1 {
		t.Fatal("the other customer's tag changed")
	}
	// Adding a tag that is only on the other customer's devices is refused
	// like a bad name (X-5): its existence and spelling stay hidden.
	if b := msg(tech.post("/devices/bulk", "ids", itoa(mine.ID), "action", "tag-add", "tagname", "SECRET PROJECT")); strings.Contains(b, "Saved.") {
		t.Fatal("a hidden tag was added")
	}
	if tags, _ := e.st.TagsOf(ctx, mine.ID); len(tags) != 0 {
		t.Fatalf("my device got %v", tags)
	}

	form := url.Values{"action": {"tag-add"}, "tagname": {"capped"}}
	for i := range 2000 {
		form.Add("ids", strconv.Itoa(1_000_000+i)) // devices nobody sees
	}
	form.Add("ids", itoa(mine.ID))
	if b := msg(tech.do(http.MethodPost, "/devices/bulk", form, nil)); !strings.Contains(b, "Choose the devices.") {
		t.Fatal("more than 2000 device IDs were read")
	}
}
