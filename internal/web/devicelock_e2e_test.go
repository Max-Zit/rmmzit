package web_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/store"
)

const lockedMsg = "This device is locked. Unlock it first."

// The device lock (padlock): while a device is locked it cannot be removed,
// moved, renamed or given another device policy, through the device page,
// the device list, the policy pages or the API; other actions keep working.
func TestDeviceLock(t *testing.T) {
	e := newEnv(t)
	admin, sec := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	pc := e.device(t, "lock-srv", "Microsoft Windows Server 2022")
	free := e.device(t, "lock-free", "Microsoft Windows 11 Pro")
	id := itoa(pc.ID)
	site2, _ := e.st.CreateSite(ctx, pc.CustomerID, "Other site", "", "")
	r := admin.post("/policies/new", "name", "Lock policy", "customer", itoa(pc.CustomerID))
	pid := strings.TrimPrefix(r.loc, "/policies/")
	admin.post("/devices/"+id+"/policy", "policy", pid)
	apiTok := tokenRE.FindString(e.newToken(admin, sec, "name", "lock", "role", "admin", "days", "30").body)

	dev := func(id int64) *store.Device {
		t.Helper()
		d, err := e.st.Device(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return d
	}
	assigned := func() int64 {
		t.Helper()
		p, err := e.st.AssignedPolicy(ctx, "device", pc.ID)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	refused := func(what string, r resp) {
		t.Helper()
		if r.code != http.StatusSeeOther || !strings.Contains(admin.get(r.loc).body, lockedMsg) {
			t.Fatalf("%s on a locked device: %d %s, no lock message", what, r.code, r.loc)
		}
	}

	// Lock: audited, shown on the device page and in the list.
	if r := admin.post("/devices/"+id+"/lock", "lock", "1"); r.code != http.StatusSeeOther {
		t.Fatalf("lock: %d", r.code)
	}
	if d := dev(pc.ID); !d.Locked() || d.LockedBy != "admin" {
		t.Fatalf("not locked: %+v", d)
	}
	if !e.audited(t, "device.lock") {
		t.Fatal("lock not audited")
	}
	if b := admin.get("/devices/" + id).body; !strings.Contains(b, `class="badge lock"`) || !strings.Contains(b, "Locked by admin on") || !strings.Contains(b, `name="lock" value="0"`) {
		t.Fatal("device page does not show the lock")
	}
	if b := deviceTable(admin.get("/devices").body); strings.Count(b, `class="lock-ic"`) != 1 {
		t.Fatal("device list does not mark the one locked device")
	}

	// Device page actions are refused.
	refused("rename", admin.post("/devices/"+id+"/name", "name", "New name"))
	refused("move", admin.post("/devices/"+id+"/move", "site", itoa(site2)))
	refused("remove", admin.post("/devices/"+id+"/delete"))
	refused("device policy removal", admin.post("/devices/"+id+"/policy", "policy", "0"))
	refused("policy assignment", admin.post("/policies/"+pid+"/assign", "target", "device:"+id))
	refused("policy removal", admin.post("/policies/"+pid+"/unassign", "target", "device:"+id))
	if r := admin.post("/policies/" + pid + "/delete"); r.code != http.StatusSeeOther || !strings.Contains(admin.get(r.loc).body, "This policy is the own policy of a locked device") {
		t.Fatalf("deleting the policy of a locked device: %d %s", r.code, r.loc)
	}
	// API.
	if c, body := apiCall(e, apiTok, "PUT", "/api/v1/devices/"+id+"/name", `{"name":"API"}`); c != http.StatusConflict || !strings.Contains(body, lockedMsg) {
		t.Fatalf("API rename of a locked device: %d %s", c, body)
	}
	if c, _ := apiCall(e, apiTok, "POST", "/api/v1/policies/"+pid+"/assign", `{"target":"device:`+id+`"}`); c != http.StatusConflict {
		t.Fatalf("API policy assignment to a locked device: %d", c)
	}
	if c, _ := apiCall(e, apiTok, "POST", "/api/v1/policies/unassign", `{"target":"device:`+id+`"}`); c != http.StatusConflict {
		t.Fatalf("API policy removal from a locked device: %d", c)
	}
	if c, body := apiCall(e, apiTok, "GET", "/api/v1/devices/"+id, ""); c != http.StatusOK || !strings.Contains(body, `"locked": true`) || !strings.Contains(body, `"locked_by": "admin"`) {
		t.Fatalf("API device does not show the lock: %d %s", c, body)
	}
	// Bulk move and remove skip it and say so; the other device is handled.
	r = admin.post("/devices/bulk", "action", "move", "site", itoa(site2), "ids", id, "ids", itoa(free.ID))
	if b := admin.get(r.loc).body; !strings.Contains(b, "1 locked devices were skipped") {
		t.Fatal("bulk move does not say it skipped the locked device")
	}
	if dev(free.ID).SiteID != site2 {
		t.Fatal("bulk move did not move the unlocked device")
	}
	r = admin.post("/devices/bulk", "do", "delete", "ids", id)
	if b := admin.get(r.loc).body; !strings.Contains(b, "1 locked devices were skipped") {
		t.Fatal("bulk remove does not say it skipped the locked device")
	}
	d := dev(pc.ID)
	if d.Name != "" || d.SiteID != pc.SiteID || assigned() == 0 {
		t.Fatalf("a locked device changed: %+v, policy %d", d, assigned())
	}
	// Other actions keep working: tags.
	if r := admin.post("/devices/bulk", "action", "tag-add", "tagname", "Locked servers", "ids", id); !strings.Contains(admin.get(r.loc).body, "Saved.") {
		t.Fatal("tagging a locked device failed")
	}

	// Read-only users cannot lock or unlock; a technician of another
	// customer does not see the device; one of its customer may unlock.
	ro := e.signedIn(t, admin, "lockro", "readonly", "192.168.1.61")
	if r := ro.post("/devices/"+id+"/lock", "lock", "0"); r.code != http.StatusForbidden {
		t.Fatalf("read-only unlock: %d", r.code)
	}
	if b := ro.get("/devices/" + id).body; strings.Contains(b, `/lock"`) || !strings.Contains(b, `class="badge lock"`) {
		t.Fatal("read-only: lock button shown, or the lock not shown")
	}
	other, _ := e.st.CreateCustomer(ctx, "Lock Other Ltd", "")
	stranger := e.signedInFor(t, admin, "lockstranger", other, "192.168.1.62")
	if r := stranger.post("/devices/"+id+"/lock", "lock", "0"); r.code != http.StatusNotFound {
		t.Fatalf("technician of another customer: %d", r.code)
	}
	if !dev(pc.ID).Locked() {
		t.Fatal("unlocked by a user who may not")
	}
	tech := e.signedInFor(t, admin, "locktech", pc.CustomerID, "192.168.1.63")
	if r := tech.post("/devices/"+id+"/lock", "lock", "0"); r.code != http.StatusSeeOther || dev(pc.ID).Locked() {
		t.Fatalf("technician unlock: %d", r.code)
	}
	if !e.audited(t, "device.unlock") {
		t.Fatal("unlock not audited")
	}

	// Unlocked: everything works again.
	admin.post("/devices/"+id+"/name", "name", "Unlocked name")
	if dev(pc.ID).Name != "Unlocked name" {
		t.Fatal("rename after unlock")
	}
	if c, _ := apiCall(e, apiTok, "PUT", "/api/v1/devices/"+id+"/name", `{"name":"API"}`); c != http.StatusOK {
		t.Fatalf("API rename after unlock: %d", c)
	}
	admin.post("/devices/"+id+"/policy", "policy", "0")
	if assigned() != 0 {
		t.Fatal("device policy removal after unlock")
	}
	admin.post("/devices/"+id+"/move", "site", itoa(site2))
	if dev(pc.ID).SiteID != site2 {
		t.Fatal("move after unlock")
	}
	tech.post("/devices/"+id+"/lock", "lock", "1")
	if !dev(pc.ID).Locked() {
		t.Fatal("technician could not lock")
	}
	tech.post("/devices/"+id+"/lock", "lock", "0")
	admin.post("/devices/" + id + "/delete")
	if _, err := e.st.Device(ctx, pc.ID); err == nil {
		t.Fatal("remove after unlock")
	}
}
