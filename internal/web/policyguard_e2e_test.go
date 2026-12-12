package web_test

import (
	"strconv"
	"strings"
	"testing"
)

// A technician cannot take away parts only administrators set (remote
// desktop consent, BitLocker): not by assigning their own policy over the
// administrator's, not by unassigning it through their own policy, and not
// by deleting a customer's policy that has such a part. A plain policy of
// the technician's customer stays theirs to replace and remove.
func TestPolicyAdminPartsGuard(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ws := e.device(t, "ws-guard", "Microsoft Windows 11 Pro")
	cid := itoa(ws.CustomerID)
	ctx := t.Context()

	// Administrator: a policy of the customer with consent, assigned to it,
	// and one with BitLocker assigned to the device.
	consent := customerPolicy(t, admin, ws.CustomerID, "name", "Consent", "customer", cid, "remote_set", "1", "remote_consent", "1")
	r := admin.post("/policies/new", "name", "Disks", "customer", cid, "bitlocker_set", "1", "bitlocker_require", "1")
	bitlocker := strings.TrimPrefix(r.loc, "/policies/")
	admin.post("/policies/"+bitlocker+"/assign", "target", "device:"+itoa(ws.ID))

	tech := e.signedInFor(t, admin, "guardtech", ws.CustomerID, "192.168.1.44")
	own := customerPolicy(t, tech, ws.CustomerID, "name", "Mine", "customer", cid) // assigned where nothing protected was? (customer has Consent: refused)

	assigned := func(kind string, id int64) string {
		t.Helper()
		p, err := e.st.AssignedPolicy(ctx, kind, id)
		if err != nil {
			t.Fatal(err)
		}
		return itoa(p)
	}
	if got := assigned("customer", ws.CustomerID); got != consent {
		t.Fatalf("technician replaced the consent policy of the customer: now %s", got)
	}
	tech.post("/policies/"+own+"/unassign", "target", "customer:"+cid)
	if got := assigned("customer", ws.CustomerID); got != consent {
		t.Fatal("technician removed the consent policy through their own policy")
	}
	tech.post("/devices/"+itoa(ws.ID)+"/policy", "policy", own)
	tech.post("/devices/"+itoa(ws.ID)+"/policy", "policy", "0")
	if got := assigned("device", ws.ID); got != bitlocker {
		t.Fatalf("technician replaced or removed the BitLocker policy of the device: now %s", got)
	}
	tech.post("/policies/" + consent + "/delete")
	if _, err := e.st.Policy(ctx, mustID(t, consent)); err != nil {
		t.Fatal("technician deleted a policy with remote desktop consent")
	}

	// Their own plain policy: assign to a site, replace and remove freely.
	sid, _ := e.st.CreateSite(ctx, ws.CustomerID, "Branch", "", "")
	if r := tech.post("/policies/"+own+"/assign", "target", "site:"+itoa(sid)); r.code != 303 || assigned("site", sid) != own {
		t.Fatalf("technician could not assign their own policy to a free site: %d", r.code)
	}
	if tech.post("/policies/"+own+"/unassign", "target", "site:"+itoa(sid)); assigned("site", sid) != "0" {
		t.Fatal("technician could not remove their own policy")
	}

	// Administrators still can.
	admin.post("/policies/"+own+"/assign", "target", "customer:"+cid)
	if assigned("customer", ws.CustomerID) != own {
		t.Fatal("administrator could not replace the policy")
	}
	if !strings.Contains(admin.get("/audit").body, "policy.assign") {
		t.Fatal("assignments not audited")
	}
}

// Tags and moves bring other policies: a technician may not use them to
// drop or swap the administrator-only parts a device gets (remote desktop
// consent, BitLocker). Plain tags and moves that keep those parts work.
func TestPolicyAdminPartsTagsAndMoves(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ws := e.device(t, "ws-tagguard", "Microsoft Windows 11 Pro")
	ws2 := e.device(t, "ws-tagguard2", "Microsoft Windows 11 Pro")
	ctx := t.Context()
	cid := itoa(ws.CustomerID)
	dev := func(id int64) string { return "/devices/" + itoa(id) }

	// Administrator: consent through the tag "secure" on ws, and through
	// the site of ws2.
	r := admin.post("/policies/new", "name", "Consent", "customer", cid, "remote_set", "1", "remote_consent", "1")
	consent := strings.TrimPrefix(r.loc, "/policies/")
	admin.post(dev(ws.ID)+"/tags", "name", "secure")
	secure, err := e.st.TagByName(ctx, "secure")
	if err != nil {
		t.Fatal(err)
	}
	admin.post("/policies/"+consent+"/assign", "target", "tag:"+itoa(secure.ID))
	admin.post("/policies/"+consent+"/assign", "target", "site:"+itoa(ws2.SiteID))
	branch, _ := e.st.CreateSite(ctx, ws.CustomerID, "Branch", "", "")

	tech := e.signedInFor(t, admin, "tagtech", ws.CustomerID, "192.168.1.45")
	hasTag := func(id int64, name string) bool {
		t.Helper()
		tags, err := e.st.DeviceTags(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range tags[id] {
			if x.Name == name {
				return true
			}
		}
		return false
	}
	siteOf := func(id int64) int64 {
		t.Helper()
		d, err := e.st.Device(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return d.SiteID
	}

	// Taking the tag off ws would drop consent.
	tech.post(dev(ws.ID) + "/tags/" + itoa(secure.ID) + "/remove")
	if !hasTag(ws.ID, "secure") {
		t.Fatal("technician removed a tag that carries remote desktop consent")
	}
	tech.post("/devices/bulk", "ids", itoa(ws.ID), "action", "tag-remove", "tagname", "secure")
	if !hasTag(ws.ID, "secure") {
		t.Fatal("technician removed the tag from the device list")
	}
	// Moving ws2 out of its site would drop consent, alone or in the list.
	tech.post(dev(ws2.ID)+"/move", "site", itoa(branch))
	tech.post("/devices/bulk", "ids", itoa(ws2.ID), "action", "move", "site", itoa(branch))
	if siteOf(ws2.ID) != ws2.SiteID {
		t.Fatal("technician moved a device out of the site that gives it consent")
	}
	// Plain tags and moves that keep the parts are fine.
	if tech.post(dev(ws.ID)+"/tags", "name", "plain"); !hasTag(ws.ID, "plain") {
		t.Fatal("technician could not add a plain tag")
	}
	plain, _ := e.st.TagByName(ctx, "plain")
	if tech.post(dev(ws.ID) + "/tags/" + itoa(plain.ID) + "/remove"); hasTag(ws.ID, "plain") {
		t.Fatal("technician could not remove a plain tag")
	}
	other := e.device(t, "ws-free", "Microsoft Windows 11 Pro")
	if tech.post(dev(other.ID)+"/move", "site", itoa(branch)); siteOf(other.ID) != branch {
		t.Fatal("technician could not move a device without protected parts")
	}

	// Administrators can.
	admin.post(dev(ws2.ID)+"/move", "site", itoa(branch))
	if siteOf(ws2.ID) != branch {
		t.Fatal("administrator could not move the device")
	}
	if admin.post(dev(ws.ID) + "/tags/" + itoa(secure.ID) + "/remove"); hasTag(ws.ID, "secure") {
		t.Fatal("administrator could not remove the tag")
	}
}

// A technician cannot bring an administrator's policy with
// administrator-only parts to other targets: not BitLocker to another site
// or device, and not "consent off" to a device whose customer policy asks
// for consent. Their own plain policies they still assign where they may.
func TestPolicyAdminPartsAssign(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ws := e.device(t, "ws-assignguard", "Microsoft Windows 11 Pro")
	ws2 := e.device(t, "ws-assignguard2", "Microsoft Windows 11 Pro")
	cid := itoa(ws.CustomerID)
	ctx := t.Context()
	assigned := func(kind string, id int64) string {
		t.Helper()
		p, err := e.st.AssignedPolicy(ctx, kind, id)
		if err != nil {
			t.Fatal(err)
		}
		return itoa(p)
	}

	// Administrator: BitLocker required on the site of ws; consent required
	// for the whole customer; a policy with consent off, not assigned.
	r := admin.post("/policies/new", "name", "BitLocker required", "customer", cid, "bitlocker_set", "1", "bitlocker_require", "1")
	bitlocker := strings.TrimPrefix(r.loc, "/policies/")
	admin.post("/policies/"+bitlocker+"/assign", "target", "site:"+itoa(ws.SiteID))
	if assigned("site", ws.SiteID) != bitlocker {
		t.Fatal("administrator could not assign the BitLocker policy")
	}
	customerPolicy(t, admin, ws.CustomerID, "name", "Consent", "customer", cid, "remote_set", "1", "remote_consent", "1")
	r = admin.post("/policies/new", "name", "Consent off", "customer", cid, "remote_set", "1")
	noConsent := strings.TrimPrefix(r.loc, "/policies/")

	tech := e.signedInFor(t, admin, "assigntech", ws.CustomerID, "192.168.1.46")
	branch, _ := e.st.CreateSite(ctx, ws.CustomerID, "Branch", "", "")

	// BitLocker to another site or a device: refused.
	r = tech.post("/policies/"+bitlocker+"/assign", "target", "site:"+itoa(branch))
	if assigned("site", branch) != "0" {
		t.Fatal("technician assigned the BitLocker policy to another site")
	}
	if !strings.Contains(tech.get(r.loc).body, "Only an administrator may assign a policy with remote desktop or BitLocker settings.") {
		t.Fatal("no message for the refused assignment")
	}
	tech.post("/devices/"+itoa(ws2.ID)+"/policy", "policy", bitlocker)
	tech.post("/policies/"+bitlocker+"/assign", "target", "device:"+itoa(ws2.ID))
	if assigned("device", ws2.ID) != "0" {
		t.Fatal("technician assigned the BitLocker policy to a device")
	}
	// Consent off over the customer's consent: refused at every level.
	tech.post("/devices/"+itoa(ws.ID)+"/policy", "policy", noConsent)
	tech.post("/policies/"+noConsent+"/assign", "target", "device:"+itoa(ws.ID))
	tech.post("/policies/"+noConsent+"/assign", "target", "site:"+itoa(branch))
	if assigned("device", ws.ID) != "0" || assigned("site", branch) != "0" {
		t.Fatal("technician assigned a policy that turns remote desktop consent off")
	}
	if strings.Contains(tech.get("/devices/"+itoa(ws.ID)+"/policy").body, ">Consent off<") {
		t.Fatal("the device page offers the technician a policy with administrator-only parts")
	}

	// Their own plain policy: to a device and a site.
	r = tech.post("/policies/new", "name", "Plain", "customer", cid)
	plain := strings.TrimPrefix(r.loc, "/policies/")
	if tech.post("/devices/"+itoa(ws.ID)+"/policy", "policy", plain); assigned("device", ws.ID) != plain {
		t.Fatal("technician could not give a device their own plain policy")
	}
	if tech.post("/policies/"+plain+"/assign", "target", "site:"+itoa(branch)); assigned("site", branch) != plain {
		t.Fatal("technician could not assign their own plain policy to a site")
	}

	// Administrators still can.
	if admin.post("/devices/"+itoa(ws2.ID)+"/policy", "policy", bitlocker); assigned("device", ws2.ID) != bitlocker {
		t.Fatal("administrator could not assign the BitLocker policy to a device")
	}
}

// While the administrator keeps Chocolatey off, a policy cannot get new
// Chocolatey parts (required programs, program updates); parts a policy
// already has may stay when it is saved again.
func TestPolicyChocolateyOff(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ws := e.device(t, "ws-choco", "Microsoft Windows 11 Pro")
	cid := itoa(ws.CustomerID)
	required := []string{"software_set", "1", "req_source", "choco", "req_id", "foo.bar", "req_match", "Foo Bar"}
	apps := []string{"apps_set", "1", "apps_choco", "1", "apps_when", "days", "apps_day", "1", "apps_hour", "3"}
	form := func(kv ...[]string) []string {
		out := []string{"name", "Choco", "customer", cid}
		for _, x := range kv {
			out = append(out, x...)
		}
		return out
	}
	for _, kv := range [][]string{required, apps} {
		if r := admin.post("/policies/new", form(kv)...); r.code != 400 || !strings.Contains(r.body, "Chocolatey is off.") {
			t.Fatalf("Chocolatey part saved while it is off: %d", r.code)
		}
	}
	admin.post("/software/settings", "chocolatey", "1")
	r := admin.post("/policies/new", form(required, apps)...)
	pid := strings.TrimPrefix(r.loc, "/policies/")
	if _, err := strconv.Atoi(pid); err != nil {
		t.Fatalf("policy with Chocolatey parts while it is on: %d %s", r.code, r.loc)
	}
	admin.post("/software/settings")
	if r := admin.post("/policies/"+pid, form(required, apps)...); r.code != 303 {
		t.Fatalf("saving the parts the policy has: %d", r.code)
	}
	more := []string{"software_set", "1", "req_source", "choco", "req_id", "foo.bar", "req_match", "Foo Bar",
		"req_source", "choco", "req_id", "other.tool", "req_match", "Other Tool"}
	if r := admin.post("/policies/"+pid, form(more, apps)...); r.code != 400 {
		t.Fatalf("a new Chocolatey program was added while it is off: %d", r.code)
	}
}
