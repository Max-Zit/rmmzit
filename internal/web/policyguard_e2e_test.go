package web_test

import (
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
