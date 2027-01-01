package web_test

import (
	"net/http"
	"strings"
	"testing"
)

// The audit log and its export are for administrators only, also by the
// link of a device.
func TestAuditPages(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	d := e.device(t, "PC-1", "Windows 11")
	id := itoa(d.ID)
	if r := admin.get("/devices/" + id + "/activity"); !strings.Contains(r.body, `href="/audit?target=device:`+id+`"`) {
		t.Fatal("no link to the audit log of the device")
	}
	admin.post("/devices/"+id+"/lock", "lock", "1")
	r := admin.get("/audit?target=device:" + id)
	if r.code != http.StatusOK || !strings.Contains(r.body, "device.lock") || strings.Contains(r.body, "<code>setup</code>") {
		t.Fatalf("log of the device: %d", r.code)
	}
	if !strings.Contains(r.body, `href="/audit.csv?target=device%3A`+id+`"`) {
		t.Fatal("the export does not follow the search")
	}
	if r := admin.get("/audit?q=%22%3E%3Cscript%3E&from=2026-01-01"); strings.Contains(r.body, `"><script>`) || !strings.Contains(r.body, "No entries.") {
		t.Fatal("search text in the page")
	}
	if r := admin.get("/audit.csv?target=device:" + id); r.code != http.StatusOK || !strings.HasPrefix(r.body, "id,time,user,action,target,detail,address\n") || !strings.Contains(r.body, "device.lock") {
		t.Fatalf("export: %d %s", r.code, r.body)
	}
	tech := e.signedIn(t, admin, "tech", "technician", "192.168.1.30")
	for _, p := range []string{"/audit", "/audit.csv", "/audit?target=device:" + id, "/audit.csv?target=device:" + id} {
		if r := tech.get(p); r.code != http.StatusForbidden {
			t.Errorf("technician %s: %d", p, r.code)
		}
	}
	if r := tech.get("/devices/" + id + "/activity"); r.code != http.StatusOK || strings.Contains(r.body, "/audit?target") {
		t.Errorf("technician's page of the device: %d", r.code)
	}
	if r := e.client("192.168.1.99").get("/audit.csv"); r.code == http.StatusOK {
		t.Error("export without a sign-in")
	}
}
