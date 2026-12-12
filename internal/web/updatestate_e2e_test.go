package web_test

import (
	"context"
	"encoding/csv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
)

// TestUpdateStateViews: the update state of the devices (issue #29) on the
// Updates page (cards, filters, CSV), the overview and the device list
// filter, and a technician of one customer sees only that customer.
func TestUpdateStateViews(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	admin, _ := e.setupAdmin("192.168.1.10")
	now := e.clock()

	lab, _ := e.st.CreateCustomer(ctx, "Lab", "")
	other, _ := e.st.CreateCustomer(ctx, "Other Ltd", "")
	sec := e.deviceIn(t, lab, "pc-security")
	reb := e.deviceIn(t, lab, "pc-reboot")
	fail := e.deviceIn(t, lab, "pc-failed")
	old := e.deviceIn(t, lab, "pc-old")
	none := e.deviceIn(t, lab, "pc-none")
	ok := e.deviceIn(t, lab, "pc-ok")
	foreign := e.deviceIn(t, other, "=cmd|evil")

	save := func(id int64, r proto.PatchReport) {
		t.Helper()
		r.State = proto.PatchIdle
		if _, err := e.st.SavePatchReport(ctx, id, &r); err != nil {
			t.Fatal(err)
		}
	}
	upd := func(security bool) proto.PatchUpdate {
		u := proto.PatchUpdate{ID: "11111111-2222-3333-4444-555555555555", Title: "Update", Categories: []string{"Updates"}}
		if security {
			u.Categories = []string{"Security Updates"}
		}
		return u
	}
	save(sec.ID, proto.PatchReport{ScannedAt: now, Updates: []proto.PatchUpdate{upd(true)}})
	save(reb.ID, proto.PatchReport{ScannedAt: now, RebootRequired: true, Updates: []proto.PatchUpdate{upd(false)}})
	save(fail.ID, proto.PatchReport{ScannedAt: now, ScanError: "0x80244022 =HYPERLINK(\"x\")"})
	save(old.ID, proto.PatchReport{ScannedAt: now.Add(-8 * 24 * time.Hour)})
	save(ok.ID, proto.PatchReport{ScannedAt: now})
	save(foreign.ID, proto.PatchReport{ScannedAt: now, Updates: []proto.PatchUpdate{upd(true)}})

	has := func(body string, names ...string) string {
		var got []string
		for _, n := range []string{"pc-security", "pc-reboot", "pc-failed", "pc-old", "pc-none", "pc-ok", "=cmd|evil"} {
			if strings.Contains(body, ">"+n+"<") {
				got = append(got, n)
			}
		}
		return strings.Join(got, ",")
	}
	for _, c := range []struct{ show, want string }{
		{"", "pc-security,pc-reboot,pc-failed,pc-old,pc-none,pc-ok,=cmd|evil"},
		{"missing", "pc-security,pc-reboot,=cmd|evil"},
		{"security", "pc-security,=cmd|evil"},
		{"reboot", "pc-reboot"},
		{"failed", "pc-failed"},
		{"stale", "pc-old,pc-none"},
		{"junk", "pc-security,pc-reboot,pc-failed,pc-old,pc-none,pc-ok,=cmd|evil"},
	} {
		r := admin.get("/updates?show=" + c.show)
		if r.code != 200 {
			t.Fatalf("/updates?show=%s: %d", c.show, r.code)
		}
		if got := has(r.body); got != c.want {
			t.Errorf("/updates?show=%s lists %s, want %s", c.show, got, c.want)
		}
		// The device list filter gives the same devices (an unknown value = no filter).
		if got := has(admin.get("/devices?updates=" + c.show).body); got != c.want {
			t.Errorf("/devices?updates=%s lists %s, want %s", c.show, got, c.want)
		}
	}
	// Cards on the Updates page and on the overview: missing 3, security 2,
	// restart 1, failed 1, stale 2.
	for _, p := range []string{"/updates", "/"} {
		b := admin.get(p).body
		for show, n := range map[string]string{"missing": "3", "security": "2", "reboot": "1", "failed": "1", "stale": "2"} {
			if !strings.Contains(b, `href="/updates?show=`+show+`"><span class="si">`) || !cardCount(b, show, n) {
				t.Errorf("%s: card %s should count %s", p, show, n)
			}
		}
	}

	// CSV: the filtered list, formulas neutralised, the export audited.
	r := admin.get("/updates?show=security&format=csv")
	rows, err := csv.NewReader(strings.NewReader(r.body)).ReadAll()
	if err != nil || len(rows) != 3 || rows[0][0] != "id" {
		t.Fatalf("CSV: %v %q", err, r.body)
	}
	var sawForeign bool
	for _, row := range rows[1:] {
		if row[2] == "'=cmd|evil" {
			sawForeign = true
		}
		if strings.HasPrefix(row[1], "=") || strings.HasPrefix(row[2], "=") {
			t.Fatalf("formula not neutralised: %q", row)
		}
	}
	if !sawForeign {
		t.Fatalf("CSV rows: %q", rows)
	}
	r = admin.get("/updates?show=failed&format=csv")
	if !strings.Contains(r.body, "0x80244022") || strings.Contains(r.body, ",=HYPERLINK") {
		t.Fatalf("failed CSV: %q", r.body)
	}
	if !e.audited(t, "updates.export") {
		t.Fatal("CSV export not audited")
	}

	// A technician of "Lab" sees only Lab's devices, also in the CSV and the counts.
	tech := e.signedInFor(t, admin, "tech29", lab, "192.168.1.11")
	if got := has(tech.get("/updates?show=security").body); got != "pc-security" {
		t.Fatalf("technician sees %s", got)
	}
	if b := tech.get("/updates?format=csv").body; strings.Contains(b, "evil") || !strings.Contains(b, "pc-ok") {
		t.Fatalf("technician CSV: %q", b)
	}
	if !cardCount(tech.get("/").body, "security", "1") {
		t.Fatal("technician overview counts another customer's device")
	}
	if got := has(tech.get("/devices?updates=missing").body); got != "pc-security,pc-reboot" {
		t.Fatalf("technician device list: %s", got)
	}
	_ = none
}

// cardCount reports whether the card linking to show= holds the number n.
func cardCount(body, show, n string) bool {
	i := strings.Index(body, `href="/updates?show=`+show+`"><span class="si">`)
	if i < 0 {
		return false
	}
	rest := body[i:]
	j := strings.Index(rest, "<b>")
	k := strings.Index(rest, "</b>")
	return j >= 0 && k > j && rest[j+3:k] == n
}
