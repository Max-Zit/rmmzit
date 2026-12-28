package web_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/web"
)

// randomText does not compress, unlike a repeated letter.
func randomText(n int) string {
	var b strings.Builder
	x := uint32(1)
	for b.Len() < n {
		x = x*1664525 + 1013904223
		b.WriteByte('A' + byte(x>>24)%26)
	}
	return b.String()
}

// Texts of one device, however long, do not keep the alerts of the others
// from being stored.
func TestAlertsLongKey(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, b := e.device(t, "PC-A", "Microsoft Windows 11 Pro"), e.device(t, "PC-B", "Microsoft Windows 11 Pro")
	conds := []store.Condition{
		{DeviceID: b.ID, Kind: "firewall", Key: randomText(12000), Severity: "warning", Message: "one\r\ntwo\u2028three\x00" + randomText(9000)},
		{DeviceID: a.ID, Kind: "offline", Severity: "critical", Message: "x"},
	}
	opened, _, err := e.st.SyncAlerts(ctx, conds, nil, nil, nil)
	if err != nil || len(opened) != 2 {
		t.Fatalf("opened %d, %v", len(opened), err)
	}
	for _, x := range opened {
		if len(x.Key) > 500 || len(x.Message) > 2000 || strings.ContainsAny(x.Message, "\r\n\x00\u2028") {
			t.Fatalf("not cleaned: key %d, message %d %.40q", len(x.Key), len(x.Message), x.Message)
		}
	}
	// The same condition is the same alert in the next round.
	if o, r, err := e.st.SyncAlerts(ctx, conds, nil, nil, nil); err != nil || len(o)+len(r) != 0 {
		t.Fatalf("second round: %d opened, %d resolved, %v", len(o), len(r), err)
	}
}

// Data of one device the database refuses leaves only this device out, its
// open alerts stay, and after ten rounds administrators are told once.
func TestAlertsOneDeviceRefused(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	a, b := e.device(t, "PC-A", "Microsoft Windows 11 Pro"), e.device(t, "PC-B", "Microsoft Windows 11 Pro")
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := e.st.Pool().Exec(ctx, sql, args...); err != nil {
			t.Fatal(err)
		}
	}
	old := store.Condition{DeviceID: b.ID, Kind: "offline", Severity: "critical", Message: "old"}
	if _, _, err := e.st.SyncAlerts(ctx, []store.Condition{old}, nil, nil, nil); err != nil {
		t.Fatal(err)
	}
	exec(`CREATE FUNCTION zz_refuse() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		IF NEW.kind = 'firewall' THEN RAISE EXCEPTION 'refused' USING ERRCODE = '54000'; END IF; RETURN NEW; END $$`)
	exec(`CREATE TRIGGER zz_refuse BEFORE INSERT ON alerts FOR EACH ROW EXECUTE FUNCTION zz_refuse()`)
	opened, resolved, err := e.st.SyncAlerts(ctx, []store.Condition{
		{DeviceID: b.ID, Kind: "disk", Key: "C:", Severity: "warning"},
		{DeviceID: b.ID, Kind: "firewall", Key: "x", Severity: "warning"},
		{DeviceID: a.ID, Kind: "disk", Key: "C:", Severity: "warning"}}, nil, nil, nil)
	var skipped *store.AlertsSkipped
	if !errors.As(err, &skipped) || skipped.Devices[b.ID] == nil || len(skipped.Devices) != 1 {
		t.Fatalf("error %v", err)
	}
	if len(opened) != 1 || opened[0].DeviceID != a.ID || len(resolved) != 0 {
		t.Fatalf("opened %v, resolved %v", opened, resolved)
	}
	// Through the alert check: audited once, at the tenth round in a row.
	exec(`UPDATE devices SET connected=true, last_seen_at=$1, security='{"firewall":[{"profile":"Public","enabled":false}]}' WHERE id=$2`, e.clock(), b.ID)
	count := func() (n int) {
		t.Helper()
		if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='alert.store.failed' AND detail LIKE '%PC-B%'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	for range 9 {
		e.srv.CheckAlerts(ctx)
	}
	if n := count(); n != 0 {
		t.Fatalf("audited after 9 rounds: %d", n)
	}
	for range 5 {
		e.srv.CheckAlerts(ctx)
	}
	if n := count(); n != 1 {
		t.Fatalf("audit entries after 14 rounds: %d", n)
	}
}

// Lists and names an agent reports are limited when they are decoded.
func TestAgentFirewallLimits(t *testing.T) {
	fw := make([]proto.Firewall, 3000)
	for i := range fw {
		fw[i].Profile = randomText(5000) + "\n"
	}
	raw, _ := json.Marshal(proto.Heartbeat{Metrics: &proto.Metrics{Security: &proto.SecurityState{Firewall: fw}}})
	n, longest, err := web.DecodeFirewallForTest(raw)
	if err != nil || n > 16 || longest > 200 {
		t.Fatalf("%d profiles, longest name %d, %v", n, longest, err)
	}
}
