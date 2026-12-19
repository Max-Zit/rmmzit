package web_test

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
	"github.com/max-zit/rmmzit/internal/web"
)

// An alert email that failed goes out again, at most every 10 minutes,
// only for open alerts of the last hour and only while alert emails are on (L3).
func TestAlertMailRetry(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if err := e.st.SetSetting(ctx, "email", web.EmailSettings{Host: "mail.test", Port: 25, Security: "none", From: "rmm@example.com"}); err != nil {
		t.Fatal(err)
	}
	m := e.srv.Monitoring(ctx)
	m.EmailOnOpen, m.Recipients = true, []string{"it@example.com"}
	if err := e.st.SetSetting(ctx, "monitoring", m); err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	fail := true
	var mails []string
	e.srv.SetAlertMailForTest(func(_ context.Context, _ web.EmailSettings, _ []string, subject, body string) error {
		mu.Lock()
		defer mu.Unlock()
		mails = append(mails, subject+"\n"+body)
		if fail {
			return errors.New("connection refused")
		}
		return nil
	})
	setFail := func(f bool) { mu.Lock(); fail = f; mu.Unlock() }
	sent := func() int { mu.Lock(); defer mu.Unlock(); return len(mails) }
	offline := func(name string) *store.Device {
		d := e.device(t, name, "Microsoft Windows 11 Pro")
		if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET connected=false, last_seen_at=$2 WHERE id=$1`, d.ID, e.clock().Add(-2*time.Hour)); err != nil {
			t.Fatal(err)
		}
		return d
	}
	failedAudits := func() int {
		var n int
		if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='alert.email.failed' AND detail LIKE '%sent again%'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	notified := func(d *store.Device) bool {
		var n bool
		if err := e.st.Pool().QueryRow(ctx, `SELECT notified FROM alerts WHERE device_id=$1 ORDER BY id DESC LIMIT 1`, d.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	// check runs the alert check after the clock moved and says whether it
	// sent an email again (waiting for it to finish).
	check := func(after time.Duration) bool {
		t.Helper()
		e.advance(after)
		before := sent()
		e.srv.CheckAlerts(ctx)
		if !e.srv.AlertMailRetryBusyForTest() && sent() == before {
			return false
		}
		waitFor(t, "email sent again", func() bool { return !e.srv.AlertMailRetryBusyForTest() })
		return true
	}

	a := offline("PC-MAIL")
	e.srv.CheckAlerts(ctx) // opens the alert; its first email fails
	waitFor(t, "first email", func() bool { return sent() == 1 })
	if check(time.Minute) {
		t.Fatal("sent again while the first email may still be under way")
	}
	if !check(2*time.Minute) || sent() != 2 || failedAudits() != 1 || notified(a) {
		t.Fatalf("first retry: %d mails, %d audit entries", sent(), failedAudits())
	}
	for _, step := range []time.Duration{time.Minute, 5 * time.Minute, 3*time.Minute + 59*time.Second} {
		if check(step) {
			t.Fatalf("sent again within 10 minutes (%v)", step)
		}
	}
	setFail(false)
	if !check(time.Second) || sent() != 3 || failedAudits() != 1 || !notified(a) {
		t.Fatalf("second retry: %d mails, %d audit entries, notified %v", sent(), failedAudits(), notified(a))
	}
	if mu.Lock(); !strings.Contains(mails[2], "PC-MAIL") || !strings.Contains(mails[2], "Device offline") {
		t.Fatalf("mail: %s", mails[2])
	}
	mu.Unlock()
	if check(20 * time.Minute) {
		t.Fatal("sent again after it went out")
	}

	// A resolved alert is not sent again.
	setFail(true)
	b := offline("PC-BACK")
	e.srv.CheckAlerts(ctx)
	waitFor(t, "first email of PC-BACK", func() bool { return sent() == 4 })
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET connected=true WHERE id=$1`, b.ID); err != nil {
		t.Fatal(err)
	}
	e.advance(time.Minute)
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET last_seen_at=$2 WHERE id=$1`, b.ID, e.clock()); err != nil {
		t.Fatal(err)
	}
	if check(0) || check(10*time.Minute) {
		t.Fatal("a resolved alert was sent again")
	}
	if _, err := e.st.Pool().Exec(ctx, `DELETE FROM devices WHERE id=$1`, b.ID); err != nil { // it would go offline again
		t.Fatal(err)
	}

	// Older than an hour, or alert emails off: not sent again.
	c := offline("PC-OLD")
	e.srv.CheckAlerts(ctx)
	waitFor(t, "first email of PC-OLD", func() bool { return sent() == 5 })
	if _, err := e.st.Pool().Exec(ctx, `UPDATE alerts SET opened_at=$2 WHERE device_id=$1`, c.ID, e.clock().Add(-61*time.Minute)); err != nil {
		t.Fatal(err)
	}
	if check(10 * time.Minute) {
		t.Fatal("an alert older than an hour was sent again")
	}
	// It is given up: one audit entry, and it counts as handled.
	givenUp := func() int {
		var n int
		if err := e.st.Pool().QueryRow(ctx, `SELECT count(*) FROM audit_log WHERE action='alert.email.failed' AND detail='alert email for 1 alert(s) given up'`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if givenUp() != 1 || !notified(c) {
		t.Fatalf("given up: %d audit entries, notified %v", givenUp(), notified(c))
	}
	if check(10*time.Minute) || givenUp() != 1 {
		t.Fatalf("given up again: %d audit entries", givenUp())
	}
	if _, err := e.st.Pool().Exec(ctx, `UPDATE alerts SET opened_at=$2, notified=false WHERE device_id=$1`, c.ID, e.clock().Add(-5*time.Minute)); err != nil {
		t.Fatal(err)
	}
	m.EmailOnOpen = false
	if err := e.st.SetSetting(ctx, "monitoring", m); err != nil {
		t.Fatal(err)
	}
	if check(0) {
		t.Fatal("sent again with alert emails off")
	}
	m.EmailOnOpen = true
	if err := e.st.SetSetting(ctx, "monitoring", m); err != nil {
		t.Fatal(err)
	}
	if !check(0) || sent() != 6 || failedAudits() != 2 {
		t.Fatalf("retry with alert emails on again: %d mails, %d audit entries", sent(), failedAudits())
	}

	// A device in a quiet maintenance window: not sent again.
	admin, _ := e.setupAdmin("192.168.1.10")
	kv := []string{"name", "Quiet", "maint_set", "1", "maint_quiet", "1", "maint_key", "w", "maint_time", "00:00", "maint_hours", "24"}
	for d := range 7 {
		kv = append(kv, "maint_day", "w:"+itoa(int64(d)))
	}
	customerPolicy(t, admin, c.CustomerID, kv...)
	if check(10 * time.Minute) {
		t.Fatal("sent again in a quiet maintenance window")
	}
}

// A first alert email that went out at the end of its time is still marked
// as sent (the mark has its own time), so it is not sent again.
func TestAlertMailMarkedAfterSlowSend(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	if err := e.st.SetSetting(ctx, "email", web.EmailSettings{Host: "mail.test", Port: 25, Security: "none", From: "rmm@example.com"}); err != nil {
		t.Fatal(err)
	}
	m := e.srv.Monitoring(ctx)
	m.EmailOnOpen, m.Recipients = true, []string{"it@example.com"}
	if err := e.st.SetSetting(ctx, "monitoring", m); err != nil {
		t.Fatal(err)
	}
	web.SetAlertMailTimeoutForTest(50 * time.Millisecond)
	t.Cleanup(func() { web.SetAlertMailTimeoutForTest(90 * time.Second) })
	// The mail server takes the whole time, then accepts the message.
	e.srv.SetAlertMailForTest(func(ctx context.Context, _ web.EmailSettings, _ []string, _, _ string) error {
		<-ctx.Done()
		return nil
	})
	d := e.device(t, "PC-SLOW", "Microsoft Windows 11 Pro")
	if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET connected=false, last_seen_at=$2 WHERE id=$1`, d.ID, e.clock().Add(-2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	e.srv.CheckAlerts(ctx)
	waitFor(t, "alert marked as emailed", func() bool {
		var n bool
		if err := e.st.Pool().QueryRow(ctx, `SELECT notified FROM alerts WHERE device_id=$1`, d.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	})
}

// Alerts opened while their email is skipped on purpose (alert emails off,
// or no mail server) are not emailed later when emails are switched on.
func TestAlertMailSkippedNotSentLater(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	var mu sync.Mutex
	sent := 0
	e.srv.SetAlertMailForTest(func(context.Context, web.EmailSettings, []string, string, string) error {
		mu.Lock()
		sent++
		mu.Unlock()
		return nil
	})
	m := e.srv.Monitoring(ctx)
	m.EmailOnOpen, m.Recipients = true, []string{"it@example.com"}
	if err := e.st.SetSetting(ctx, "monitoring", m); err != nil {
		t.Fatal(err)
	}
	notified := func(d *store.Device) bool {
		t.Helper()
		var n bool
		if err := e.st.Pool().QueryRow(ctx, `SELECT notified FROM alerts WHERE device_id=$1`, d.ID).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	offline := func(name string) *store.Device {
		d := e.device(t, name, "Microsoft Windows 11 Pro")
		if _, err := e.st.Pool().Exec(ctx, `UPDATE devices SET connected=false, last_seen_at=$2 WHERE id=$1`, d.ID, e.clock().Add(-2*time.Hour)); err != nil {
			t.Fatal(err)
		}
		return d
	}
	// No mail server.
	a := offline("PC-NOMAIL")
	e.srv.CheckAlerts(ctx)
	if !notified(a) {
		t.Fatal("alert without a mail server left for a later email")
	}
	// Alert emails off.
	if err := e.st.SetSetting(ctx, "email", web.EmailSettings{Host: "mail.test", Port: 25, Security: "none", From: "rmm@example.com"}); err != nil {
		t.Fatal(err)
	}
	m.EmailOnOpen = false
	if err := e.st.SetSetting(ctx, "monitoring", m); err != nil {
		t.Fatal(err)
	}
	b := offline("PC-OFF")
	e.srv.CheckAlerts(ctx)
	if !notified(b) {
		t.Fatal("alert with emails off left for a later email")
	}
	// Switched on: nothing old goes out.
	m.EmailOnOpen = true
	if err := e.st.SetSetting(ctx, "monitoring", m); err != nil {
		t.Fatal(err)
	}
	e.advance(5 * time.Minute)
	e.srv.CheckAlerts(ctx)
	// A retry starts (busy) within the check; wait for it to end.
	if e.srv.AlertMailRetryBusyForTest() {
		waitFor(t, "retry", func() bool { return !e.srv.AlertMailRetryBusyForTest() })
	}
	mu.Lock()
	defer mu.Unlock()
	if sent != 0 {
		t.Fatalf("%d old alert email(s) sent after emails were switched on", sent)
	}
}
