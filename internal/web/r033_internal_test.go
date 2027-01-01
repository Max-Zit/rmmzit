package web

import (
	"bufio"
	"context"
	"encoding/csv"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// pickySMTP takes messages and answers RCPT by address; it returns the
// recipients of every message.
func pickySMTP(t *testing.T, answer func(addr string) string) (EmailSettings, <-chan []string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got := make(chan []string, 10)
	serve := func(c net.Conn) {
		defer c.Close()
		r := bufio.NewReader(c)
		w := func(s string) { _, _ = c.Write([]byte(s + "\r\n")) }
		w("220 test")
		var to []string
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			line = strings.TrimSpace(line)
			if inData {
				if line == "." {
					inData = false
					got <- to
					w("250 queued")
				}
				continue
			}
			switch cmd := strings.ToUpper(line); {
			case strings.HasPrefix(cmd, "RCPT TO:"):
				addr := strings.Trim(line[len("RCPT TO:"):], "<>")
				a := answer(addr)
				if strings.HasPrefix(a, "2") {
					to = append(to, addr)
				}
				w(a)
			case cmd == "DATA":
				inData = true
				w("354 go")
			case cmd == "QUIT":
				w("221 bye")
				return
			default:
				w("250 ok")
			}
		}
	}
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	host, port, _ := net.SplitHostPort(l.Addr().String())
	n, _ := strconv.Atoi(port)
	return EmailSettings{Host: host, Port: n, Security: "none", From: "rmm@example.com"}, got
}

// One refused recipient does not keep the email from the others; nobody
// accepted is an error (the callers try again then).
func TestMailRefusedRecipient(t *testing.T) {
	e, got := pickySMTP(t, func(a string) string {
		switch a {
		case "gone@example.com":
			return "550 no such user"
		case "bye@example.com":
			return "421 closing"
		}
		return "250 ok"
	})
	to := []string{"a@example.com", "gone@example.com", "b@example.com"}
	refused, err := sendMailParts(context.Background(), e, to, time.Now(), "S", "B", "")
	if err != nil || len(refused) != 1 || refused[0].Addr != "gone@example.com" || refused[0].Temporary {
		t.Fatalf("refused %+v, %v", refused, err)
	}
	if r := <-got; strings.Join(r, " ") != "a@example.com b@example.com" {
		t.Fatalf("sent to %v", r)
	}
	if err := testServer().mail(e, []string{"gone@example.com"}, "S", "B", ""); err == nil || !strings.Contains(err.Error(), "no such user") {
		t.Fatalf("nobody got it: %v", err)
	}
	if err := testServer().mail(e, []string{"a@example.com", "bye@example.com"}, "S", "B", ""); err == nil {
		t.Fatal("the server ended the session: nobody got the message")
	}
	select {
	case r := <-got:
		t.Fatalf("sent to %v", r)
	default:
	}
}

// A recipient refused only for now gets the message later, the others do not
// get it twice.
func TestMailRefusedForNow(t *testing.T) {
	old := mailRetryWaits
	mailRetryWaits = []time.Duration{20 * time.Millisecond, 20 * time.Millisecond}
	tries := 0
	env := newRestartEnv(t)
	e, got := pickySMTP(t, func(a string) string {
		if a == "grey@example.com" {
			if tries++; tries < 3 {
				return "451 try again later"
			}
		}
		return "250 ok"
	})
	if err := env.srv.SaveEmail(env.ctx, e); err != nil {
		t.Fatal(err)
	}
	if err := env.srv.mail(e, []string{"a@example.com", "grey@example.com"}, "S", "B", ""); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"a@example.com", "grey@example.com"} {
		select {
		case r := <-got:
			if strings.Join(r, " ") != want {
				t.Fatalf("sent to %v, want %s", r, want)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("no message to %s", want)
		}
	}
	mailRetryWaits = old
}

// After a change of the mail settings nothing is tried again with the old ones.
func TestMailRetryOtherSettings(t *testing.T) {
	old := mailRetryWaits
	defer func() { mailRetryWaits = old }()
	mailRetryWaits = []time.Duration{time.Millisecond}
	env := newRestartEnv(t)
	e, got := pickySMTP(t, func(string) string { return "250 ok" })
	env.srv.retryRefused(e, []string{"a@example.com"}, time.Now(), "S", "B", "") // no settings saved
	select {
	case r := <-got:
		t.Fatalf("sent to %v", r)
	default:
	}
}

// mail is sendMail for the tests: only the error.
func (s *Server) mail(e EmailSettings, to []string, subject, text, html string) error {
	_, err := s.sendMail(context.Background(), e, to, subject, text, html)
	return err
}

func testServer() *Server { return &Server{log: slog.New(slog.NewTextHandler(io.Discard, nil))} }

// A site deleted while somebody saves it: not found, not a server error.
func TestSiteDeletedMeanwhile(t *testing.T) {
	e := newRestartEnv(t)
	c, _ := e.st.CreateCustomer(e.ctx, "Acme", "")
	id, _ := e.st.CreateSite(e.ctx, c, "HQ", "", "")
	x, err := e.st.Site(e.ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if err := e.st.DeleteSite(e.ctx, id); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/sites/1", nil)
	r = r.WithContext(context.WithValue(r.Context(), ctxUser, &store.User{ID: 1, Username: "u", Role: store.RoleAdmin}))
	w := httptest.NewRecorder()
	e.srv.showSite(w, r, http.StatusBadRequest, &siteData{Site: x}, "Not found.")
	if w.Code != http.StatusNotFound {
		t.Fatalf("status %d", w.Code)
	}
}

// What leaves the console as a file: no scripts, output, registry values,
// formulas.
func TestAuditRow(t *testing.T) {
	for _, c := range []struct{ action, detail, want string }{
		{"script.run", "ran powershell script #4 on \"PC\": exit code 0\n--- script ---\nsecret body\n--- output ---\nsecret out", `ran powershell script #4 on "PC": exit code 0 (script not included)`},
		{"task.done", "did it\n--- output ---\nsecret out", "did it (script not included)"},
		{"registry.set", `HKLM\SOFTWARE\X\Key on "PC": REG_SZ secret → REG_SZ secret2`, `HKLM\SOFTWARE\X\Key (value not included)`},
		{"registry.set", `odd secret`, `(value not included)`},
		{"login", "=cmd()", "'=cmd()"},
	} {
		if got := auditRow(&store.AuditEntry{ID: 1, Action: c.action, Detail: c.detail})[5]; got != c.want {
			t.Errorf("%s: %q, want %q", c.action, got, c.want)
		}
	}
}

// Days, target and export of the audit log, more than one part long.
func TestAuditSearchAndExport(t *testing.T) {
	e := newRestartEnv(t)
	day := func(d, hour int) time.Time { return time.Date(2026, 12, d, hour, 30, 0, 0, time.Local) }
	add := func(at time.Time, target, detail string) {
		e.setNow(at)
		if err := e.st.Audit(e.ctx, "pera", "10.0.0.1", "test", target, detail); err != nil {
			t.Fatal(err)
		}
	}
	add(day(1, 0), "device:1", "first")
	add(day(2, 23), "device:12", "second")
	add(day(3, 0), "device:1", "third")
	run := func(query string) [][]string {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/audit.csv?"+query, nil)
		r = r.WithContext(context.WithValue(r.Context(), ctxUser, &store.User{ID: 1, Username: "admin", Role: store.RoleAdmin}))
		w := httptest.NewRecorder()
		e.srv.handleAuditCSV(w, r)
		rows, err := csv.NewReader(w.Body).ReadAll()
		if err != nil || w.Code != http.StatusOK || len(rows) == 0 || rows[0][0] != "id" {
			t.Fatalf("%s: %d %v %v", query, w.Code, err, rows)
		}
		return rows[1:]
	}
	details := func(rows [][]string) string {
		var d []string
		for _, r := range rows {
			d = append(d, r[5])
		}
		return strings.Join(d, ",")
	}
	for query, want := range map[string]string{
		"target=device:1":                            "third,first", // not device:12
		"from=2026-12-02&to=2026-12-02":              "second",      // the whole day
		"to=2026-12-02&q=pera":                       "second,first",
		"from=2026-12-03&target=device:1":            "third",
		"from=2026-12-04&to=2026-12-01":              "",
		"target=user:x&from=nonsense&to=2026-12-01":  "first", // what is not valid does not count
		"q=" + strings.Repeat("%C5%BE", 150):         "",
		"q=%00&to=2026-12-01&target=device%3A%2B001": "first",
	} {
		if got := details(run(query)); got != want {
			t.Errorf("%s: %q, want %q", query, got, want)
		}
	}
	es, err := e.st.AuditEntries(e.ctx, store.AuditFilter{Query: "audit.export", Limit: 50})
	if err != nil || len(es) != 8 || es[0].Username != "admin" {
		t.Fatalf("exports in the log: %d %v", len(es), err)
	}
	e.sql(`INSERT INTO audit_log(at, username, ip, action, target, detail, prev_hash, hash)
		SELECT '2026-11-01'::timestamptz, 'many', '', 'x', 'device:77', n::text, '', '' FROM generate_series(1, 2000) n`)
	rows := run("target=device:77")
	if len(rows) != 2000 || rows[0][5] != "2000" || rows[1999][5] != "1" {
		t.Fatalf("%d rows", len(rows))
	}
}

// A very long target of an old version (a sign-in with a name of 10 KB) does
// not stop the migration that adds the index, and is still found.
func TestAuditLongTarget(t *testing.T) {
	e := newRestartEnv(t)
	long := ""
	for i := 0; len(long) < 10000; i++ {
		long += strconv.FormatInt(int64(i)*7919*104729, 36)
	}
	e.sql(`INSERT INTO audit_log(at, username, ip, action, target, detail, prev_hash, hash) VALUES(now(), 'x', '', 'login.failed', $1, '', '', '')`, "user:"+long)
	e.sql(`REINDEX INDEX audit_log_target`)
	l, err := e.st.AuditEntries(e.ctx, store.AuditFilter{Target: "user:" + long})
	if err != nil || len(l) != 1 {
		t.Fatalf("%d entries, %v", len(l), err)
	}
}

// Requests that wait for an administrator: the first email at once, the
// others together, none is lost.
func TestWaitingMail(t *testing.T) {
	old := waitingMailEvery
	waitingMailEvery = 300 * time.Millisecond
	defer func() { waitingMailEvery = old }()
	e := newRestartEnv(t)
	m, got := pickySMTP(t, func(string) string { return "250 ok" })
	if err := e.srv.SaveEmail(e.ctx, m); err != nil {
		t.Fatal(err)
	}
	mon := defaultMonitoring()
	mon.Recipients = []string{"it@example.com"}
	if err := e.st.SetSetting(e.ctx, settingMonitoring, mon); err != nil {
		t.Fatal(err)
	}
	for i := range 3 {
		e.srv.noteWaiting(e.ctx, "request "+strconv.Itoa(i))
	}
	for range 2 {
		select {
		case <-got:
		case <-time.After(10 * time.Second):
			t.Fatal("an email is missing")
		}
	}
	select {
	case <-got:
		t.Fatal("more than two emails")
	case <-time.After(700 * time.Millisecond):
	}
	e.srv.waiting.mu.Lock()
	busy := e.srv.waiting.timer
	e.srv.waiting.mu.Unlock()
	if busy {
		t.Fatal("the next request would wait")
	}
	e.srv.noteWaiting(e.ctx, "later")
	select {
	case <-got:
	case <-time.After(10 * time.Second):
		t.Fatal("no email for a later request")
	}
}

// Text that is no UTF-8 is a bad request, not an error of the database.
func TestBadUTF8(t *testing.T) {
	h := noNUL(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	for path, want := range map[string]int{"/devices?q=%FF": 400, "/devices?q=%C5%BE": 200} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != want {
			t.Errorf("%s: %d", path, w.Code)
		}
	}
	v := parseDeviceView(httptest.NewRequest(http.MethodGet, "/devices?q="+strings.Repeat("a", 99)+"%C5%BE", nil))
	if v.Q != strings.Repeat("a", 99) {
		t.Errorf("cut in a character: %q", v.Q)
	}
}

// Two administrators take the role from each other at the same moment: one
// of them stays.
func TestLastAdministrator(t *testing.T) {
	e := newRestartEnv(t)
	for round := range 10 {
		var ids []int64
		for _, n := range []string{"a", "b"} {
			name := n + strconv.Itoa(round)
			if _, err := e.st.CreateUser(e.ctx, store.NewUser{Username: name, Password: "long password 123", Role: store.RoleAdmin, AllCustomers: true}); err != nil {
				t.Fatal(err)
			}
			ids = append(ids, e.userID(name))
		}
		done := make(chan error, 2)
		for _, id := range ids {
			go func() { done <- e.st.UpdateUser(e.ctx, id, "", store.RoleReadOnly, true, false, nil) }()
		}
		if err1, err2 := <-done, <-done; (err1 == nil) == (err2 == nil) {
			t.Fatalf("round %d: %v, %v", round, err1, err2)
		}
		e.sql(`UPDATE users SET role='readonly'`)
	}
}

func TestInParallel(t *testing.T) {
	start := time.Now()
	var list []func()
	for range 20 {
		list = append(list, func() { time.Sleep(50 * time.Millisecond) })
	}
	inParallel(10, list)
	if d := time.Since(start); d < 100*time.Millisecond || d > 900*time.Millisecond {
		t.Fatalf("20 waits of 50 ms, 10 at once: %v", d)
	}
}
