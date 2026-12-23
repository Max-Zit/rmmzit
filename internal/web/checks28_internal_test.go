package web

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/proto"
	"github.com/max-zit/rmmzit/internal/store"
)

// Two real advisories that list several packages of one Debian release: the
// fixed version of another package must not be shown.
func TestOSVFixIsOfThePackage(t *testing.T) {
	db := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"id":"DEBIAN-CVE-2023-45853","affected":[
			{"package":{"name":"zlib","ecosystem":"Debian:13"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1:1.3.dfsg-2"}]}]},
			{"package":{"name":"zlib","ecosystem":"Debian:12"},"ranges":[{"events":[{"introduced":"0"}]}]},
			{"package":{"name":"minizip","ecosystem":"Debian:12"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"1.1-8+deb12u1"}]}]}]}`))
	}))
	defer db.Close()
	s := &Server{OSVURL: db.URL, log: slog.New(slog.DiscardHandler)}
	d, err := s.fetchOSVDetail(context.Background(), "DEBIAN-CVE-2023-45853")
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[[2]string]string{{"Debian:12", "zlib"}: "", {"Debian:12", "minizip"}: "1.1-8+deb12u1", {"Debian:13", "zlib"}: "1:1.3.dfsg-2"} {
		if got := d.Fixed[osvFixKey(k[0], k[1])]; got != want {
			t.Errorf("%v: %q, want %q", k, got, want)
		}
	}
	if !d.Pkg || !d.Ranges {
		t.Error("the detail must say what it holds")
	}
}

func TestServiceAndNameLists(t *testing.T) {
	if got := serviceLines("MICROS CAL Client\r\nMySQL\r\n\r\n Oracle Hospitality Simphony Service Host \r\nSpooler, MSSQL$X; W3SVC\nMySQL"); !slices.Equal(got,
		[]string{"MICROS CAL Client", "MySQL", "Oracle Hospitality Simphony Service Host", "Spooler", "MSSQL$X", "W3SVC"}) {
		t.Errorf("services: %q", got)
	}
	if got := textLines("Microsoft Edge\nC# Tools, Inc.\n"); !slices.Equal(got, []string{"Microsoft Edge", "C# Tools, Inc."}) {
		t.Errorf("names: %q", got)
	}
}

func TestAnyServiceRule(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	seen := now.Add(-20 * time.Second)
	looked := now.Add(-time.Minute)
	m := defaultMonitoring()
	m.WatchServices = []string{"spooler"}
	st := store.MonitorState{ID: 1, Connected: true, LastSeen: &seen, StoppedAuto: []string{"Spooler"}, StoppedAt: &looked,
		StoppedServices: map[string]time.Time{"Spooler": looked.Add(-time.Hour), "W3SVC": looked.Add(-10 * time.Minute), "Late": looked.Add(-5 * time.Minute), "GoogleUpdaterService": looked.Add(-time.Hour)}}
	conds, _ := evaluate(m, []store.MonitorState{st}, now)
	if len(conds) != 1 {
		t.Fatalf("the rule is off: %+v", conds)
	}
	m.AnyService, m.IgnoreServices = true, defaultIgnoreServices
	k := kinds(first(evaluate(m, []store.MonitorState{st}, now)))
	if len(k) != 2 || k["service/Spooler"].Severity != "critical" || k["service/W3SVC"].Severity != "warning" {
		t.Fatalf("alerts: %+v", k)
	}
	if serviceIgnored([]string{"*", " "}, "Spooler") {
		t.Error("a lone * must not switch the rule off")
	}
}

func first(c []store.Condition, _ map[int64]bool) []store.Condition { return c }

func TestCheckState(t *testing.T) {
	for _, c := range []struct {
		res    proto.ScriptResult
		err    error
		state  string
		detail string
	}{
		{proto.ScriptResult{Output: "all good\n"}, nil, "ok", "all good"},
		{proto.ScriptResult{ExitCode: 1, Output: "3 errors"}, nil, "warning", "3 errors"},
		{proto.ScriptResult{ExitCode: 2}, nil, "critical", ""},
		{proto.ScriptResult{ExitCode: 3}, nil, "unknown", ""},
		{proto.ScriptResult{ExitCode: -1}, nil, "unknown", ""},
		{proto.ScriptResult{ExitCode: 0, TimedOut: true}, nil, "unknown", "no result within 60 seconds"},
		{proto.ScriptResult{}, errors.New("no shell"), "unknown", "no shell"},
	} {
		if s, _, d := checkState(c.res, c.err, 60); s != c.state || d != c.detail {
			t.Errorf("%+v: %s %q", c, s, d)
		}
	}
	if validScriptRules([]ScriptRule{{ScriptID: 1, Minutes: 5}, {ScriptID: 1, Minutes: 10}}) == nil || validScriptRules([]ScriptRule{{ScriptID: 1, Minutes: 1}}) == nil {
		t.Error("a script twice, or every minute, must be refused")
	}
}

// The list of stopped services is sent when it is empty too, or the last
// alert would never close.
func TestEmptyStoppedListIsSent(t *testing.T) {
	b, _ := json.Marshal(proto.Metrics{StoppedAuto: []string{}, StoppedServices: []string{}})
	var m proto.Metrics
	if err := json.Unmarshal(b, &m); err != nil || m.StoppedAuto == nil || m.StoppedServices == nil {
		t.Fatalf("%s", b)
	}
	if b, _ = json.Marshal(proto.Metrics{}); string(b) != `{"cpu":0,"mem_total":0,"mem_used":0,"disks":null}` {
		t.Fatalf("not collected must stay out: %s", b)
	}
}
