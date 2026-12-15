package web_test

import (
	"context"
	"net/url"
	"sort"
	"strings"
	"testing"
	"time"
)

// The device list sorts by name, date added and last seen (sort= in the
// URL, kept with the filters and in saved groups); without sort= or with
// an unknown value it keeps its order by customer, site and name.
func TestDeviceListSort(t *testing.T) {
	e := newEnv(t)
	admin, _ := e.setupAdmin("192.168.1.10")
	ctx := context.Background()
	// Added: bravo, alpha (shown as Zulu), charlie. Seen: bravo, then
	// charlie; Zulu never. Default order (by site): Zulu, bravo, charlie.
	bravo := e.device(t, "bravo", "Microsoft Windows 11 Pro")
	e.advance(time.Minute)
	alpha := e.device(t, "alpha", "Microsoft Windows 11 Pro")
	e.advance(time.Minute)
	charlie := e.device(t, "charlie", "Microsoft Windows 11 Pro")
	e.advance(time.Minute)
	_ = e.st.AgentSeen(ctx, bravo.ID, nil, "")
	e.advance(time.Minute)
	_ = e.st.AgentSeen(ctx, charlie.ID, nil, "")
	admin.post("/devices/"+itoa(alpha.ID)+"/name", "name", "Zulu")

	order := func(body string, marks ...string) string {
		t.Helper()
		type at struct {
			name string
			i    int
		}
		var got []at
		for _, m := range marks {
			i := strings.Index(body, m)
			if i < 0 {
				t.Fatalf("%q not in the list", m)
			}
			got = append(got, at{strings.Trim(m, "<>/a,"), i})
		}
		sort.Slice(got, func(a, b int) bool { return got[a].i < got[b].i })
		var names []string
		for _, x := range got {
			names = append(names, x.name)
		}
		return strings.Join(names, " ")
	}
	list := func(query string) string {
		t.Helper()
		return order(deviceTable(admin.get("/devices?"+query).body), ">Zulu</a>", ">bravo</a>", ">charlie</a>")
	}
	for sortBy, want := range map[string]string{
		"":                               "Zulu bravo charlie",
		"name":                           "bravo charlie Zulu",
		"-name":                          "Zulu charlie bravo",
		"added":                          "bravo Zulu charlie",
		"-added":                         "charlie Zulu bravo",
		"seen":                           "Zulu bravo charlie",
		"-seen":                          "charlie bravo Zulu",
		"nonsense":                       "Zulu bravo charlie",
		"name; DROP TABLE devices; --":   "Zulu bravo charlie",
		"d.id DESC":                      "Zulu bravo charlie",
		"(SELECT 1 FROM pg_sleep(0))":    "Zulu bravo charlie",
		"lower(d.hostname) DESC, d.id--": "Zulu bravo charlie",
	} {
		if got := list("sort=" + url.QueryEscape(sortBy)); got != want {
			t.Errorf("sort=%q: %s, want %s", sortBy, got, want)
		}
	}
	if ds, err := e.st.AllCustomers(ctx); err != nil || len(ds) == 0 {
		t.Fatal("the database was damaged by a sort value")
	}
	// With filters and search.
	if got := list("sort=-added&os=windows&q=windows"); got != "charlie Zulu bravo" {
		t.Errorf("sort with filters: %s", got)
	}

	// Column headers: a link per sortable column that keeps the filters,
	// the active one with an arrow and aria-sort, and the other way round.
	b := admin.get("/devices?os=windows&sort=name").body
	if !strings.Contains(b, `aria-sort="ascending"`) || !strings.Contains(b, "▲") {
		t.Fatal("no arrow on the sorted column")
	}
	for _, link := range []string{"os=windows&amp;sort=-name", "os=windows&amp;sort=-added", "os=windows&amp;sort=-seen"} {
		if !strings.Contains(b, link) {
			t.Errorf("no header link %s", link)
		}
	}
	if !strings.Contains(b, `name="sort" value="name"`) {
		t.Fatal("the search form loses the sort")
	}
	if b := admin.get("/devices?sort=-seen").body; !strings.Contains(b, `aria-sort="descending"`) || !strings.Contains(b, "sort=seen") {
		t.Fatal("descending header")
	}

	// CSV in the same order.
	csv := admin.get("/devices?sort=-added&format=csv").body
	if got := order(csv, ",Zulu,", ",bravo,", ",charlie,"); got != "charlie Zulu bravo" {
		t.Errorf("CSV order: %s", got)
	}
	if b := admin.get("/devices?sort=-added").body; !strings.Contains(b, "format=csv&amp;sort=-added") {
		t.Error("the CSV link loses the sort")
	}

	// A saved group keeps its sort; a header clicked in the group wins.
	r := admin.post("/device-groups", "os", "windows", "sort", "-added", "name", "Newest")
	if !strings.HasPrefix(r.loc, "/devices?group=") {
		t.Fatalf("group save: %d %s", r.code, r.loc)
	}
	gq := strings.TrimPrefix(r.loc, "/devices?")
	if got := list(gq); got != "charlie Zulu bravo" {
		t.Errorf("group: %s", got)
	}
	if got := list(gq + "&sort=name"); got != "bravo charlie Zulu" {
		t.Errorf("group with a header clicked: %s", got)
	}
	if got := list(gq + "&sort=bogus"); got != "charlie Zulu bravo" {
		t.Errorf("group with an unknown sort: %s", got)
	}
}
