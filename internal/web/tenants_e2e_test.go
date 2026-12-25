package web_test

import (
	"context"
	"fmt"
	"math/rand"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/max-zit/rmmzit/internal/store"
)

// Every route of the console and the API, taken from the source code, is
// called by the users of one customer with the IDs of another one: reading
// must show nothing of it, writing must change no row of it, and a refusal
// must stay one when the database fails in the middle. A new route is
// covered without a change here.
//
// The run in CI is short; a longer one:
//
//	RMMZIT_TENANTS=10 go test ./internal/web -run TestTenants -timeout 60m

var bCanary = regexp.MustCompile(`BCAN[A-Za-z_-]*`)

// more is how much longer than usual to run.
func more() int {
	n, _ := strconv.Atoi(os.Getenv("RMMZIT_TENANTS"))
	return max(n, 1)
}

// findings reports a finding once per kind.
type findings struct {
	t    *testing.T
	seen map[string]bool
}

func (f *findings) add(kind, detail string) {
	f.t.Helper()
	if f.seen == nil {
		f.seen = map[string]bool{}
	}
	if !f.seen[kind] {
		f.seen[kind] = true
		f.t.Errorf("%s\n    %s", kind, detail)
	}
}

// needs a listener or files the tests do not have.
var tenantsSkip = map[string]bool{"/settings/certificate": true, "/settings/certificate/renew": true, "/settings/diagnostics/zip": true, "/logout": true}

func skipRoute(r route) bool {
	return tenantsSkip[r.pat] || strings.HasPrefix(r.pat, "/setup") || strings.HasPrefix(r.pat, "/login") || strings.HasPrefix(r.pat, "/downloads") || strings.HasPrefix(r.pat, "/docs")
}

var numberRE = regexp.MustCompile(`/\d+`)

func pathKey(p string) string    { return numberRE.ReplaceAllString(p, "/#") }
func patternKey(p string) string { return paramRE.ReplaceAllString(p, "#") }

func TestTenantsRead(t *testing.T) {
	w := newWorld(t)
	web, api := loadRoutes(t)
	f := &findings{t: t}
	if r := w.admin.get("/devices/3"); r.code != 200 || !strings.Contains(r.body, "BCAN") {
		t.Fatalf("the test sees nothing: an administrator gets %d for a device of the other customer", r.code)
	}
	total, shown := 0, map[string]bool{}
	urls := func(r route, values []string) []string {
		out := r.paths(6 * min(more(), 2))
		base := r.paths(3)
		for _, q := range r.queries {
			for _, v := range values {
				out = append(out, base[len(base)-1]+"?"+url.Values{q: {v}}.Encode())
			}
		}
		return out
	}
	look := func(who string, r route, p string, x resp) {
		total++
		if x.code == 200 {
			shown[r.pat] = true
		}
		if m := bCanary.FindString(x.body); m != "" && !strings.Contains(p, m) {
			f.add("READ "+who+" "+r.pat, p+" shows "+m)
		}
		if x.code >= 500 && x.code != 502 && x.code != 503 && x.code != 504 {
			f.add("ERROR "+who+" "+r.pat, fmt.Sprintf("%s: %d", p, x.code))
		}
	}
	for _, r := range web {
		if r.method != "GET" || skipRoute(r) {
			continue
		}
		for who, c := range map[string]*client{"technician": w.techA, "read-only": w.readA} {
			for _, p := range urls(r, []string{"2", "3", "customer:2", "site:3", "device:3", "tag:2", "all", "csv", "BCA"}) {
				look(who, r, p, c.get(p))
			}
		}
	}
	for _, r := range api {
		if r.method != "GET" || strings.HasSuffix(r.pat, "/stream") {
			continue
		}
		for who, tok := range map[string]string{"technician token": w.tokTech, "read-only token": w.tokRead} {
			for _, p := range urls(r, []string{"2", "3", "BCA", "all"}) {
				look(who, r, p, w.techA.api("GET", p, tok, ""))
			}
		}
	}
	if len(shown) < 50 {
		t.Errorf("only %d routes answered with a page: the test does not test much", len(shown))
	}
	t.Logf("%d requests, %d routes with a page", total, len(shown))
}

// harvest collects the forms of all pages c can open, by their address.
func (w *world) harvest(c *client, web []route) map[string][]form {
	out := map[string][]form{}
	for _, r := range web {
		if r.method != "GET" || skipRoute(r) {
			continue
		}
		for _, p := range r.paths(4) {
			x := c.get(p)
			if x.code != 200 {
				continue
			}
			for _, fo := range forms(x.body, p) {
				a, _, _ := strings.Cut(fo.action, "?")
				if k := pathKey(a); len(out[k]) < 20 {
					out[k] = append(out[k], fo)
				}
			}
		}
	}
	return out
}

func TestTenantsWrite(t *testing.T) {
	w := newWorld(t)
	web, _ := loadRoutes(t)
	seeds := w.harvest(w.admin, web)
	f := &findings{t: t}
	total, works := 0, map[string]bool{}
	// The administrator, who only shows that the forms do something, comes
	// after everybody else: some of these requests start work that goes on in
	// the background and would be taken for that of the next request.
	for n := range 2 * len(web) {
		i, last := n%len(web), n >= len(web)
		r := web[i]
		if r.method != "POST" || skipRoute(r) {
			continue
		}
		rng := rand.New(rand.NewSource(int64(i))) // the same every time
		for _, who := range []struct {
			name, sec string
			c         *client
			tries     int
		}{{"technician", w.secA, w.techA, 2 * more()}, {"read-only", w.secR, w.readA, more()}, {"administrator", w.secAdm, w.admin, 3}} {
			control := who.name == "administrator"
			if control != last {
				continue
			}
			cookies := map[string]string{}
			for k, v := range who.c.cookies {
				cookies[k] = v
			}
			for _, p := range r.paths(4) {
				for range who.tries {
					if control && works[r.pat] {
						break
					}
					v := w.randomForm(rng, r, seeds[patternKey(r.pat)])
					w.fresh(v, who.sec)
					x := who.c.do("POST", p, v, nil)
					total++
					all := w.changes()
					for _, ch := range realChanges(all) {
						at := fmt.Sprintf("%s %s: %d; %v → %v", p, v.Encode(), x.code, ch.Old, ch.New)
						own := strings.HasPrefix(r.pat, "/account")
						switch {
						case control:
							works[r.pat] = true
						case w.touchesB(ch):
							f.add("WRITE to the other customer: "+who.name+" "+r.pat+" "+ch.Op+" "+ch.Table, at)
						case who.name == "read-only" && !own:
							f.add("WRITE by a read-only user: "+r.pat+" "+ch.Op+" "+ch.Table, at)
						case !own && adminTables[ch.Table]:
							f.add("WRITE to a table of administrators: "+r.pat+" "+ch.Op+" "+ch.Table, at)
						}
					}
					if m := bCanary.FindString(x.body); m != "" && !control && !strings.Contains(v.Encode(), m) {
						f.add("READ through a form: "+who.name+" "+r.pat, p+" "+v.Encode()+" shows "+m)
					}
					if len(all) > 0 {
						w.undo()
						for k, v := range cookies {
							who.c.cookies[k] = v
						}
					}
				}
			}
		}
	}
	if len(works) < 50 {
		t.Errorf("only %d routes changed something for an administrator: the test does not test much", len(works))
	}
	t.Logf("%d requests, %d routes with an effect for an administrator", total, len(works))
}

var adminTables = map[string]bool{"settings": true, "users": true, "scripts": true, "software_packages": true, "api_tokens": true,
	"fullzit_connections": true, "custom_fields": true, "script_schedules": true, "user_customers": true}

// failNth makes the n-th query of a request fail, or all from it on.
type failNth struct {
	count, at atomic.Int64
	rest      atomic.Bool
}

func (q *failNth) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.Contains(d.SQL, "zz_") {
		return ctx
	}
	n, at := q.count.Add(1), q.at.Load()
	if at > 0 && (n == at || n > at && q.rest.Load()) {
		c, cancel := context.WithDeadline(ctx, time.Unix(1, 0))
		cancel()
		return c
	}
	return ctx
}

func (*failNth) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func TestTenantsFailingQueries(t *testing.T) {
	q := &failNth{}
	store.Tracer = q
	defer func() { store.Tracer = nil }()
	w := newWorld(t)
	web, _ := loadRoutes(t)
	seeds := w.harvest(w.admin, web)
	f := &findings{t: t}
	total := 0
	// Objects of the other customer.
	foreign := strings.NewReplacer("{id}", "3", "{cid}", "2", "{pid}", "4", "{tid}", "9", "{jid}", "3", "{rid}", "3", "{gid}", "2", "{sid}", "1", "{lid}", "3", "{name}", "x", "{page}", "x")
	for i, r := range web {
		if skipRoute(r) || r.pat == "/lang" {
			continue
		}
		rng := rand.New(rand.NewSource(int64(i)))
		p := foreign.Replace(r.pat)
		for _, who := range []struct {
			name, sec string
			c         *client
		}{{"technician", w.secA, w.techA}, {"read-only", w.secR, w.readA}} {
			v := url.Values{}
			if r.method == "POST" {
				v = w.randomForm(rng, r, seeds[patternKey(r.pat)])
			}
			run := func(at int64, rest bool) (resp, []change) {
				w.fresh(v, who.sec)
				cookies := map[string]string{}
				for k, v := range who.c.cookies {
					cookies[k] = v
				}
				q.count.Store(0)
				q.rest.Store(rest)
				q.at.Store(at)
				var x resp
				if r.method == "GET" {
					x = who.c.get(p)
				} else {
					x = who.c.do("POST", p, v, nil)
				}
				q.at.Store(0)
				total++
				all := w.changes()
				if len(all) > 0 {
					w.undo()
				}
				for k, v := range cookies {
					who.c.cookies[k] = v
				}
				return x, realChanges(all)
			}
			run(0, false)
			queries := min(q.count.Load(), int64(12*more()))
			for at := int64(1); at <= queries; at++ {
				for _, rest := range []bool{false, true} {
					x, changed := run(at, rest)
					where := fmt.Sprintf("%s %s, query %d fails (and the rest: %v): %d", p, v.Encode(), at, rest, x.code)
					if m := bCanary.FindString(x.body); m != "" && !strings.Contains(v.Encode(), m) {
						f.add("READ "+who.name+" "+r.pat, where+" shows "+m)
					}
					if r.kind == "admin" && x.code == 200 {
						f.add("OPEN to a "+who.name+" user: "+r.pat, where)
					}
					for _, ch := range changed {
						if w.touchesB(ch) || r.kind == "admin" || who.name == "read-only" && !strings.HasPrefix(r.pat, "/account") {
							f.add("WRITE "+who.name+" "+r.pat+" "+ch.Op+" "+ch.Table, where)
						}
					}
				}
			}
		}
	}
	t.Logf("%d requests", total)
}
