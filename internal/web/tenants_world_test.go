package web_test

import (
	"context"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"html"
	"math/rand"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/store"
)

// A server with two customers for tenants_e2e_test.go: customer A (id 1) and
// customer B (id 2), marked data (ACAN…, BCAN…) in every table, a technician
// and a read-only user of A, and a log of every changed row.

type world struct {
	*env
	t                        *testing.T
	admin, techA, readA      *client
	secA, secR, secAdm       string
	tokTech, tokRead, tokAdm string
	devA, devB               map[int64]bool
	siteB                    map[int64]bool
	custB                    int64
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func (w *world) sql(q string, args ...any) {
	w.t.Helper()
	if _, err := w.st.Pool().Exec(context.Background(), q, args...); err != nil {
		w.t.Fatalf("%v\n%s", err, q)
	}
}

func newWorld(t *testing.T) *world {
	e := newEnv(t)
	// Backups started in the background may outlive the test: no t.TempDir.
	dir, err := os.MkdirTemp("", "rmmzit-world")
	must(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	e.srv.DataDir = dir
	e.srv.TaskWait = time.Nanosecond // no device is online: nothing to wait for
	w := &world{env: e, t: t, devA: map[int64]bool{}, devB: map[int64]bool{}, siteB: map[int64]bool{}}
	ctx := context.Background()
	w.admin, w.secAdm = e.setupAdmin("192.168.1.10")
	a, err := e.st.CreateCustomer(ctx, "ACAN_cust", "ACAN_custnotes")
	must(t, err)
	b, err := e.st.CreateCustomer(ctx, "BCAN_cust", "BCAN_custnotes")
	must(t, err)
	w.custB = b
	w.admin.get("/policies") // default policies
	mk := func(cust int64, lab string) {
		for i := 1; i <= 2; i++ {
			site, err := e.st.CreateSite(ctx, cust, fmt.Sprintf("%s_site%d", lab, i), lab+"_addr", lab+"_sitenotes")
			must(t, err)
			if cust == b {
				w.siteB[site] = true
			}
			tok, err := e.st.CreateEnrollToken(ctx, site, lab+"_toklabel", "admin", 48*time.Hour, 5)
			must(t, err)
			host, osn := fmt.Sprintf("%s-HOST%d", lab, i), "windows"
			if i == 2 {
				osn = "linux"
			}
			pub := make([]byte, 32)
			copy(pub, host)
			d, err := e.st.EnrollDevice(ctx, tok, pub, host, "", osn, "0.29.1", "10.9.8.7")
			must(t, err)
			if cust == b {
				w.devB[d.ID] = true
			} else {
				w.devA[d.ID] = true
			}
			w.fill(d.ID, cust, lab)
		}
	}
	// scripts first: shared library
	now := e.clock()
	for i := 1; i <= 2; i++ {
		w.sql(`INSERT INTO scripts(name,description,shell,body,timeout,updated_by,updated_at) VALUES($1,'d','powershell','echo lib',60,'admin',$2)`, fmt.Sprintf("lib%d", i), now)
	}
	w.sql(`INSERT INTO custom_fields(scope,name,created_at) VALUES('device','fld',$1),('customer','cfld',$1)`, now)
	mk(a, "ACAN")
	mk(b, "BCAN")
	mkUser := func(name, role string, custs []int64, ip string) (*client, string) {
		_, err := e.st.CreateUser(ctx, store.NewUser{Username: name, Password: "initial password 1", Role: role, CustomerIDs: custs})
		must(t, err)
		w.sql(`UPDATE users SET must_change_password=false WHERE username=$1`, name)
		c := e.client(ip)
		c.post("/login", "username", name, "password", "initial password 1")
		r := c.get("/login/enroll")
		m := secretRE.FindStringSubmatch(r.body)
		if m == nil {
			t.Fatalf("%s: no enroll page %d %s", name, r.code, r.loc)
		}
		c.post("/login/enroll", "code", e.code(m[1]))
		if r := c.get("/devices"); r.code != 200 {
			t.Fatalf("%s: devices %d %s", name, r.code, r.loc)
		}
		return c, m[1]
	}
	w.techA, w.secA = mkUser("techa", "technician", []int64{a}, "192.168.1.21")
	w.readA, w.secR = mkUser("reada", "readonly", []int64{a}, "192.168.1.22")
	mkUser("BCAN_techb", "technician", []int64{b}, "192.168.1.23")
	tk := func(name, role string) string {
		us, err := e.st.Users(ctx)
		must(t, err)
		for _, u := range us {
			if u.Username == name {
				s, _, err := e.st.CreateAPIToken(ctx, u, "tok-"+name, role, 30)
				must(t, err)
				return s
			}
		}
		t.Fatal("no user")
		return ""
	}
	w.tokTech, w.tokRead, w.tokAdm = tk("techa", "technician"), tk("reada", "readonly"), tk("admin", "admin")
	tk("BCAN_techb", "technician")
	// Work of B's technician.
	for id := range w.devB {
		w.sql(`UPDATE device_tasks SET created_by='BCAN_techb' WHERE device_id=$1`, id)
	}
	for i, c := range []struct {
		cust int64
		lab  string
	}{{a, "ACAN"}, {b, "BCAN"}} {
		set := `{"software":{"required":[{"source":"winget","id":"X.Y","match":"` + c.lab + `_req"}],"blocked":[{"match":"` + c.lab + `_blk"}]},"automations":{"items":[]}}`
		w.sql(`INSERT INTO policies(name,description,settings,updated_by,updated_at,customer_id) VALUES($1,$2,$3,$4,$5,$6)`, c.lab+"_pol", c.lab+"_poldesc", set, c.lab+"_by", now, c.cust)
		w.sql(`INSERT INTO tags(name,created_by,created_at) VALUES($1,$2,$3)`, c.lab+"_tag", c.lab+"_by", now)
		w.sql(`INSERT INTO customer_field_values(field_id,customer_id,value) VALUES(2,$1,$2)`, c.cust, c.lab+"_cfv")
		_ = i
	}
	for id := range w.devA {
		w.sql(`INSERT INTO device_tags(device_id,tag_id) VALUES($1,1)`, id)
	}
	for id := range w.devB {
		w.sql(`INSERT INTO device_tags(device_id,tag_id) VALUES($1,2)`, id)
	}
	w.sql(`INSERT INTO policy_assignments(target_type,target_id,policy_id,assigned_by,assigned_at)
		SELECT 'site', s.id, p.id, 'x', now() FROM sites s JOIN policies p ON p.customer_id=s.customer_id AND p.name LIKE '%_pol' ON CONFLICT DO NOTHING`)
	w.sql(`INSERT INTO device_groups(name,filter,created_by,created_at) VALUES('ACAN_grp','{"q":"ACAN","f":{"Customer":1}}','techa',$1),('BCAN_grp','{"q":"BCAN_q","f":{"Customer":2}}','BCAN_techb',$1)`, now)
	w.sql(`INSERT INTO script_schedules(script_id,target,days,minute,created_by) VALUES(1,'{"customers":[1]}','{1}',60,'admin'),(2,'{"customers":[2]}','{1}',60,'admin')`)
	w.sql(`INSERT INTO software_packages(name,file_name,kind,sha256,size,updated_by,updated_at) VALUES('pkg','p.msi','msi','aa',5,'admin',$1)`, now)
	w.track()
	return w
}

// fill gives a device rows in every child table.
func (w *world) fill(id, cust int64, l string) {
	now := w.clock()
	inv := map[string]any{"collected_at": now, "hostname": l + "-HOST", "domain": l + "_dom",
		"os":       map[string]any{"name": l + "_osname", "version": l + "_osver", "build": "1", "arch": "amd64"},
		"hardware": map[string]any{"manufacturer": l + "_mfr", "model": l + "_model", "serial": l + "_serial"},
		"disks":    []any{map[string]any{"drive": "C:", "label": l + "_disk", "size": 100, "free": 10}},
		"network":  []any{map[string]any{"name": l + "_nic", "mac": "00:11:22:33:44:55", "ips": []string{"10.9.8.7"}}},
		"software": []any{map[string]any{"name": l + "_sw", "version": "1.0", "publisher": l + "_pub"}}, "logged_on_user": l + "_user"}
	ij, _ := json.Marshal(inv)
	met, _ := json.Marshal(map[string]any{"cpu": 99, "mem_total": 100, "mem_used": 99, "disks": inv["disks"], "stopped_auto": []string{l + "_svc"}})
	w.sql(`UPDATE devices SET inventory=$2, inventory_at=$3, metrics=$4, metrics_at=$3, last_user=$5, last_seen_at=$3, os_version=$6, stopped_auto=$7, name=$8 WHERE id=$1`,
		id, ij, now, met, l+"_lastuser", l+"_osv", []string{l + "_svc"}, l+"_dispname")
	w.sql(`INSERT INTO alerts(device_id,kind,key,severity,message,opened_at,last_seen) VALUES($1,'disk','C:','critical',$2,$3,$3)`, id, l+"_alert", now)
	w.sql(`INSERT INTO script_runs(device_id,username,shell,script,started_at,exit_code,output) VALUES($1,$2,'powershell',$3,$4,0,$5)`, id, l+"_runby", l+"_script", now, l+"_output")
	w.sql(`INSERT INTO script_jobs(script_id,name,shell,body,timeout,created_by,created_at,expires_at) VALUES(1,$1,'powershell',$2,60,$3,$4,$5)`, l+"_job", l+"_jobbody", l+"_jobby", now, now.Add(24*time.Hour))
	w.sql(`INSERT INTO script_job_devices(job_id,device_id,status,run_id,updated_at) SELECT max(id),$1,'pending',NULL,$2 FROM script_jobs`, id, now)
	for _, st := range []string{"queued", "done", "pending_approval"} {
		w.sql(`INSERT INTO device_tasks(device_id,kind,title,args,status,created_by,created_at,expires_at,result,note,data) VALUES($1,'script',$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
			id, l+"_tasktitle", `{"shell":"powershell","script":"`+l+`_taskscript","timeout":60}`, st, l+"_taskby", now, now.Add(24*time.Hour), l+"_taskres", l+"_note", `{"x":"`+l+`_taskdata"}`)
	}
	rep, _ := json.Marshal(map[string]any{"state": "idle", "scanned_at": now, "updates": []any{map[string]any{"id": "11111111-1111-1111-1111-11111111111" + strconv.FormatInt(id%10, 10), "title": l + "_upd", "kb": l + "_kb", "severity": "Critical"}},
		"history": []any{map[string]any{"title": l + "_updhist", "date": now, "result": 2}}})
	w.sql(`INSERT INTO device_patches(device_id,report,updated_at) VALUES($1,$2,$3)`, id, rep, now)
	w.sql(`INSERT INTO device_vulns(device_id,vuln_id,product,version,severity,score,summary,source,fix) VALUES($1,$2,$3,'1','critical',9.9,$4,'nvd','2')`, id, "CVE-2026-"+l, l+"_vprod", l+"_vsum")
	w.sql(`INSERT INTO device_recovery_keys(device_id,protector_id,volume,sealed,first_seen,last_seen) VALUES($1,$2,'C:','v1:xx',$3,$3)`, id, l+"_prot", now)
	w.sql(`INSERT INTO device_users(device_id,name,first_at,last_at) VALUES($1,$2,$3,$3)`, id, l+"_devuser", now)
	w.sql(`INSERT INTO net_check_state(device_id,name,kind,target,ok,error,checked_at,failing_since) VALUES($1,$2,'http',$3,false,$4,$5,$5)`, id, l+"_nc", l+"_nctarget", l+"_ncerr", now)
	w.sql(`INSERT INTO monitor_state(device_id,kind,key,ok,error,checked_at) VALUES($1,'process',$2,false,$3,$4)`, id, l+"_mon", l+"_monerr", now)
	w.sql(`INSERT INTO script_checks(device_id,script_id,name,state,bad,detail,run_at,checked_at) VALUES($1,1,$2,'critical',2,$3,$4,$4)`, id, l+"_chk", l+"_chkdetail", now)
	w.sql(`INSERT INTO script_streaks(device_id,script_id,name,missed,last_status,updated_at) VALUES($1,1,$2,3,'failed',$3)`, id, l+"_streak", now)
	w.sql(`INSERT INTO device_field_values(field_id,device_id,value) VALUES(1,$1,$2)`, id, l+"_fv")
	w.sql(`INSERT INTO device_disk_health(device_id,health,collected_at) VALUES($1,$2,$3)`, id, `{"disks":[{"name":"`+l+`_pd","model":"`+l+`_pdm","serial":"`+l+`_pds"}]}`, now)
	w.sql(`INSERT INTO lan_passages(device_id,site_id,customer_id,token_id,created_by,address,port,minutes,reason,status,created_at,expires_at)
		SELECT $1,site_id,$2,1,$3,'192.168.1.1',22,30,$4,'pending_approval',$5,$6 FROM devices WHERE id=$1`, id, cust, l+"_lanby", l+"_lanreason", now, now.Add(time.Hour))
	w.sql(`INSERT INTO device_samples(device_id,at,cpu,mem) VALUES($1,$2,1,1)`, id, now)
	w.sql(`INSERT INTO device_disk_hourly(device_id,hour,drive,size,free) VALUES($1,date_trunc('hour',$2::timestamptz),$3,100,10)`, id, now, l+"_drv")
	w.sql(`INSERT INTO audit_log(at,username,ip,action,target,detail,prev_hash,hash) VALUES($1,'x','1.1.1.1','x',$2,$3,'','')`, now, fmt.Sprintf("device:%d", id), l+"_audit")
}

// ---- change tracking

type change struct {
	Table, Op string
	Old, New  map[string]any
}

func (w *world) track() {
	w.sql(`CREATE TABLE zz_log(id bigserial, tbl text, op text, old jsonb, new jsonb)`)
	w.sql(`CREATE FUNCTION zz_f() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN
		INSERT INTO zz_log(tbl,op,old,new) VALUES(TG_TABLE_NAME,TG_OP,CASE WHEN TG_OP<>'INSERT' THEN to_jsonb(OLD) END,CASE WHEN TG_OP<>'DELETE' THEN to_jsonb(NEW) END); RETURN NULL; END $$`)
	w.sql(`DO $$ DECLARE r record; BEGIN FOR r IN SELECT tablename FROM pg_tables WHERE schemaname='public' AND tablename NOT IN ('zz_log','schema_migrations') LOOP
		EXECUTE format('CREATE TRIGGER zz_t AFTER INSERT OR UPDATE OR DELETE ON %I FOR EACH ROW EXECUTE FUNCTION zz_f()', r.tablename); END LOOP; END $$`)
	// undo in reverse order, without triggers and foreign keys
	w.sql(`CREATE FUNCTION zz_undo() RETURNS void LANGUAGE plpgsql AS $$ DECLARE r record; BEGIN
		SET LOCAL session_replication_role=replica;
		FOR r IN SELECT * FROM zz_log ORDER BY id DESC LOOP
			IF r.new IS NOT NULL THEN EXECUTE format('DELETE FROM %I t WHERE to_jsonb(t)=$1', r.tbl) USING r.new; END IF;
			IF r.old IS NOT NULL THEN EXECUTE format('INSERT INTO %I OVERRIDING SYSTEM VALUE SELECT * FROM jsonb_populate_record(null::%I,$1)', r.tbl, r.tbl) USING r.old; END IF;
		END LOOP; TRUNCATE zz_log; END $$`)
}

func (w *world) changes() []change {
	rows, err := w.st.Pool().Query(context.Background(), `SELECT tbl,op,old,new FROM zz_log ORDER BY id`)
	must(w.t, err)
	defer rows.Close()
	var out []change
	for rows.Next() {
		var c change
		must(w.t, rows.Scan(&c.Table, &c.Op, &c.Old, &c.New))
		out = append(out, c)
	}
	return out
}

func (w *world) undo() {
	if _, err := w.st.Pool().Exec(context.Background(), `SELECT zz_undo()`); err != nil {
		w.t.Fatalf("undo: %v", err)
	}
}

// noise: bookkeeping of any request
func noise(c change) bool {
	switch c.Table {
	case "sessions", "audit_log", "login_blocks", "policy_marks", "api_idempotency":
		return true
	case "api_tokens":
		return c.Op == "UPDATE" && fmt.Sprint(c.Old["token_hash"], c.Old["role"]) == fmt.Sprint(c.New["token_hash"], c.New["role"])
	case "authenticators":
		return c.Op == "UPDATE" && fmt.Sprint(c.Old["user_id"], c.Old["secret"], c.Old["name"]) == fmt.Sprint(c.New["user_id"], c.New["secret"], c.New["name"])
	case "users":
		if c.Op != "UPDATE" {
			return false
		}
		for k, v := range c.Old {
			if k != "last_login_at" && k != "lang" && fmt.Sprint(v) != fmt.Sprint(c.New[k]) {
				return false
			}
		}
		return true
	}
	return false
}

func realChanges(cs []change) []change {
	var out []change
	for _, c := range cs {
		if !noise(c) {
			out = append(out, c)
		}
	}
	return out
}

func num(v any) int64 { f, _ := v.(float64); return int64(f) }

// touchesB: a row of customer B was changed or made
func (w *world) touchesB(c change) bool {
	for _, m := range []map[string]any{c.Old, c.New} {
		if m == nil {
			continue
		}
		if w.devB[num(m["device_id"])] || w.siteB[num(m["site_id"])] || num(m["customer_id"]) == w.custB {
			return true
		}
		switch c.Table {
		case "devices":
			if w.devB[num(m["id"])] {
				return true
			}
		case "sites":
			if w.siteB[num(m["id"])] {
				return true
			}
		case "customers":
			if num(m["id"]) == w.custB {
				return true
			}
		case "policy_assignments":
			id := num(m["target_id"])
			switch m["target_type"] {
			case "customer":
				if id == w.custB {
					return true
				}
			case "site":
				if w.siteB[id] {
					return true
				}
			case "device":
				if w.devB[id] {
					return true
				}
			}
		}
		b, _ := json.Marshal(m)
		if c.Table != "audit_log" && strings.Contains(string(b), "BCAN") && c.Old != nil && strings.Contains(fmt.Sprint(c.Old), "BCAN") {
			return true
		}
	}
	return false
}

// ---- routes and form fields from the source code

type route struct {
	method, pat, kind, handler string
	fields                     []string
	lits                       []string
	queries                    []string
}

var regRE = regexp.MustCompile(`(?m)^\s*(app|admin|read|write|writeIdem|mux\.HandleFunc|mux\.Handle)\("(GET|POST|PUT|DELETE) ([^"]+)"[^,]*, (?:s\.)?([A-Za-z0-9_]+)`)

func loadRoutes(t *testing.T) (web, api []route) {
	const dir = "."
	fset := token.NewFileSet()
	fns := map[string]*ast.FuncDecl{}
	files, err := filepath.Glob(filepath.Join(dir, "*.go"))
	must(t, err)
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		must(t, err)
		for _, d := range file.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok && fd.Body != nil {
				fns[fd.Name.Name] = fd
			}
		}
	}
	collect := func(h string) (fields, lits, queries []string) {
		seen := map[string]bool{}
		fs, ls, qs := map[string]bool{}, map[string]bool{}, map[string]bool{}
		str := func(e ast.Expr) (string, bool) {
			b, ok := e.(*ast.BasicLit)
			if !ok || b.Kind != token.STRING {
				return "", false
			}
			s, err := strconv.Unquote(b.Value)
			return s, err == nil
		}
		var walk func(n string, depth int)
		walk = func(n string, depth int) {
			if seen[n] || depth > 4 || fns[n] == nil {
				return
			}
			seen[n] = true
			ast.Inspect(fns[n].Body, func(x ast.Node) bool {
				switch v := x.(type) {
				case *ast.CallExpr:
					name := ""
					switch f := v.Fun.(type) {
					case *ast.SelectorExpr:
						name = f.Sel.Name
					case *ast.Ident:
						name = f.Name
					}
					if len(v.Args) >= 1 {
						for _, a := range v.Args {
							if s, ok := str(a); ok && len(s) < 40 {
								switch {
								case name == "FormValue" || name == "PostFormValue":
									fs[s] = true
									qs[s] = true
								case name == "Get":
									qs[s] = true
								case strings.HasPrefix(name, "form") || strings.HasPrefix(name, "parse"):
									fs[s] = true
								}
							}
						}
					}
					walk(name, depth+1)
				case *ast.IndexExpr:
					if s, ok := str(v.Index); ok {
						fs[s] = true
					}
				case *ast.CaseClause:
					for _, e := range v.List {
						if s, ok := str(e); ok && s != "" {
							ls[s] = true
						}
					}
				case *ast.BinaryExpr:
					for _, e := range []ast.Expr{v.X, v.Y} {
						if s, ok := str(e); ok && s != "" && len(s) < 30 {
							ls[s] = true
						}
					}
				}
				return true
			})
		}
		walk(h, 0)
		l := func(m map[string]bool) (o []string) {
			for k := range m {
				o = append(o, k)
			}
			sort.Strings(o)
			return
		}
		return l(fs), l(ls), l(qs)
	}
	for _, f := range []string{"server.go", "api.go"} {
		b, err := os.ReadFile(dir + "/" + f)
		must(t, err)
		for _, m := range regRE.FindAllStringSubmatch(string(b), -1) {
			if strings.Contains(m[3], "/ws") || strings.HasPrefix(m[3], "/static") {
				continue
			}
			r := route{method: m[2], kind: m[1], pat: strings.ReplaceAll(m[3], "{$}", ""), handler: m[4]}
			r.fields, r.lits, r.queries = collect(m[4])
			if strings.HasPrefix(r.pat, "/api/") {
				api = append(api, r)
			} else if f == "server.go" {
				web = append(web, r)
			}
		}
	}
	if len(web) < 150 || len(api) < 20 {
		t.Fatalf("routes: %d web, %d api", len(web), len(api))
	}
	return web, api
}

var paramRE = regexp.MustCompile(`\{(\w+)\}`)

// paths fills the path parameters: every id 1..max.
func (r route) paths(max int) []string {
	out := []string{r.pat}
	for paramRE.MatchString(out[0]) {
		var next []string
		for _, p := range out {
			loc := paramRE.FindStringIndex(p)
			for i := 1; i <= max; i++ {
				next = append(next, p[:loc[0]]+strconv.Itoa(i)+p[loc[1]:])
			}
		}
		out = next
	}
	return out
}

// ---- real forms of the pages

type form struct {
	action string
	vals   url.Values
	names  []string
	opts   map[string][]string
}

var (
	formRE  = regexp.MustCompile(`(?s)<form([^>]*)>(.*?)</form>`)
	inputRE = regexp.MustCompile(`(?s)<(input|button|textarea|select)([^>]*)>(.*?)(?:</(?:button|textarea|select)>|$|<)`)
	selRE   = regexp.MustCompile(`(?s)<select([^>]*)>(.*?)</select>`)
	optRE   = regexp.MustCompile(`<option([^>]*)>`)
	attrRE  = regexp.MustCompile(`([a-z-]+)(?:="([^"]*)")?`)
)

func attrs(s string) map[string]string {
	m := map[string]string{}
	for _, a := range attrRE.FindAllStringSubmatch(s, -1) {
		if _, ok := m[a[1]]; !ok {
			m[a[1]] = html.UnescapeString(a[2])
		}
	}
	return m
}

func forms(body, page string) (out []form) {
	for _, m := range formRE.FindAllStringSubmatch(body, -1) {
		fa := attrs(m[1])
		if strings.ToLower(fa["method"]) != "post" {
			continue
		}
		f := form{action: fa["action"], vals: url.Values{}, opts: map[string][]string{}}
		if f.action == "" {
			f.action = page
		}
		add := func(n, v string) {
			f.vals.Add(n, v)
		}
		for _, s := range selRE.FindAllStringSubmatch(m[2], -1) {
			a := attrs(s[1])
			sel := ""
			for i, o := range optRE.FindAllStringSubmatch(s[2], -1) {
				oa := attrs(o[1])
				f.opts[a["name"]] = append(f.opts[a["name"]], oa["value"])
				if _, ok := oa["selected"]; ok || i == 0 {
					sel = oa["value"]
				}
			}
			add(a["name"], sel)
		}
		for _, s := range inputRE.FindAllStringSubmatch(m[2], -1) {
			a := attrs(s[2])
			n := a["name"]
			if n == "" || s[1] == "select" {
				continue
			}
			v := a["value"]
			if s[1] == "textarea" {
				v = html.UnescapeString(s[3])
			}
			f.opts[n] = append(f.opts[n], v)
			if a["type"] == "radio" || a["type"] == "checkbox" {
				if _, ok := a["checked"]; !ok {
					continue
				}
			}
			if s[1] == "button" && f.vals.Has(n) {
				continue
			}
			add(n, v)
		}
		for n := range f.opts {
			f.names = append(f.names, n)
		}
		sort.Strings(f.names)
		out = append(out, f)
	}
	return
}

var generic = []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "customer:1", "customer:2", "site:1", "site:2", "site:3", "site:4", "device:1", "device:2", "device:3", "device:4", "tag:1", "tag:2", "all", "on", "1", "", "x1", "powershell", "bash", "07:00", "ACAN_tag", "BCAN_tag", "BCAN_pol", "echo 1", "60", "2026-12-30", "running", "restart"}

func (w *world) randomForm(rng *rand.Rand, r route, seeds []form) url.Values {
	v := url.Values{}
	if len(seeds) > 0 && rng.Intn(5) > 0 {
		s := seeds[rng.Intn(len(seeds))]
		for k, x := range s.vals {
			v[k] = append([]string{}, x...)
		}
		n := rng.Intn(4)
		for i := 0; i < n && len(s.names) > 0; i++ {
			k := s.names[rng.Intn(len(s.names))]
			if o := s.opts[k]; len(o) > 0 && rng.Intn(2) == 0 {
				v.Set(k, o[rng.Intn(len(o))])
			} else {
				v.Set(k, generic[rng.Intn(len(generic))])
			}
			if rng.Intn(6) == 0 {
				v.Add(k, generic[rng.Intn(len(generic))])
			}
		}
		if len(r.fields) > 0 && rng.Intn(3) == 0 {
			v.Set(r.fields[rng.Intn(len(r.fields))], generic[rng.Intn(len(generic))])
		}
		return v
	}
	for _, f := range r.fields {
		if rng.Intn(4) == 0 {
			continue
		}
		if len(r.lits) > 0 && rng.Intn(2) == 0 {
			v.Set(f, r.lits[rng.Intn(len(r.lits))])
		} else {
			v.Set(f, generic[rng.Intn(len(generic))])
		}
	}
	return v
}

// fresh makes one-time codes usable again and answers step-up questions.
func (w *world) fresh(v url.Values, sec string) {
	w.sql(`UPDATE authenticators SET last_step=0 WHERE last_step<>0`)
	for _, k := range []string{"code", "confirm", "totp"} {
		if v.Has(k) {
			v.Set(k, w.code(sec))
		}
	}
	w.sql(`TRUNCATE zz_log`)
}

func (c *client) api(method, path, tok, body string) resp {
	r, _ := http.NewRequest(method, "http://cz.test"+path, strings.NewReader(body))
	r.RemoteAddr = c.ip + ":5000"
	r.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	c.e.h.ServeHTTP(rec, r)
	return resp{code: rec.Code, body: rec.Body.String()}
}
