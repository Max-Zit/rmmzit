package store

import (
	"bytes"
	"context"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/max-zit/rmmzit/internal/testdb"
)

// The API's pages of findings walk the index in the order of the answer
// (no sort of the whole table), with and without the filters, also with
// the generic plan of a prepared statement.
func TestVulnFindingsUsesIndex(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, testdb.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cid, err := s.CreateCustomer(ctx, "Lab", "")
	if err != nil {
		t.Fatal(err)
	}
	site, err := s.CreateSite(ctx, cid, "HQ", "", "")
	if err != nil {
		t.Fatal(err)
	}
	for i := range 100 {
		tok, err := s.CreateEnrollToken(ctx, site, "test", "admin", time.Hour, 1)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.EnrollDevice(ctx, tok, bytes.Repeat([]byte{byte(i + 1)}, 32), "pc-"+strconv.Itoa(i), "", "Windows", "0.26.0", "127.0.0.1"); err != nil {
			t.Fatal(err)
		}
	}
	tech, err := s.CreateUser(ctx, NewUser{Username: "tech", Password: "long enough password", Role: RoleTechnician})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `INSERT INTO user_customers(user_id, customer_id) VALUES($1,$2)`, tech.ID, cid); err != nil {
		t.Fatal(err)
	}
	// 150,000 findings over the 100 devices and a month of changes.
	if _, err := s.db.Exec(ctx, `INSERT INTO device_vulns(device_id, vuln_id, product, version, severity, score, source, first_seen, last_changed)
		SELECT d.id, 'CVE-2099-' || lpad(g::text, 5, '0'), 'Program ' || (g % 40), '1.0', 'high', (g % 100) / 10.0, 'nvd',
			now() - interval '30 days', now() - (g % 43200) * interval '1 minute'
		FROM generate_series(1, 1500) g, devices d`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(ctx, `ANALYZE`); err != nil {
		t.Fatal(err)
	}
	admin := &User{ID: 1, Role: RoleAdmin}
	techUser := &User{ID: tech.ID, Role: RoleTechnician}
	cur := &VulnCursor{Changed: time.Now().Add(-20 * 24 * time.Hour), DeviceID: 3, VulnID: "CVE-2099-00700", Product: "Program 20"}
	cases := map[string]struct {
		u *User
		f VulnFilter
	}{
		"all":           {admin, VulnFilter{Limit: 10001}},
		"cursor":        {admin, VulnFilter{Limit: 10001, After: cur}},
		"changed_since": {admin, VulnFilter{Limit: 10001, ChangedSince: time.Now().Add(-25 * 24 * time.Hour), MinScore: 7}},
		"scoped cursor": {techUser, VulnFilter{Limit: 10001, After: cur}},
	}
	conn, err := s.db.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	for _, mode := range []string{"custom", "generic"} {
		for name, c := range cases {
			q, args := vulnFindingsQuery(c.u, c.f)
			var plan []string
			if mode == "generic" {
				// The plan a prepared statement gets without the values.
				res, err := conn.Conn().PgConn().Exec(ctx, "EXPLAIN (GENERIC_PLAN) "+q).ReadAll()
				if err != nil {
					t.Fatal(err)
				}
				for _, r := range res {
					for _, row := range r.Rows {
						plan = append(plan, string(row[0]))
					}
				}
			} else {
				rows, err := conn.Query(ctx, "EXPLAIN "+q, args...)
				if err != nil {
					t.Fatal(err)
				}
				for rows.Next() {
					var line string
					if err := rows.Scan(&line); err != nil {
						t.Fatal(err)
					}
					plan = append(plan, line)
				}
				rows.Close()
			}
			text := strings.Join(plan, "\n")
			if !strings.Contains(text, "device_vulns_changed_order") {
				t.Errorf("%s (%s): the index is not used:\n%s", name, mode, text)
			}
		}
		// The answers themselves: in order, the filters applied.
		list, err := s.VulnFindings(ctx, techUser, VulnFilter{Limit: 500, After: cur, MinScore: 5})
		if err != nil || len(list) != 500 {
			t.Fatalf("%v, %d findings", err, len(list))
		}
		for i, v := range list {
			if v.Score < 5 || !cur.Changed.Before(v.LastChanged) && !v.LastChanged.Equal(cur.Changed) {
				t.Fatalf("finding %d: %+v", i, v)
			}
			if i > 0 && v.LastChanged.Before(list[i-1].LastChanged) {
				t.Fatalf("not in order at %d", i)
			}
		}
	}
}
