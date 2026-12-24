package store

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/max-zit/rmmzit/internal/proto"
)

// VulnSource returns cached vulnerability data (zero time: none).
func (s *Store) VulnSource(ctx context.Context, key string, v any) (time.Time, error) {
	var raw []byte
	var at time.Time
	err := s.db.QueryRow(ctx, `SELECT data, fetched_at FROM vuln_sources WHERE key=$1`, key).Scan(&raw, &at)
	if err != nil {
		if notFound(err) == ErrNotFound {
			return time.Time{}, nil
		}
		return time.Time{}, err
	}
	return at, json.Unmarshal(raw, v)
}

// VulnSourceTime returns when cached vulnerability data was fetched (zero
// time: never), without reading the data.
func (s *Store) VulnSourceTime(ctx context.Context, key string) (time.Time, error) {
	var at time.Time
	err := s.db.QueryRow(ctx, `SELECT fetched_at FROM vuln_sources WHERE key=$1`, key).Scan(&at)
	if err != nil && notFound(err) == ErrNotFound {
		return time.Time{}, nil
	}
	return at, err
}

// SaveVulnSource caches vulnerability data.
func (s *Store) SaveVulnSource(ctx context.Context, key string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `INSERT INTO vuln_sources(key, data, fetched_at) VALUES($1,$2,$3)
		ON CONFLICT (key) DO UPDATE SET data=EXCLUDED.data, fetched_at=EXCLUDED.fetched_at`, key, raw, s.now())
	return err
}

// DeleteVulnSources drops the cached vulnerability data whose keys start
// with prefix (a cache whose keys changed).
func (s *Store) DeleteVulnSources(ctx context.Context, prefix string) error {
	_, err := s.db.Exec(ctx, `DELETE FROM vuln_sources WHERE starts_with(key, $1)`, prefix)
	return err
}

// VulnDetail is the cached detail of a vulnerability and when it was fetched.
type VulnDetail struct {
	Data json.RawMessage
	At   time.Time
}

// VulnDetails returns the cached details of vulnerabilities by ID.
func (s *Store) VulnDetails(ctx context.Context, ids []string) (map[string]VulnDetail, error) {
	rows, err := s.db.Query(ctx, `SELECT id, data, fetched_at FROM vuln_details WHERE id = ANY($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]VulnDetail{}
	for rows.Next() {
		var id string
		var raw []byte
		var at time.Time
		if err := rows.Scan(&id, &raw, &at); err != nil {
			return nil, err
		}
		out[id] = VulnDetail{Data: raw, At: at}
	}
	return out, rows.Err()
}

// SaveVulnDetail caches the details of a vulnerability.
func (s *Store) SaveVulnDetail(ctx context.Context, id string, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `INSERT INTO vuln_details(id, data, fetched_at) VALUES($1,$2,$3)
		ON CONFLICT (id) DO UPDATE SET data=EXCLUDED.data, fetched_at=EXCLUDED.fetched_at`, id, raw, s.now())
	return err
}

// DeviceVuln is a vulnerability found on a device.
type DeviceVuln struct {
	DeviceID    int64
	Hostname    string
	CustomerID  int64
	ID          string
	Product     string
	Version     string
	Severity    string
	Score       float64
	Vector      string // the CVSS vector of the score (empty = not known)
	Summary     string
	Source      string
	Fix         string // the fixing version, "none" (no fix yet) or empty (not known)
	KEV         bool   // in CISA's list of known exploited vulnerabilities
	KEVDue      string // the date CISA set for fixing it (YYYY-MM-DD), or empty
	FirstSeen   time.Time
	LastChanged time.Time
}

// ReplaceDeviceVulns stores the findings of a scan for a device: a finding
// found again keeps its first_seen (and its last_changed while nothing in it
// but the summary changed), a new one is added, and the ones the scan no
// longer found are dropped. A row is written only when something in it
// changed. kevKnown false (no KEV list could be read): the KEV marks
// stored for the device's findings stay as they are, new findings get none.
// A vector is kept only with a score.
func (s *Store) ReplaceDeviceVulns(ctx context.Context, deviceID int64, list []DeviceVuln, kevKnown bool) error {
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	type kevMark struct {
		kev bool
		due string
	}
	old := map[[2]string]kevMark{}
	if !kevKnown {
		rows, err := tx.Query(ctx, `SELECT vuln_id, product, kev, kev_due FROM device_vulns WHERE device_id=$1`, deviceID)
		if err != nil {
			return err
		}
		for rows.Next() {
			var id, product string
			var m kevMark
			if err := rows.Scan(&id, &product, &m.kev, &m.due); err != nil {
				rows.Close()
				return err
			}
			old[[2]string{id, product}] = m
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	now := s.now()
	var ids, products []string
	seen := map[[2]string]bool{}
	for _, v := range list {
		product := clip(v.Product, 200)
		k := [2]string{v.ID, product}
		if seen[k] {
			continue // the first one counts, as before
		}
		seen[k] = true
		ids, products = append(ids, v.ID), append(products, product)
		if !kevKnown {
			m := old[k]
			v.KEV, v.KEVDue = m.kev, m.due
		}
		if v.Score <= 0 {
			v.Vector = ""
		}
		if _, err := tx.Exec(ctx, `INSERT INTO device_vulns(device_id, vuln_id, product, version, severity, score, summary, source, fix, vector, kev, kev_due, first_seen, last_changed)
			VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$13)
			ON CONFLICT (device_id, vuln_id, product) DO UPDATE SET version=EXCLUDED.version, severity=EXCLUDED.severity, score=EXCLUDED.score,
				summary=EXCLUDED.summary, source=EXCLUDED.source, fix=EXCLUDED.fix, vector=EXCLUDED.vector, kev=EXCLUDED.kev, kev_due=EXCLUDED.kev_due,
				last_changed=CASE WHEN (device_vulns.version, device_vulns.severity, device_vulns.score, device_vulns.source, device_vulns.fix, device_vulns.vector, device_vulns.kev, device_vulns.kev_due)
					IS DISTINCT FROM (EXCLUDED.version, EXCLUDED.severity, EXCLUDED.score, EXCLUDED.source, EXCLUDED.fix, EXCLUDED.vector, EXCLUDED.kev, EXCLUDED.kev_due)
					THEN EXCLUDED.last_changed ELSE device_vulns.last_changed END
			WHERE (device_vulns.version, device_vulns.severity, device_vulns.score, device_vulns.summary, device_vulns.source, device_vulns.fix, device_vulns.vector, device_vulns.kev, device_vulns.kev_due)
				IS DISTINCT FROM (EXCLUDED.version, EXCLUDED.severity, EXCLUDED.score, EXCLUDED.summary, EXCLUDED.source, EXCLUDED.fix, EXCLUDED.vector, EXCLUDED.kev, EXCLUDED.kev_due)`,
			deviceID, v.ID, product, clip(v.Version, 100), v.Severity, v.Score, clip(v.Summary, 400), v.Source, clip(v.Fix, 100),
			clip(v.Vector, 200), v.KEV, clip(v.KEVDue, 10), now); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `DELETE FROM device_vulns WHERE device_id=$1
		AND NOT EXISTS (SELECT 1 FROM unnest($2::text[], $3::text[]) AS k(vuln_id, product) WHERE k.vuln_id=device_vulns.vuln_id AND k.product=device_vulns.product)`,
		deviceID, ids, products); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// SevereVulns returns the findings of all devices with one of the severities;
// fixable leaves out those without a fix. A computer with an old system can
// have more than ten thousand findings, so what looks at all devices asks
// only for what it needs.
func (s *Store) SevereVulns(ctx context.Context, severities []string, fixable bool) ([]DeviceVuln, error) {
	rows, err := s.db.Query(ctx, `SELECT `+deviceVulnCols+`
		FROM device_vulns v JOIN devices d ON d.id=v.device_id JOIN sites x ON x.id=d.site_id
		WHERE v.severity = ANY($1) AND (NOT $2 OR v.fix <> 'none') ORDER BY v.score DESC, v.vuln_id DESC`, severities, fixable)
	if err != nil {
		return nil, err
	}
	return scanDeviceVulns(rows)
}

// FixableVulnCounts counts the findings of each device that have one of the
// severities and are not without a fix.
func (s *Store) FixableVulnCounts(ctx context.Context, severities []string) (map[int64]int, error) {
	rows, err := s.db.Query(ctx, `SELECT device_id, count(*) FROM device_vulns WHERE severity = ANY($1) AND fix <> 'none' GROUP BY device_id`, severities)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]int{}
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, err
		}
		out[id] = n
	}
	return out, rows.Err()
}

const deviceVulnCols = `v.device_id, COALESCE(NULLIF(d.name, ''), d.hostname), x.customer_id, v.vuln_id, v.product, v.version, v.severity, v.score, v.summary, v.source, v.fix,
	v.vector, v.kev, v.kev_due, v.first_seen, v.last_changed`

func scanDeviceVulns(rows pgx.Rows) ([]DeviceVuln, error) {
	defer rows.Close()
	var out []DeviceVuln
	for rows.Next() {
		var v DeviceVuln
		if err := rows.Scan(&v.DeviceID, &v.Hostname, &v.CustomerID, &v.ID, &v.Product, &v.Version, &v.Severity, &v.Score, &v.Summary, &v.Source, &v.Fix,
			&v.Vector, &v.KEV, &v.KEVDue, &v.FirstSeen, &v.LastChanged); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// DeviceVulns lists the findings, of one device or (0) all, worst first.
func (s *Store) DeviceVulns(ctx context.Context, deviceID int64) ([]DeviceVuln, error) {
	rows, err := s.db.Query(ctx, `SELECT `+deviceVulnCols+`
		FROM device_vulns v JOIN devices d ON d.id=v.device_id JOIN sites x ON x.id=d.site_id
		WHERE $1::bigint = 0 OR v.device_id = $1 ORDER BY v.score DESC, v.vuln_id DESC`, deviceID)
	if err != nil {
		return nil, err
	}
	return scanDeviceVulns(rows)
}

// VulnFilter narrows the findings the API lists.
type VulnFilter struct {
	DeviceID     int64       // 0: every device the user may see
	MinScore     float64     // findings with at least this CVSS score
	ChangedSince time.Time   // zero: all; else findings changed at or after it
	After        *VulnCursor // nil: from the start; else the findings after this one
	Limit        int
}

// VulnCursor is the place of a finding in the order of VulnFindings.
type VulnCursor struct {
	Changed  time.Time
	DeviceID int64
	VulnID   string
	Product  string
}

// VulnFindings lists the findings on the devices of the customers u may
// see, oldest change first (then by device, ID and product, so a caller
// can go on after the last one it got).
func (s *Store) VulnFindings(ctx context.Context, u *User, f VulnFilter) ([]DeviceVuln, error) {
	q, args := vulnFindingsQuery(u, f)
	rows, err := s.db.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return scanDeviceVulns(rows)
}

// vulnFindingsQuery builds the query of VulnFindings with only the
// conditions that are set, so the planner can walk the index
// device_vulns_changed_order in the order of the answer.
func vulnFindingsQuery(u *User, f VulnFilter) (string, []any) {
	if f.Limit <= 0 {
		f.Limit = 1000
	}
	var where []string
	var args []any
	arg := func(v any) string {
		args = append(args, v)
		return "$" + strconv.Itoa(len(args))
	}
	if !u.IsAdmin() && !u.AllCustomers {
		where = append(where, "x.customer_id IN (SELECT customer_id FROM user_customers WHERE user_id="+arg(u.ID)+")")
	}
	if f.DeviceID != 0 {
		where = append(where, "v.device_id = "+arg(f.DeviceID))
	}
	if f.MinScore > 0 {
		where = append(where, "v.score >= "+arg(f.MinScore)+"::real")
	}
	if !f.ChangedSince.IsZero() {
		where = append(where, "v.last_changed >= "+arg(f.ChangedSince))
	}
	if c := f.After; c != nil {
		where = append(where, "(v.last_changed, v.device_id, v.vuln_id, v.product) > ("+arg(c.Changed)+"::timestamptz, "+arg(c.DeviceID)+"::bigint, "+arg(c.VulnID)+"::text, "+arg(c.Product)+"::text)")
	}
	q := `SELECT ` + deviceVulnCols + `
		FROM device_vulns v JOIN devices d ON d.id=v.device_id JOIN sites x ON x.id=d.site_id`
	if len(where) > 0 {
		q += "\n\t\tWHERE " + strings.Join(where, " AND ")
	}
	q += "\n\t\tORDER BY v.last_changed, v.device_id, v.vuln_id, v.product LIMIT " + arg(f.Limit)
	return q, args
}

// Inventories returns the last inventory of every device that has one.
func (s *Store) Inventories(ctx context.Context) (map[int64]*proto.Inventory, error) {
	rows, err := s.db.Query(ctx, `SELECT id, inventory FROM devices WHERE inventory IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]*proto.Inventory{}
	for rows.Next() {
		var id int64
		var raw []byte
		if err := rows.Scan(&id, &raw); err != nil {
			return nil, err
		}
		var inv proto.Inventory
		if json.Unmarshal(raw, &inv) == nil {
			out[id] = &inv
		}
	}
	return out, rows.Err()
}
