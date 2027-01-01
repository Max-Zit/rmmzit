package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/max-zit/rmmzit/internal/proto"
)

// SaveMetrics stores the metrics of a heartbeat and a history sample.
func (s *Store) SaveMetrics(ctx context.Context, id int64, m *proto.Metrics) error {
	return s.SaveMetricsAt(ctx, id, m, s.now())
}

// SaveMetricsAt is SaveMetrics with the time the sample arrived.
func (s *Store) SaveMetricsAt(ctx context.Context, id int64, m *proto.Metrics, now time.Time) error {
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	mem := 0.0
	if m.MemTotal > 0 {
		mem = float64(m.MemUsed) / float64(m.MemTotal) * 100
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE devices SET metrics=$2, metrics_at=$3 WHERE id=$1`, id, raw, now); err != nil {
		return err
	}
	if m.StoppedAuto != nil {
		if _, err := tx.Exec(ctx, `UPDATE devices SET stopped_auto=$2 WHERE id=$1`, id, m.StoppedAuto); err != nil {
			return err
		}
	}
	if m.StoppedServices != nil {
		if err := saveStoppedServices(ctx, tx, id, m.StoppedServices, now); err != nil {
			return err
		}
	}
	if m.Security != nil {
		sec, _ := json.Marshal(m.Security)
		if _, err := tx.Exec(ctx, `UPDATE devices SET security=$2 WHERE id=$1`, id, sec); err != nil {
			return err
		}
	}
	var rx, txb *float64 // older agents send no network numbers
	if m.NetRx > 0 || m.NetTx > 0 {
		rx, txb = &m.NetRx, &m.NetTx
	}
	if _, err := tx.Exec(ctx, `INSERT INTO device_samples(device_id, at, cpu, mem, rx, tx) VALUES($1,$2,$3,$4,$5,$6) ON CONFLICT DO NOTHING`, id, now, m.CPU, mem, rx, txb); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// saveStoppedServices keeps the services that are stopped now, each with the
// time since when: a service that was in the last list too keeps its time,
// unless the computer started again since (its services start again too).
func saveStoppedServices(ctx context.Context, tx pgx.Tx, id int64, names []string, now time.Time) error {
	old := map[string]time.Time{}
	var raw []byte
	var last, boot *time.Time
	if err := tx.QueryRow(ctx, `SELECT stopped_services, stopped_services_at, boot_time FROM devices WHERE id=$1`, id).Scan(&raw, &last, &boot); err != nil {
		return notFound(err)
	}
	sameRun := last != nil && (now.Sub(*last) < 15*time.Minute || boot != nil)
	if last != nil && boot != nil && boot.After(*last) {
		sameRun = false
	}
	if raw != nil && sameRun {
		_ = json.Unmarshal(raw, &old)
	}
	list := map[string]time.Time{}
	for _, n := range names {
		t, ok := old[n]
		if !ok || t.After(now) {
			t = now
		}
		list[n] = t
	}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `UPDATE devices SET stopped_services=$2, stopped_services_at=$3 WHERE id=$1`, id, b, now)
	return err
}

// StoppedServices returns the automatic services of a device that are not
// running, each with the time since when, and when the agent looked last
// (nil: the agent does not report them, older than 0.28).
func (s *Store) StoppedServices(ctx context.Context, id int64) (map[string]time.Time, *time.Time, error) {
	var raw []byte
	var at *time.Time
	if err := s.db.QueryRow(ctx, `SELECT stopped_services, stopped_services_at FROM devices WHERE id=$1`, id).Scan(&raw, &at); err != nil {
		return nil, nil, notFound(err)
	}
	if raw == nil {
		return nil, nil, nil
	}
	list := map[string]time.Time{}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, nil, err
	}
	return list, at, nil
}

// SecurityState is the last quick security check of a device (nil: none
// reported yet).
func (s *Store) SecurityState(ctx context.Context, id int64) (*proto.SecurityState, error) {
	var raw []byte
	if err := s.db.QueryRow(ctx, `SELECT security FROM devices WHERE id=$1`, id).Scan(&raw); err != nil {
		return nil, notFound(err)
	}
	if raw == nil {
		return nil, nil
	}
	x := &proto.SecurityState{}
	return x, json.Unmarshal(raw, x)
}

// PurgeSamples deletes history older than keep.
func (s *Store) PurgeSamples(ctx context.Context, keep time.Duration) error {
	_, err := s.db.Exec(ctx, `DELETE FROM device_samples WHERE at < $1`, s.now().Add(-keep))
	return err
}

// MonitorState is what the alert rules look at for one device.
type MonitorState struct {
	ID          int64
	CustomerID  int64
	Hostname    string
	Customer    string
	Site        string
	Connected   bool
	LastSeen    *time.Time
	BootTime    *time.Time
	Metrics     *proto.Metrics
	Security    *proto.SecurityState
	StoppedAuto []string
	// StoppedServices are the automatic services that are not running, with
	// the time since when (agents from 0.28), as of StoppedAt.
	StoppedServices map[string]time.Time
	StoppedAt       *time.Time
	// AvgCPU and AvgMem over the rule window, with the number of samples.
	AvgCPU, AvgMem float64
	Samples        int
	// Isolated from the network since IsolatedAt.
	Isolated   bool
	IsolatedAt *time.Time
	// IsolationError: the agent reports the isolation as not in force
	// (filled in by the server, not stored).
	IsolationError string
}

// LoadWindow is how many minutes back the CPU and memory averages of a
// device reach (its alert rules).
type LoadWindow struct{ CPUMinutes, MemMinutes int }

// MonitorStates loads every device with its CPU and memory averages, in one
// query: each device over its own window (windows), the others over def.
func (s *Store) MonitorStates(ctx context.Context, def LoadWindow, windows map[int64]LoadWindow) ([]MonitorState, error) {
	ids := make([]int64, 0, len(windows))
	cpu := make([]int32, 0, len(windows))
	mem := make([]int32, 0, len(windows))
	for id, w := range windows {
		ids = append(ids, id)
		cpu = append(cpu, int32(min(w.CPUMinutes, 1<<20))) // #nosec G115 -- clamped
		mem = append(mem, int32(min(w.MemMinutes, 1<<20))) // #nosec G115 -- clamped
	}
	rows, err := s.db.Query(ctx, `WITH w AS (SELECT * FROM unnest($2::bigint[], $3::int[], $4::int[]) AS w(id, cpu, mem)),
		d AS (SELECT d.*, $1::timestamptz - make_interval(mins => COALESCE(w.cpu, $5)) AS cpu_from,
			$1::timestamptz - make_interval(mins => COALESCE(w.mem, $6)) AS mem_from
			FROM devices d LEFT JOIN w ON w.id=d.id)
		SELECT d.id, x.customer_id, COALESCE(NULLIF(d.name, ''), d.hostname), c.name, x.name, d.connected, d.last_seen_at, d.boot_time,
		d.metrics, d.security, d.stopped_auto, d.stopped_services, d.stopped_services_at, COALESCE(l.cpu, 0), COALESCE(l.n, 0), COALESCE(l.mem, 0), d.isolated, d.isolated_at
		FROM d JOIN sites x ON x.id=d.site_id JOIN customers c ON c.id=x.customer_id
		LEFT JOIN LATERAL (SELECT avg(cpu) FILTER (WHERE at > d.cpu_from) AS cpu, count(*) FILTER (WHERE at > d.cpu_from) AS n,
			avg(mem) FILTER (WHERE at > d.mem_from) AS mem
			FROM device_samples WHERE device_id=d.id AND at > LEAST(d.cpu_from, d.mem_from)) l ON true
		ORDER BY d.id`,
		s.now(), ids, cpu, mem, def.CPUMinutes, def.MemMinutes)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []MonitorState
	for rows.Next() {
		var m MonitorState
		var mraw, sraw, stopped []byte
		if err := rows.Scan(&m.ID, &m.CustomerID, &m.Hostname, &m.Customer, &m.Site, &m.Connected, &m.LastSeen, &m.BootTime,
			&mraw, &sraw, &m.StoppedAuto, &stopped, &m.StoppedAt, &m.AvgCPU, &m.Samples, &m.AvgMem, &m.Isolated, &m.IsolatedAt); err != nil {
			return nil, err
		}
		if mraw != nil {
			m.Metrics = &proto.Metrics{}
			_ = json.Unmarshal(mraw, m.Metrics)
		}
		if stopped != nil {
			_ = json.Unmarshal(stopped, &m.StoppedServices)
		}
		if sraw != nil {
			m.Security = &proto.SecurityState{}
			_ = json.Unmarshal(sraw, m.Security)
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// Alert is an open or past alert.
type Alert struct {
	ID         int64
	DeviceID   int64
	Hostname   string
	CustomerID int64
	Customer   string
	Site       string
	Kind       string
	Key        string
	Severity   string
	Message    string
	OpenedAt   time.Time
	LastSeen   time.Time
	ResolvedAt *time.Time
	AckedBy    *string
	AckedAt    *time.Time
}

// Condition is an alert a rule found now.
type Condition struct {
	DeviceID int64
	Kind     string
	Key      string
	Severity string
	Message  string
	// Escalates: when this alert was open as a warning and is critical now,
	// it counts as opened again (new notification, not acknowledged).
	Escalates bool
}

// SyncAlerts opens alerts for new conditions, refreshes the ones that
// still hold and resolves the ones that are gone. It returns the alerts it
// opened and resolved (for notifications). Open alerts of the devices in
// keep stay open even without a condition (their data is out of date),
// except the alert kind release names for the device (a rule switched off).
// Open alerts of the kinds in keepKinds stay open on every device: their
// source could not be read this round (a failed query is not good news).
//
// Keys and messages hold text of agents: both are cleaned and shortened, and
// data of one device the database refuses leaves only that device out (its
// open alerts stay). The error is then an *AlertsSkipped, and the other
// results count.
func (s *Store) SyncAlerts(ctx context.Context, conds []Condition, keep map[int64]bool, release map[int64]string, keepKinds map[string]bool) (opened, resolved []Alert, err error) {
	now := s.now()
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(7263003)`); err != nil {
		return nil, nil, err
	}
	seen := map[int64]bool{}
	skipped := &AlertsSkipped{}
	// store saves the conditions of one device.
	store := func(tx pgx.Tx, c Condition) error {
		c.Key, c.Message = CleanAlertText(c.Key, maxAlertKey), CleanAlertText(c.Message, maxAlertMessage)
		var id int64
		var isNew bool
		var before *string // the severity it was open with
		err := tx.QueryRow(ctx, `WITH old AS (SELECT severity FROM alerts WHERE device_id=$1 AND kind=$2 AND key=$3 AND resolved_at IS NULL)
			INSERT INTO alerts(device_id, kind, key, severity, message, opened_at, last_seen)
			VALUES($1,$2,$3,$4,$5,$6,$6)
			ON CONFLICT (device_id, kind, key) WHERE resolved_at IS NULL
			DO UPDATE SET last_seen=EXCLUDED.last_seen, message=EXCLUDED.message, severity=EXCLUDED.severity
			RETURNING id, (xmax = 0), (SELECT severity FROM old)`, c.DeviceID, c.Kind, c.Key, c.Severity, c.Message, now).Scan(&id, &isNew, &before)
		if err != nil {
			return err
		}
		seen[id] = true
		if c.Escalates && before != nil && *before == "warning" && c.Severity == "critical" {
			if _, err := tx.Exec(ctx, `UPDATE alerts SET acked_by=NULL, acked_at=NULL, notified=false, notify_from=$2 WHERE id=$1`, id, now); err != nil {
				return err
			}
			isNew = true
		}
		if isNew {
			opened = append(opened, Alert{ID: id, DeviceID: c.DeviceID, Kind: c.Kind, Key: c.Key, Severity: c.Severity, Message: c.Message, OpenedAt: now})
		}
		return nil
	}
	byDevice := map[int64][]Condition{}
	var devices []int64
	for _, c := range conds {
		if byDevice[c.DeviceID] == nil {
			devices = append(devices, c.DeviceID)
		}
		byDevice[c.DeviceID] = append(byDevice[c.DeviceID], c)
	}
	for _, id := range devices {
		sp, err := tx.Begin(ctx) // a savepoint
		if err != nil {
			return nil, nil, err
		}
		before := len(opened)
		for _, c := range byDevice[id] {
			if err = store(sp, c); err != nil {
				break
			}
		}
		if err == nil {
			err = sp.Commit(ctx)
		}
		if err == nil {
			continue
		}
		if !badData(err) {
			return nil, nil, err // the database itself: the next round tries again
		}
		if err := sp.Rollback(ctx); err != nil {
			return nil, nil, err
		}
		opened = opened[:before]
		if skipped.Devices == nil {
			skipped.Devices = map[int64]error{}
		}
		skipped.Devices[id] = err
	}
	rows, err := tx.Query(ctx, `SELECT id, device_id, kind, key, severity, message, opened_at FROM alerts WHERE resolved_at IS NULL`)
	if err != nil {
		return nil, nil, err
	}
	var gone []Alert
	for rows.Next() {
		var a Alert
		if err := rows.Scan(&a.ID, &a.DeviceID, &a.Kind, &a.Key, &a.Severity, &a.Message, &a.OpenedAt); err != nil {
			rows.Close()
			return nil, nil, err
		}
		if skipped.Devices[a.DeviceID] == nil && !seen[a.ID] && !keepKinds[a.Kind] && (!keep[a.DeviceID] || (release[a.DeviceID] != "" && release[a.DeviceID] == a.Kind)) {
			gone = append(gone, a)
		}
	}
	rows.Close()
	for _, a := range gone {
		if _, err := tx.Exec(ctx, `UPDATE alerts SET resolved_at=$2 WHERE id=$1`, a.ID, now); err != nil {
			return nil, nil, err
		}
		t := now
		a.ResolvedAt = &t
		resolved = append(resolved, a)
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	if len(skipped.Devices) > 0 {
		return opened, resolved, skipped
	}
	return opened, resolved, nil
}

// AlertsSkipped is the error of SyncAlerts when the alerts of some devices
// could not be stored; those of all others were.
type AlertsSkipped struct{ Devices map[int64]error }

func (e *AlertsSkipped) Error() string {
	return fmt.Sprintf("the alerts of %d device(s) could not be stored", len(e.Devices))
}

// badData reports whether PostgreSQL refused the values of a statement (data
// exception, constraint, a limit such as the size of an index row), not that
// the database has a problem.
func badData(err error) bool {
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || len(pe.Code) != 5 {
		return false
	}
	switch pe.Code[:2] {
	case "22", "23", "54":
		return true
	}
	return false
}

// Limits of the texts of an alert, in bytes. The key is part of an index,
// whose rows hold about 2,700 bytes.
const (
	maxAlertKey     = 500
	maxAlertMessage = 2000
)

// CleanAlertText makes a text of an agent fit for an alert: one line without
// control and format characters (they could forge lines of an email), at most
// n bytes.
func CleanAlertText(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(s, "?"))
	if len(s) > n {
		for n > 0 && !utf8.RuneStart(s[n]) {
			n--
		}
		s = s[:n]
	}
	return s
}

// AlertFilter selects alerts.
type AlertFilter struct {
	DeviceID int64
	Open     bool // only open alerts
	Limit    int
}

// CountAlerts counts the alerts of a filter per device the user may see, with
// their total: the lists of Alerts are cut.
func (s *Store) CountAlerts(ctx context.Context, u *User, f AlertFilter) (map[int64]int, int, error) {
	rows, err := s.db.Query(ctx, `SELECT a.device_id, count(*) FROM alerts a JOIN devices d ON d.id=a.device_id JOIN sites x ON x.id=d.site_id
		WHERE ($1 OR x.customer_id IN (SELECT customer_id FROM user_customers WHERE user_id=$2))
		  AND ($3::bigint = 0 OR a.device_id=$3) AND (NOT $4 OR a.resolved_at IS NULL)
		  AND ($5 OR a.kind NOT IN ('script', 'scriptcheck') OR d.customer_since IS NULL OR a.opened_at >= d.customer_since) GROUP BY a.device_id`,
		u.IsAdmin() || u.AllCustomers, u.ID, f.DeviceID, f.Open, u.IsAdmin())
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	by, total := map[int64]int{}, 0
	for rows.Next() {
		var id int64
		var n int
		if err := rows.Scan(&id, &n); err != nil {
			return nil, 0, err
		}
		by[id] = n
		total += n
	}
	return by, total, rows.Err()
}

// Alerts lists alerts the user may see, newest first.
func (s *Store) Alerts(ctx context.Context, u *User, f AlertFilter) ([]Alert, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 200
	}
	rows, err := s.db.Query(ctx, `SELECT a.id, a.device_id, COALESCE(NULLIF(d.name, ''), d.hostname), x.customer_id, c.name, x.name, a.kind, a.key, a.severity, a.message,
		a.opened_at, a.last_seen, a.resolved_at, a.acked_by, a.acked_at
		FROM alerts a JOIN devices d ON d.id=a.device_id JOIN sites x ON x.id=d.site_id JOIN customers c ON c.id=x.customer_id
		WHERE ($1 OR x.customer_id IN (SELECT customer_id FROM user_customers WHERE user_id=$2))
		  AND ($3::bigint = 0 OR a.device_id=$3) AND (NOT $4 OR a.resolved_at IS NULL)
		  -- a script alert quotes the output: not of a run for a former customer
		  AND ($6 OR a.kind NOT IN ('script', 'scriptcheck') OR d.customer_since IS NULL OR a.opened_at >= d.customer_since)
		ORDER BY (a.resolved_at IS NULL) DESC, CASE a.severity WHEN 'critical' THEN 0 ELSE 1 END, a.opened_at DESC LIMIT $5`,
		u.IsAdmin() || u.AllCustomers, u.ID, f.DeviceID, f.Open, f.Limit, u.IsAdmin())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		var a Alert
		if err := rows.Scan(&a.ID, &a.DeviceID, &a.Hostname, &a.CustomerID, &a.Customer, &a.Site, &a.Kind, &a.Key, &a.Severity, &a.Message,
			&a.OpenedAt, &a.LastSeen, &a.ResolvedAt, &a.AckedBy, &a.AckedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// OpenAlertCount counts open, unacknowledged alerts the user may see.
func (s *Store) OpenAlertCount(ctx context.Context, u *User) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM alerts a JOIN devices d ON d.id=a.device_id JOIN sites x ON x.id=d.site_id
		WHERE a.resolved_at IS NULL AND a.acked_at IS NULL
		  AND ($1 OR x.customer_id IN (SELECT customer_id FROM user_customers WHERE user_id=$2))
		  AND ($3 OR a.kind NOT IN ('script', 'scriptcheck') OR d.customer_since IS NULL OR a.opened_at >= d.customer_since)`, u.IsAdmin() || u.AllCustomers, u.ID, u.IsAdmin()).Scan(&n)
	return n, err
}

// AckAlert marks an open alert as seen by a user.
func (s *Store) AckAlert(ctx context.Context, id int64, user string) (*Alert, error) {
	a := &Alert{ID: id}
	err := s.db.QueryRow(ctx, `UPDATE alerts SET acked_by=$2, acked_at=$3 WHERE id=$1 AND resolved_at IS NULL AND acked_at IS NULL
		RETURNING device_id, kind, key, message`, id, user, s.now()).Scan(&a.DeviceID, &a.Kind, &a.Key, &a.Message)
	return a, notFound(err)
}

// AlertDevice returns the customer of an alert's device (permission checks).
func (s *Store) AlertDevice(ctx context.Context, id int64) (deviceID, customerID int64, err error) {
	err = s.db.QueryRow(ctx, `SELECT a.device_id, x.customer_id FROM alerts a JOIN devices d ON d.id=a.device_id JOIN sites x ON x.id=d.site_id WHERE a.id=$1`, id).
		Scan(&deviceID, &customerID)
	return deviceID, customerID, notFound(err)
}

// MarkNotified records that the alert email went out.
func (s *Store) MarkNotified(ctx context.Context, ids []int64) error {
	_, err := s.db.Exec(ctx, `UPDATE alerts SET notified=true WHERE id = ANY($1)`, ids)
	return err
}

// GiveUpAlertMail marks the open, unacknowledged alerts opened between from
// and before (no longer sent again) whose email did not go out as handled
// and returns how many there were, so each is counted once.
func (s *Store) GiveUpAlertMail(ctx context.Context, from, before time.Time) (int64, error) {
	tag, err := s.db.Exec(ctx, `UPDATE alerts SET notified=true
		WHERE resolved_at IS NULL AND acked_at IS NULL AND NOT notified AND COALESCE(notify_from, opened_at) >= $1 AND COALESCE(notify_from, opened_at) < $2`, from, before)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// UnnotifiedAlerts lists the open, unacknowledged alerts opened between
// from and to whose email did not go out (to send it again).
func (s *Store) UnnotifiedAlerts(ctx context.Context, from, to time.Time) ([]Alert, error) {
	rows, err := s.db.Query(ctx, `SELECT id, device_id, kind, key, severity, message, opened_at FROM alerts
		WHERE resolved_at IS NULL AND acked_at IS NULL AND NOT notified AND COALESCE(notify_from, opened_at) >= $1 AND COALESCE(notify_from, opened_at) <= $2
		ORDER BY opened_at, id LIMIT 500`, from, to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Alert
	for rows.Next() {
		var a Alert
		if err := rows.Scan(&a.ID, &a.DeviceID, &a.Kind, &a.Key, &a.Severity, &a.Message, &a.OpenedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// DeviceMetrics returns the latest metrics of a device.
func (s *Store) DeviceMetrics(ctx context.Context, id int64) (*proto.Metrics, *time.Time, []string, error) {
	var raw []byte
	var at *time.Time
	var stopped []string
	err := s.db.QueryRow(ctx, `SELECT metrics, metrics_at, stopped_auto FROM devices WHERE id=$1`, id).Scan(&raw, &at, &stopped)
	if err != nil {
		return nil, nil, nil, notFound(err)
	}
	if raw == nil {
		return nil, at, stopped, nil
	}
	m := &proto.Metrics{}
	if err := json.Unmarshal(raw, m); err != nil {
		return nil, at, stopped, nil
	}
	return m, at, stopped, nil
}
