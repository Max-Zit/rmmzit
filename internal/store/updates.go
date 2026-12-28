package store

import (
	"context"
	"time"
)

// Seen is an update or a program version as the server saw it.
type Seen struct {
	ID      string
	Version string
}

// confirmAge is how long a device must be enrolled to confirm what another
// device of the same customer reported.
const confirmAge = 7 * 24 * time.Hour

// FirstSeen records the items a device reports for a source and returns
// when each was first seen, for that device's update ring (key: ID + "\x00"
// + Version): the device that reported an item first gets its own time,
// every other device the time a second device reported it. So one agent
// reporting a version early cannot shorten the ring of the others. The
// second device must belong to another customer than the first or be
// enrolled for some time (confirmAge): with one enrollment code somebody
// can make two devices at once.
func (s *Store) FirstSeen(ctx context.Context, source string, deviceID int64, items []Seen) (map[string]time.Time, error) {
	out := map[string]time.Time{}
	if len(items) == 0 {
		return out, nil
	}
	ids, versions := make([]string, len(items)), make([]string, len(items))
	for i, x := range items {
		ids[i], versions[i] = x.ID, x.Version
	}
	now := s.now()
	const confirms = `f.reporter IS DISTINCT FROM excluded.reporter AND EXISTS (SELECT 1 FROM devices me JOIN sites mx ON mx.id=me.site_id
		WHERE me.id=excluded.reporter AND (me.enrolled_at <= $6::timestamptz OR NOT EXISTS (
			SELECT 1 FROM devices r JOIN sites rx ON rx.id=r.site_id WHERE r.id=f.reporter AND rx.customer_id=mx.customer_id)))`
	// last_seen is written at most hourly per item.
	if _, err := s.db.Exec(ctx, `INSERT INTO update_first_seen AS f (source, id, version, first_seen, reporter, last_seen)
		SELECT DISTINCT $1, i, v, $4::timestamptz, $5::bigint, $4::timestamptz FROM unnest($2::text[], $3::text[]) AS t(i, v)
		ON CONFLICT (source, id, version) DO UPDATE SET last_seen = excluded.last_seen,
			confirmed_at = COALESCE(f.confirmed_at, CASE WHEN `+confirms+` THEN excluded.last_seen END)
		WHERE f.last_seen < excluded.last_seen - interval '1 hour' OR (f.confirmed_at IS NULL AND `+confirms+`)`,
		source, ids, versions, now, deviceID, now.Add(-confirmAge)); err != nil {
		return nil, err
	}
	rows, err := s.db.Query(ctx, `SELECT f.id, f.version, CASE WHEN f.reporter=$4 THEN f.first_seen ELSE COALESCE(f.confirmed_at, $5) END FROM update_first_seen f
		JOIN unnest($2::text[], $3::text[]) AS t(i, v) ON f.id=t.i AND f.version=t.v WHERE f.source=$1`, source, ids, versions, deviceID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, v string
		var t time.Time
		if err := rows.Scan(&id, &v, &t); err != nil {
			return nil, err
		}
		out[id+"\x00"+v] = t
	}
	return out, rows.Err()
}

// PurgeFirstSeen deletes the update ring items no device reported for
// keep (agents could otherwise fill the table with made-up ones).
func (s *Store) PurgeFirstSeen(ctx context.Context, keep time.Duration) error {
	_, err := s.db.Exec(ctx, `DELETE FROM update_first_seen WHERE last_seen < $1`, s.now().Add(-keep))
	return err
}

// RestartRequest is a restart a policy asks for.
type RestartRequest struct {
	DeviceID    int64
	RequestedAt time.Time
	Deadline    time.Time
}

// RestartRequests lists the pending restart requests.
func (s *Store) RestartRequests(ctx context.Context) (map[int64]RestartRequest, error) {
	rows, err := s.db.Query(ctx, `SELECT device_id, requested_at, deadline FROM restart_requests`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]RestartRequest{}
	for rows.Next() {
		var r RestartRequest
		if err := rows.Scan(&r.DeviceID, &r.RequestedAt, &r.Deadline); err != nil {
			return nil, err
		}
		out[r.DeviceID] = r
	}
	return out, rows.Err()
}

// AddRestartRequest stores a restart request (keeping an existing one).
func (s *Store) AddRestartRequest(ctx context.Context, deviceID int64, deadline time.Time) error {
	_, err := s.db.Exec(ctx, `INSERT INTO restart_requests(device_id, requested_at, deadline) VALUES($1,$2,$3) ON CONFLICT DO NOTHING`, deviceID, s.now(), deadline)
	return err
}

// DeleteRestartRequest removes a device's restart request.
func (s *Store) DeleteRestartRequest(ctx context.Context, deviceID int64) error {
	_, err := s.db.Exec(ctx, `DELETE FROM restart_requests WHERE device_id=$1`, deviceID)
	return err
}
