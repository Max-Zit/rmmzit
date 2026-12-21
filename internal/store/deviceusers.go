package store

import (
	"context"
	"strconv"
	"time"
)

// DeviceUsersKeep is how long a user seen on a device stays in its list.
const DeviceUsersKeep = 90 * 24 * time.Hour

// MaxRecentUsers is the most names RecentUsers returns.
const MaxRecentUsers = 10

// maxDeviceUsers is the most names kept per device: a new name at the cap
// replaces the name seen longest ago (an agent cannot grow the table
// without bound by sending a new name in every heartbeat).
const maxDeviceUsers = 50

// noteUser follows a `WITH d AS (UPDATE devices … RETURNING id)`: it
// records the signed-in user (the parameter name) at the given time.
// last_at moves only every 5 minutes, so heartbeats do not rewrite the row
// each time. A new name when the device has maxDeviceUsers names first
// deletes the one with the oldest last_at (in the same statement, so the
// count never grows past the cap).
func noteUser(user, at string) string {
	limit := strconv.Itoa(maxDeviceUsers)
	return `, known AS (SELECT EXISTS (SELECT 1 FROM device_users x, d WHERE x.device_id=d.id AND x.name=` + user + `) AS yes,
			(SELECT count(*) FROM device_users x, d WHERE x.device_id=d.id) AS n),
		oldest AS (DELETE FROM device_users WHERE (device_id, name) = (
			SELECT x.device_id, x.name FROM device_users x, d WHERE x.device_id=d.id ORDER BY x.last_at, x.name LIMIT 1)
			AND ` + user + ` <> '' AND NOT (SELECT yes FROM known) AND (SELECT n FROM known) >= ` + limit + `
			RETURNING 1)
		INSERT INTO device_users(device_id, name, first_at, last_at) SELECT id, ` + user + `, ` + at + `, ` + at + ` FROM d WHERE ` + user + ` <> ''
		AND ((SELECT yes FROM known) OR (SELECT n FROM known) < ` + limit + ` OR EXISTS (SELECT 1 FROM oldest))
		ON CONFLICT (device_id, name) DO UPDATE SET last_at=EXCLUDED.last_at
		WHERE device_users.last_at < EXCLUDED.last_at - interval '5 minutes'`
}

// RecentUser is a user seen signed in on a device.
type RecentUser struct {
	Name   string    `json:"name"`
	LastAt time.Time `json:"last_at"`
}

// RecentUsers lists the users seen on a device in the last 90 days, the
// latest first (at most MaxRecentUsers).
func (s *Store) RecentUsers(ctx context.Context, deviceID int64) ([]RecentUser, error) {
	rows, err := s.db.Query(ctx, `SELECT name, last_at FROM device_users WHERE device_id=$1 AND last_at > $2
		ORDER BY last_at DESC, name LIMIT $3`, deviceID, s.now().Add(-DeviceUsersKeep), MaxRecentUsers)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RecentUser{}
	for rows.Next() {
		var u RecentUser
		if err := rows.Scan(&u.Name, &u.LastAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// PurgeDeviceUsers deletes users not seen for DeviceUsersKeep.
func (s *Store) PurgeDeviceUsers(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM device_users WHERE last_at <= $1`, s.now().Add(-DeviceUsersKeep))
	return err
}
