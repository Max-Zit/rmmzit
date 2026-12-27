package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// UpdateTry is the last try to update the agent of a device.
type UpdateTry struct {
	DeviceID int64
	Version  string
	SHA256   string
	TriedAt  time.Time
	Started  bool   // the agent started the installer
	Lost     int    // tries whose answer never came
	Reason   string // why it failed, as the agent found out: a proto.UpdateFailed code
	Detail   string // the message of the installer
}

const tryCols = `device_id, version, sha256, tried_at, started, lost, reason, detail`

func scanTry(row interface{ Scan(...any) error }) (*UpdateTry, error) {
	t := &UpdateTry{}
	return t, row.Scan(&t.DeviceID, &t.Version, &t.SHA256, &t.TriedAt, &t.Started, &t.Lost, &t.Reason, &t.Detail)
}

// UpdateTry is the last try of a device (nil: none).
func (s *Store) UpdateTry(ctx context.Context, deviceID int64) (*UpdateTry, error) {
	t, err := scanTry(s.db.QueryRow(ctx, `SELECT `+tryCols+` FROM agent_update_tries WHERE device_id=$1`, deviceID))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return t, nil
}

// UpdateTries are the last tries by device.
func (s *Store) UpdateTries(ctx context.Context) (map[int64]*UpdateTry, error) {
	rows, err := s.db.Query(ctx, `SELECT `+tryCols+` FROM agent_update_tries`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]*UpdateTry{}
	for rows.Next() {
		t, err := scanTry(rows)
		if err != nil {
			return nil, err
		}
		out[t.DeviceID] = t
	}
	return out, rows.Err()
}

// SaveUpdateTry records a try that began: started, or with an answer that
// never came (counted for the same package).
func (s *Store) SaveUpdateTry(ctx context.Context, deviceID int64, version, sha string, started bool) error {
	lost := 1
	if started {
		lost = 0
	}
	_, err := s.db.Exec(ctx, `INSERT INTO agent_update_tries(device_id, version, sha256, tried_at, started, lost) VALUES($1,$2,$3,$4,$5,$6)
		ON CONFLICT (device_id) DO UPDATE SET version=$2, sha256=$3, tried_at=$4, started=$5, reason='', detail='',
			lost=CASE WHEN $5 THEN 0 WHEN agent_update_tries.sha256=$3 THEN agent_update_tries.lost+1 ELSE 1 END`,
		deviceID, version, sha, s.now(), started, lost)
	return err
}

// ClearUpdateTry forgets the try of a device (it runs the version now).
func (s *Store) ClearUpdateTry(ctx context.Context, deviceID int64) error {
	_, err := s.db.Exec(ctx, `DELETE FROM agent_update_tries WHERE device_id=$1`, deviceID)
	return err
}

// UpdateTryFailed notes why the try of a version failed.
func (s *Store) UpdateTryFailed(ctx context.Context, deviceID int64, version, reason, detail string) error {
	_, err := s.db.Exec(ctx, `UPDATE agent_update_tries SET started=true, reason=$3, detail=$4 WHERE device_id=$1 AND version=$2`,
		deviceID, version, clip(reason, 40), clip(detail, 500))
	return err
}
