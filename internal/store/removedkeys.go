package store

import (
	"context"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// RemovedKey is a BitLocker recovery key of a device that was removed from
// the console.
type RemovedKey struct {
	ID          int64
	DeviceID    int64
	Hostname    string // as the agent reported it
	Name        string // as the console showed it
	Customer    string
	Site        string
	ProtectorID string
	Volume      string
	Sealed      string
	LastSeen    time.Time
	ReplacedAt  *time.Time
	RemovedAt   time.Time
	RemovedBy   string
}

const removedKeyCols = `id, device_id, hostname, name, customer, site, protector_id, volume, sealed, last_seen, replaced_at, removed_at, removed_by`

func scanRemovedKey(row interface{ Scan(...any) error }) (*RemovedKey, error) {
	var k RemovedKey
	err := row.Scan(&k.ID, &k.DeviceID, &k.Hostname, &k.Name, &k.Customer, &k.Site, &k.ProtectorID, &k.Volume, &k.Sealed, &k.LastSeen, &k.ReplacedAt, &k.RemovedAt, &k.RemovedBy)
	return &k, notFound(err)
}

// deleteDevice deletes a device in one step with keeping its recovery keys;
// anyway: also a locked one. It returns how many keys were kept.
func (s *Store) deleteDevice(ctx context.Context, id int64, by string, anyway bool) (kept int, err error) {
	defer s.scopesChanged()
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// The row stays locked until the end: no key is added in between
		// (SaveRecoveryKey locks it too).
		var x int
		if err := tx.QueryRow(ctx, `SELECT 1 FROM devices WHERE id=$1 AND ($2 OR locked_at IS NULL) FOR UPDATE`, id, anyway).Scan(&x); err != nil {
			return notFound(err)
		}
		tag, err := tx.Exec(ctx, `INSERT INTO removed_recovery_keys(device_id, hostname, name, customer, site, protector_id, volume, sealed, first_seen, last_seen, replaced_at, removed_at, removed_by)
			SELECT d.id, d.hostname, `+DeviceLabel+`, c.name, x.name, k.protector_id, k.volume, k.sealed, k.first_seen, k.last_seen, k.replaced_at, $2, $3
			FROM device_recovery_keys k JOIN devices d ON d.id=k.device_id JOIN sites x ON x.id=d.site_id JOIN customers c ON c.id=x.customer_id WHERE d.id=$1 ORDER BY k.id`, id, s.now(), by)
		if err != nil {
			return err
		}
		kept = int(tag.RowsAffected())
		if _, err := tx.Exec(ctx, `DELETE FROM devices WHERE id=$1`, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM policy_assignments WHERE target_type='device' AND target_id=$1`, id)
		return err
	})
	if err != nil {
		return 0, err
	}
	return kept, nil
}

// RemovedKeys lists the keys of removed devices, the last removed first; q
// finds them by device, customer, site or protector ID.
func (s *Store) RemovedKeys(ctx context.Context, q string, limit int) ([]RemovedKey, error) {
	q = strings.ToLower(strings.TrimSpace(q))
	rows, err := s.db.Query(ctx, `SELECT `+removedKeyCols+` FROM removed_recovery_keys
		WHERE $1='' OR strpos(lower(hostname || ' ' || name || ' ' || customer || ' ' || site || ' ' || protector_id), $1) > 0
		ORDER BY removed_at DESC, id DESC LIMIT $2`, q, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RemovedKey
	for rows.Next() {
		k, err := scanRemovedKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *k)
	}
	return out, rows.Err()
}

// RemovedKey loads one key of a removed device.
func (s *Store) RemovedKey(ctx context.Context, id int64) (*RemovedKey, error) {
	return scanRemovedKey(s.db.QueryRow(ctx, `SELECT `+removedKeyCols+` FROM removed_recovery_keys WHERE id=$1`, id))
}

// DeleteRemovedKey deletes one for good.
func (s *Store) DeleteRemovedKey(ctx context.Context, id int64) error {
	tag, err := s.db.Exec(ctx, `DELETE FROM removed_recovery_keys WHERE id=$1`, id)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}
