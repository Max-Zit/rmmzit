package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// RecoveryKey is a stored BitLocker recovery key (sealed).
type RecoveryKey struct {
	ID          int64
	DeviceID    int64
	ProtectorID string
	Volume      string
	Sealed      string
	FirstSeen   time.Time
	LastSeen    time.Time
	// ReplacedAt: the device reported another key for this protector then.
	ReplacedAt *time.Time
}

// MaxRecoveryKeys is how many keys of a device are kept, replaced ones
// included. More are refused: old keys are never thrown away for new ones.
const MaxRecoveryKeys = 200

// ErrTooManyKeys: the device has MaxRecoveryKeys keys.
var ErrTooManyKeys = errors.New("too many recovery keys of this device")

const recoveryKeyCols = `id, device_id, protector_id, volume, sealed, first_seen, last_seen, replaced_at`

func scanRecoveryKey(row interface{ Scan(...any) error }) (*RecoveryKey, error) {
	var k RecoveryKey
	err := row.Scan(&k.ID, &k.DeviceID, &k.ProtectorID, &k.Volume, &k.Sealed, &k.FirstSeen, &k.LastSeen, &k.ReplacedAt)
	return &k, notFound(err)
}

// SaveRecoveryKey stores or refreshes a recovery key. same reports whether a
// stored (sealed) key is this key; when it is not, the stored one is kept
// and marked as replaced.
func (s *Store) SaveRecoveryKey(ctx context.Context, deviceID int64, protectorID, volume, sealed string, same func(stored string) bool) (added, replaced bool, err error) {
	now := s.now()
	err = pgx.BeginFunc(ctx, s.db, func(tx pgx.Tx) error {
		// One at a time per device.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM devices WHERE id=$1 FOR UPDATE`, deviceID); err != nil {
			return err
		}
		k, err := scanRecoveryKey(tx.QueryRow(ctx, `SELECT `+recoveryKeyCols+` FROM device_recovery_keys WHERE device_id=$1 AND protector_id=$2 AND replaced_at IS NULL`, deviceID, protectorID))
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if err == nil && same(k.Sealed) {
			_, err := tx.Exec(ctx, `UPDATE device_recovery_keys SET volume=$2, last_seen=$3 WHERE id=$1`, k.ID, volume, now)
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM device_recovery_keys WHERE device_id=$1`, deviceID).Scan(&n); err != nil {
			return err
		}
		if n >= MaxRecoveryKeys {
			return ErrTooManyKeys
		}
		if err == nil {
			replaced = true
			if _, err := tx.Exec(ctx, `UPDATE device_recovery_keys SET replaced_at=$2 WHERE id=$1`, k.ID, now); err != nil {
				return err
			}
		}
		added = true
		_, err = tx.Exec(ctx, `INSERT INTO device_recovery_keys(device_id, protector_id, volume, sealed, first_seen, last_seen) VALUES($1,$2,$3,$4,$5,$5)`,
			deviceID, protectorID, volume, sealed, now)
		return err
	})
	if err != nil {
		return false, false, err
	}
	return added, replaced, nil
}

// RecoveryKeys lists the keys of a device, newest first, replaced ones last.
func (s *Store) RecoveryKeys(ctx context.Context, deviceID int64) ([]RecoveryKey, error) {
	rows, err := s.db.Query(ctx, `SELECT `+recoveryKeyCols+` FROM device_recovery_keys
		WHERE device_id=$1 ORDER BY replaced_at IS NOT NULL, volume, last_seen DESC, id DESC`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RecoveryKey
	for rows.Next() {
		k, err := scanRecoveryKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *k)
	}
	return out, rows.Err()
}

// RecoveryKey loads the current key of a protector.
func (s *Store) RecoveryKey(ctx context.Context, deviceID int64, protectorID string) (*RecoveryKey, error) {
	return scanRecoveryKey(s.db.QueryRow(ctx, `SELECT `+recoveryKeyCols+` FROM device_recovery_keys WHERE device_id=$1 AND protector_id=$2 AND replaced_at IS NULL`,
		deviceID, protectorID))
}

// RecoveryKeyByID loads one key of a device, also a replaced one.
func (s *Store) RecoveryKeyByID(ctx context.Context, deviceID, id int64) (*RecoveryKey, error) {
	return scanRecoveryKey(s.db.QueryRow(ctx, `SELECT `+recoveryKeyCols+` FROM device_recovery_keys WHERE device_id=$1 AND id=$2`, deviceID, id))
}
