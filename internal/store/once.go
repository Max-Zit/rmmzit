package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Once is a condition of automatic work, written in the same transaction as
// the work itself: a mark without its work (the database failed in between)
// would skip a weekly run, work without its mark would run again.
type Once func(ctx context.Context, tx pgx.Tx) (bool, error)

// ErrAlready: the work was already created for its time slot.
var ErrAlready = errors.New("already done for this time")

const markOnceSQL = `INSERT INTO policy_marks(key, marked_at) VALUES($1,$2)
	ON CONFLICT (key) DO UPDATE SET marked_at=EXCLUDED.marked_at WHERE policy_marks.marked_at < EXCLUDED.marked_at`

// OnceMark: key was not marked at that time or later (see MarkOnce).
func OnceMark(key string, at time.Time) Once {
	return func(ctx context.Context, tx pgx.Tx) (bool, error) {
		tag, err := tx.Exec(ctx, markOnceSQL, key, at)
		return tag.RowsAffected() == 1, err
	}
}

// AlsoMark marks key too; an older or equal mark is no reason to stop.
func AlsoMark(key string, at time.Time) Once {
	return func(ctx context.Context, tx pgx.Tx) (bool, error) {
		_, err := tx.Exec(ctx, markOnceSQL, key, at)
		return true, err
	}
}

// OnceFired: the schedule did not create a job for this time yet.
func OnceFired(scheduleID int64, at time.Time) Once {
	return func(ctx context.Context, tx pgx.Tx) (bool, error) {
		tag, err := tx.Exec(ctx, `UPDATE script_schedules SET last_fired=$2 WHERE id=$1 AND (last_fired IS NULL OR last_fired < $2)`, scheduleID, at)
		return tag.RowsAffected() == 1, err
	}
}

// AlsoAutoInstall records that the automatic installation of the day was
// started.
func AlsoAutoInstall(deviceID int64, day time.Time) Once {
	return func(ctx context.Context, tx pgx.Tx) (bool, error) {
		_, err := tx.Exec(ctx, `UPDATE device_patches SET auto_install_on=$2 WHERE device_id=$1`, deviceID, day.Format("2006-01-02"))
		return true, err
	}
}

// checkOnce runs the conditions; ErrAlready when one is not met.
func checkOnce(ctx context.Context, tx pgx.Tx, once []Once) error {
	for _, f := range once {
		if ok, err := f(ctx, tx); err != nil {
			return err
		} else if !ok {
			return ErrAlready
		}
	}
	return nil
}
