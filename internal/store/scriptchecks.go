package store

import (
	"context"
	"time"
)

// The states of a script check.
const (
	CheckOK       = "ok"
	CheckWarning  = "warning"
	CheckCritical = "critical"
	CheckUnknown  = "unknown"
)

// ScriptCheck is the last result of a script check of a policy on a device.
type ScriptCheck struct {
	DeviceID  int64
	ScriptID  int64
	Name      string // the script's name when it ran
	State     string // "" until the first result
	Bad       int    // results in a row that were not OK
	ExitCode  *int
	Detail    string     // the end of the output, or why there is none
	RunAt     time.Time  // started last
	CheckedAt *time.Time // the result came
}

// ScriptChecks returns the script checks of a device (0: all devices).
func (s *Store) ScriptChecks(ctx context.Context, deviceID int64) ([]ScriptCheck, error) {
	rows, err := s.db.Query(ctx, `SELECT device_id, script_id, name, state, bad, exit_code, detail, run_at, checked_at FROM script_checks
		WHERE $1::bigint = 0 OR device_id=$1 ORDER BY device_id, name, script_id`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ScriptCheck
	for rows.Next() {
		var c ScriptCheck
		if err := rows.Scan(&c.DeviceID, &c.ScriptID, &c.Name, &c.State, &c.Bad, &c.ExitCode, &c.Detail, &c.RunAt, &c.CheckedAt); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// StartScriptCheck notes that a check starts now; its last result stays
// until the new one comes.
func (s *Store) StartScriptCheck(ctx context.Context, deviceID, scriptID int64, name string) error {
	_, err := s.db.Exec(ctx, `INSERT INTO script_checks(device_id, script_id, name, run_at) VALUES($1,$2,$3,$4)
		ON CONFLICT (device_id, script_id) DO UPDATE SET run_at=EXCLUDED.run_at`, deviceID, scriptID, name, s.now())
	return err
}

// RetryScriptCheck makes a check that was interrupted due again at once
// instead of after its whole interval.
func (s *Store) RetryScriptCheck(ctx context.Context, deviceID, scriptID int64) error {
	_, err := s.db.Exec(ctx, `UPDATE script_checks SET run_at='epoch' WHERE device_id=$1 AND script_id=$2`, deviceID, scriptID)
	return err
}

// RetryScriptChecks does it for all that were running when the server
// stopped.
func (s *Store) RetryScriptChecks(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `UPDATE script_checks SET run_at='epoch' WHERE checked_at IS NULL OR run_at > checked_at`)
	return err
}

// FinishScriptCheck stores the result of a check. A check that is gone in
// the meantime (removed from the policy, the script deleted) stays gone.
func (s *Store) FinishScriptCheck(ctx context.Context, c ScriptCheck) error {
	_, err := s.db.Exec(ctx, `UPDATE script_checks SET name=$3, state=$4, bad=CASE WHEN $4='ok' THEN 0 ELSE LEAST(bad, 1000000)+1 END,
		exit_code=$5, detail=$6, checked_at=$7 WHERE device_id=$1 AND script_id=$2`,
		c.DeviceID, c.ScriptID, c.Name, c.State, c.ExitCode, c.Detail, s.now())
	return err
}

// KeepScriptChecks deletes the results of the checks that are not in the
// lists (device devices[i] with script scripts[i]).
func (s *Store) KeepScriptChecks(ctx context.Context, devices, scripts []int64) error {
	if devices == nil {
		devices, scripts = []int64{}, []int64{}
	}
	_, err := s.db.Exec(ctx, `DELETE FROM script_checks c WHERE NOT EXISTS
		(SELECT 1 FROM unnest($1::bigint[], $2::bigint[]) AS k(d, s) WHERE k.d=c.device_id AND k.s=c.script_id)`, devices, scripts)
	return err
}
