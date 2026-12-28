package store

import (
	"context"
	"encoding/json"
	"time"
)

// StatusPending and StatusRefused: a task queued through the API that waits
// for an administrator, or that one refused.
const (
	StatusPending = "pending_approval"
	StatusRefused = "refused"
)

// TokenGoneText is the result of work whose API token was deleted.
const TokenGoneText = "Not run: the API token that started it was deleted." // #nosec G101 -- a message

// livePending are the waiting tasks whose token still exists.
const livePending = ` status='pending_approval' AND expires_at > $1 AND EXISTS (SELECT 1 FROM api_tokens a WHERE a.id=device_tasks.token_id)`

// PendingTasks lists the tasks that wait for an administrator, oldest first.
func (s *Store) PendingTasks(ctx context.Context) ([]DeviceTask, error) {
	return s.tasks(ctx, `SELECT `+taskCols+` FROM device_tasks WHERE`+livePending+` ORDER BY id LIMIT 200`, s.now())
}

// PendingTaskCount counts them.
func (s *Store) PendingTaskCount(ctx context.Context) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM device_tasks WHERE`+livePending, s.now()).Scan(&n)
	return n, err
}

// PendingOfToken counts the waiting tasks of an API token.
func (s *Store) PendingOfToken(ctx context.Context, tokenID int64) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM device_tasks WHERE status='pending_approval' AND token_id=$1`, tokenID).Scan(&n)
	return n, err
}

// HoldTask puts a task that was about to run back: it needs an approval it
// does not have.
func (s *Store) HoldTask(ctx context.Context, id int64, life time.Duration) error {
	_, err := s.db.Exec(ctx, `UPDATE device_tasks SET status='pending_approval', started_at=NULL, expires_at=$2 WHERE id=$1 AND status='running'`, id, s.now().Add(life))
	return err
}

// ApproveTask lets a waiting task run (within life); it reports whether the
// task was still waiting.
func (s *Store) ApproveTask(ctx context.Context, id int64, by string, life time.Duration) (bool, error) {
	now := s.now()
	tag, err := s.db.Exec(ctx, `UPDATE device_tasks SET status='queued', approved_by=$2, approved_at=$3, expires_at=$4
		WHERE id=$1 AND status='pending_approval' AND expires_at > $3`, id, by, now, now.Add(life))
	return tag.RowsAffected() == 1, err
}

// RefuseTask ends a waiting task.
func (s *Store) RefuseTask(ctx context.Context, id int64, by string) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE device_tasks SET status='refused', result='refused by %s', result_args=ARRAY[$2::text], finished_at=$3
		WHERE id=$1 AND status='pending_approval'`, id, by, s.now())
	return tag.RowsAffected() == 1, err
}

// SetTaskData keeps what a task found out.
func (s *Store) SetTaskData(ctx context.Context, id int64, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(ctx, `UPDATE device_tasks SET data=$2 WHERE id=$1`, id, b)
	return err
}

// TasksSince counts the tasks of some kinds an API token queued since a time.
func (s *Store) TasksSince(ctx context.Context, tokenID int64, kinds []string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM device_tasks WHERE token_id=$1 AND kind = ANY($2) AND created_at > $3`, tokenID, kinds, since).Scan(&n)
	return n, err
}

// ADCreatesSince counts the new accounts of a domain that API tokens asked
// for since a time. Two customers may use the same domain name.
func (s *Store) ADCreatesSince(ctx context.Context, customerID int64, domain string, since time.Time) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT count(*) FROM device_tasks t JOIN devices d ON d.id=t.device_id JOIN sites x ON x.id=d.site_id
		WHERE t.kind='ad.user.create' AND t.token_id IS NOT NULL AND t.created_at > $1 AND x.customer_id=$2 AND lower(t.args->>'domain')=lower($3)`, since, customerID, domain).Scan(&n)
	return n, err
}

// SetADEnabled switches the Active Directory actions of a domain controller.
func (s *Store) SetADEnabled(ctx context.Context, id int64, on bool) error {
	tag, err := s.db.Exec(ctx, `UPDATE devices SET ad_enabled=$2 WHERE id=$1`, id, on)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// ADPassword is a first password that waits to be shown.
type ADPassword struct {
	TaskID    int64
	Account   string
	CreatedBy string
	ExpiresAt time.Time
}

// SaveADPassword keeps the sealed first password of an account.
func (s *Store) SaveADPassword(ctx context.Context, taskID int64, account, sealed string, life time.Duration) error {
	_, err := s.db.Exec(ctx, `INSERT INTO ad_passwords(task_id, account, sealed, expires_at) VALUES($1,$2,$3,$4)
		ON CONFLICT (task_id) DO UPDATE SET account=EXCLUDED.account, sealed=EXCLUDED.sealed, expires_at=EXCLUDED.expires_at`, taskID, account, sealed, s.now().Add(life))
	return err
}

// ADPasswords lists the passwords of a device that were not shown yet.
func (s *Store) ADPasswords(ctx context.Context, deviceID int64) ([]ADPassword, error) {
	rows, err := s.db.Query(ctx, `SELECT p.task_id, p.account, t.created_by, p.expires_at FROM ad_passwords p JOIN device_tasks t ON t.id=p.task_id
		WHERE t.device_id=$1 AND p.expires_at > $2 ORDER BY p.task_id DESC`, deviceID, s.now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ADPassword
	for rows.Next() {
		var p ADPassword
		if err := rows.Scan(&p.TaskID, &p.Account, &p.CreatedBy, &p.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// TakeADPassword returns the sealed password of a task and deletes it: it
// is shown once.
func (s *Store) TakeADPassword(ctx context.Context, taskID int64) (account, sealed string, err error) {
	err = s.db.QueryRow(ctx, `DELETE FROM ad_passwords WHERE task_id=$1 AND expires_at > $2 RETURNING account, sealed`, taskID, s.now()).Scan(&account, &sealed)
	return account, sealed, notFound(err)
}

// PurgeADPasswords deletes the ones nobody looked at in time.
func (s *Store) PurgeADPasswords(ctx context.Context) error {
	_, err := s.db.Exec(ctx, `DELETE FROM ad_passwords WHERE expires_at <= $1`, s.now())
	return err
}
