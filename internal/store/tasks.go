package store

import (
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// DeviceTask is one action of the console on a device (a script, an
// installation, a Windows Update search …): queued until the device is
// online, then running, then finished.
type DeviceTask struct {
	ID         int64
	DeviceID   int64
	Kind       string
	Title      string // a translation key; TitleArgs fill its %s
	TitleArgs  []string
	Args       json.RawMessage
	Status     string // pending_approval, queued, running, done, failed, cancelled, expired, refused
	CreatedBy  string
	CreatedAt  time.Time
	StartedAt  *time.Time
	FinishedAt *time.Time
	ExpiresAt  time.Time
	Result     string // a translation key; ResultArgs fill its %s
	ResultArgs []string
	Link       string
	JobID      *int64
	RunID      *int64 // the stored script run of a script or job task
	// TokenID is the API token that queued it (nil: none).
	TokenID *int64
	// PolicyID is the policy that queued it (nil: none).
	PolicyID *int64
	// Note is what the API client says about the task (shown to people).
	Note string
	// ApprovedBy: the administrator who let it run (API tasks that waited).
	ApprovedBy string
	ApprovedAt *time.Time
	Data       json.RawMessage // what it found out, for the API
}

// Active reports whether the task still waits or runs.
func (t *DeviceTask) Active() bool {
	return t.Status == "queued" || t.Status == "running" || t.Status == StatusPending
}

const taskCols = `id, device_id, kind, title, title_args, args, status, created_by, created_at, started_at, finished_at, expires_at, result, result_args, link, job_id, run_id, token_id, note, approved_by, approved_at, data, policy_id`

func scanTask(row interface{ Scan(...any) error }) (*DeviceTask, error) {
	var t DeviceTask
	if err := row.Scan(&t.ID, &t.DeviceID, &t.Kind, &t.Title, &t.TitleArgs, &t.Args, &t.Status, &t.CreatedBy, &t.CreatedAt, &t.StartedAt, &t.FinishedAt,
		&t.ExpiresAt, &t.Result, &t.ResultArgs, &t.Link, &t.JobID, &t.RunID, &t.TokenID, &t.Note, &t.ApprovedBy, &t.ApprovedAt, &t.Data, &t.PolicyID); err != nil {
		return nil, notFound(err)
	}
	return &t, nil
}

func (s *Store) tasks(ctx context.Context, q string, args ...any) ([]DeviceTask, error) {
	rows, err := s.db.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceTask
	for rows.Next() {
		t, err := scanTask(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *t)
	}
	return out, rows.Err()
}

// AddTask queues a task; with Status StatusPending it waits for an
// administrator first. With conditions it is added only when all are met
// (ErrAlready), together with them.
func (s *Store) AddTask(ctx context.Context, t *DeviceTask, once ...Once) error {
	if t.Status != StatusPending {
		t.Status = "queued"
	}
	t.CreatedAt = s.now()
	if len(t.Args) == 0 {
		t.Args = json.RawMessage("{}")
	}
	tx, err := s.db.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if err := checkOnce(ctx, tx, once); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `INSERT INTO device_tasks(device_id, kind, title, title_args, args, status, created_by, created_at, expires_at, token_id, note, policy_id)
		VALUES($1,$2,$3,$9,$4,$5,$6,$7,$8,$10,$11,$12) RETURNING id`, t.DeviceID, t.Kind, t.Title, t.Args, t.Status, t.CreatedBy, t.CreatedAt, t.ExpiresAt, nonNil(t.TitleArgs), t.TokenID, t.Note, t.PolicyID).Scan(&t.ID); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// AddRunningTask records a task that starts at once (a job run).
func (s *Store) AddRunningTask(ctx context.Context, t *DeviceTask) error {
	now := s.now()
	t.Status, t.CreatedAt, t.StartedAt, t.ExpiresAt = "running", now, &now, now
	if len(t.Args) == 0 {
		t.Args = json.RawMessage("{}")
	}
	return s.db.QueryRow(ctx, `INSERT INTO device_tasks(device_id, kind, title, title_args, args, status, created_by, created_at, started_at, expires_at, job_id)
		VALUES($1,$2,$3,$11,$4,$5,$6,$7,$8,$9,$10) RETURNING id`, t.DeviceID, t.Kind, t.Title, t.Args, t.Status, t.CreatedBy, t.CreatedAt, t.StartedAt, t.ExpiresAt, t.JobID, nonNil(t.TitleArgs)).Scan(&t.ID)
}

// Task loads one task.
func (s *Store) Task(ctx context.Context, id int64) (*DeviceTask, error) {
	return scanTask(s.db.QueryRow(ctx, `SELECT `+taskCols+` FROM device_tasks WHERE id=$1`, id))
}

// DeviceTasks lists the tasks of a device: all active ones and the newest
// finished ones.
func (s *Store) DeviceTasks(ctx context.Context, deviceID int64, finished int) ([]DeviceTask, error) {
	return s.tasks(ctx, `(SELECT `+taskCols+` FROM device_tasks WHERE device_id=$1 AND status IN ('pending_approval', 'queued', 'running'))
		UNION ALL (SELECT `+taskCols+` FROM device_tasks WHERE device_id=$1 AND status NOT IN ('pending_approval', 'queued', 'running') ORDER BY id DESC LIMIT $2)
		ORDER BY id DESC`, deviceID, finished)
}

// ActiveTasks counts the queued and running tasks and job runs of a device.
func (s *Store) ActiveTasks(ctx context.Context, deviceID int64) (int, error) {
	var n int
	err := s.db.QueryRow(ctx, `SELECT (SELECT count(*) FROM device_tasks WHERE device_id=$1 AND status IN ('queued', 'running'))
		+ (SELECT count(*) FROM script_job_devices jd JOIN script_jobs j ON j.id=jd.job_id WHERE jd.device_id=$1 AND jd.status='pending' AND j.expires_at > $2)`,
		deviceID, s.now()).Scan(&n)
	return n, err
}

// ClaimTasks marks the oldest queued task of each given device as running
// when the device has none running, and returns them.
func (s *Store) ClaimTasks(ctx context.Context, devices []int64) ([]DeviceTask, error) {
	now := s.now()
	return s.tasks(ctx, `WITH c AS (
		SELECT DISTINCT ON (t.device_id) t.id FROM device_tasks t
		WHERE t.status='queued' AND t.expires_at > $2 AND t.device_id = ANY($1)
		  AND NOT EXISTS (SELECT 1 FROM device_tasks r WHERE r.device_id=t.device_id AND r.status='running' AND r.job_id IS NULL)
		ORDER BY t.device_id, t.id)
		UPDATE device_tasks x SET status='running', started_at=$2 FROM c WHERE x.id=c.id AND x.status='queued'
		RETURNING x.id, x.device_id, x.kind, x.title, x.title_args, x.args, x.status, x.created_by, x.created_at, x.started_at, x.finished_at, x.expires_at, x.result, x.result_args, x.link, x.job_id, x.run_id, x.token_id, x.note, x.approved_by, x.approved_at, x.data, x.policy_id`,
		devices, now)
}

// UserByName loads an account by its username (case does not count), e.g.
// the one that queued a task.
func (s *Store) UserByName(ctx context.Context, username string) (*User, error) {
	u, err := scanUser(s.db.QueryRow(ctx, `SELECT `+userCols+` FROM users WHERE lower(username)=lower($1)`, username))
	if err != nil {
		return nil, notFound(err)
	}
	return u, s.loadCustomers(ctx, u)
}

// FinishTask stores the outcome of a running task.
func (s *Store) FinishTask(ctx context.Context, id int64, status, result string, resultArgs []string, link string) error {
	// Text the database would refuse (broken UTF-8, NUL) must not leave the
	// task running for ever: it would hold up the device's next tasks.
	clean := func(s string) string { return strings.ReplaceAll(strings.ToValidUTF8(s, "?"), "\x00", "") }
	args := make([]string, len(resultArgs))
	for i, a := range resultArgs {
		args[i] = clean(a)
	}
	result, resultArgs = clean(result), args
	_, err := s.db.Exec(ctx, `UPDATE device_tasks SET status=$2, result=$3, result_args=$6, link=$4, finished_at=$5 WHERE id=$1 AND status='running'`,
		id, status, result, link, s.now(), nonNil(resultArgs))
	return err
}

// SetTaskRun links a task to its stored script run.
func (s *Store) SetTaskRun(ctx context.Context, taskID, runID int64) error {
	_, err := s.db.Exec(ctx, `UPDATE device_tasks SET run_id=$2 WHERE id=$1`, taskID, runID)
	return err
}

// CancelQueuedTask cancels a task that has not started; it reports whether
// the task was still queued.
func (s *Store) CancelQueuedTask(ctx context.Context, id int64, by string) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE device_tasks SET status='cancelled', result='cancelled by %s', result_args=ARRAY[$2::text], finished_at=$3 WHERE id=$1 AND status IN ('queued', 'pending_approval')`,
		id, by, s.now())
	return tag.RowsAffected() == 1, err
}

// ReleaseTask gives a running task back unrun: it expires in the next round,
// and with it the marks of a policy's restart, so that is decided again.
func (s *Store) ReleaseTask(ctx context.Context, id int64, result string) error {
	_, err := s.db.Exec(ctx, `UPDATE device_tasks SET status='queued', started_at=NULL, result=$2, result_args='{}', expires_at=$3 WHERE id=$1 AND status='running'`, id, result, s.now())
	return err
}

// CloseLostTasks fails the running tasks that started before the given time
// and that no runner works on (live): their result could not be stored, and
// as long as they count as running the device gets no more work.
func (s *Store) CloseLostTasks(ctx context.Context, live []int64, before time.Time, result string) (int64, error) {
	if live == nil {
		live = []int64{}
	}
	tag, err := s.db.Exec(ctx, `UPDATE device_tasks SET status='failed', result=$3, result_args='{}', finished_at=$4
		WHERE status='running' AND started_at < $2 AND id <> ALL($1)`, live, before, result, s.now())
	return tag.RowsAffected(), err
}

// PolicyRestart reports whether a restart a policy ordered for the device
// still waits or runs, or was given to it after since without the device
// having started again.
func (s *Store) PolicyRestart(ctx context.Context, deviceID int64, since time.Time) (bool, error) {
	var ok bool
	err := s.db.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM device_tasks t JOIN devices d ON d.id=t.device_id
		WHERE t.device_id=$1 AND t.kind='power' AND (t.policy_id IS NOT NULL OR t.created_by LIKE 'policy %')
		  AND (t.status='running' OR t.status='queued' AND t.expires_at > $3
			OR t.status='done' AND t.finished_at > $2 AND (d.boot_time IS NULL OR d.boot_time < t.finished_at)))`, deviceID, since, s.now()).Scan(&ok)
	return ok, err
}

// ExpireTasks ends queued tasks whose device did not come online in time;
// failRunning (server start) also ends tasks that were in flight.
func (s *Store) ExpireTasks(ctx context.Context, failRunning bool) error {
	now := s.now()
	// A forced restart of a policy that never ran must not count as one: its
	// newest mark goes (the marks of a request are restart1, restart2), and
	// the mark of its day; so does the mark of a restart that made up for a
	// missed window.
	if _, err := s.db.Exec(ctx, `WITH e AS (
		UPDATE device_tasks SET status='expired', finished_at=$1 WHERE status IN ('queued', 'pending_approval') AND expires_at <= $1
		RETURNING device_id, kind, created_by), r AS (SELECT DISTINCT device_id FROM e WHERE kind='power' AND created_by LIKE 'policy %')
		DELETE FROM policy_marks m USING (
			(SELECT DISTINCT ON (r.device_id) p.key FROM r JOIN policy_marks p ON p.key IN ('restart1:' || r.device_id, 'restart2:' || r.device_id)
			ORDER BY r.device_id, p.marked_at DESC, p.key DESC)
			UNION ALL SELECT 'restart:' || r.device_id FROM r
			UNION ALL SELECT 'restartlate:' || r.device_id FROM r) x WHERE m.key=x.key`, now); err != nil {
		return err
	}
	// Nobody has to decide about requests of a token that is gone.
	if _, err := s.db.Exec(ctx, `UPDATE device_tasks t SET status='expired', result=$2, finished_at=$1
		WHERE status='pending_approval' AND NOT EXISTS (SELECT 1 FROM api_tokens a WHERE a.id=t.token_id)`, now, TokenGoneText); err != nil {
		return err
	}
	if failRunning {
		_, err := s.db.Exec(ctx, `UPDATE device_tasks SET status='failed', result='the server restarted during the task', finished_at=$1 WHERE status='running'`, now)
		return err
	}
	return nil
}

// PendingJobRun is a job that waits for a device.
type PendingJobRun struct {
	JobID     int64
	Name      string
	Shell     string
	CreatedBy string
	CreatedAt time.Time
	ExpiresAt time.Time
}

// PendingJobRuns lists the jobs that wait for a device.
func (s *Store) PendingJobRuns(ctx context.Context, deviceID int64) ([]PendingJobRun, error) {
	rows, err := s.db.Query(ctx, `SELECT j.id, j.name, j.shell, j.created_by, j.created_at, j.expires_at FROM script_job_devices jd JOIN script_jobs j ON j.id=jd.job_id
		WHERE jd.device_id=$1 AND jd.status='pending' AND j.expires_at > $2 ORDER BY j.id`, deviceID, s.now())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []PendingJobRun
	for rows.Next() {
		var p PendingJobRun
		if err := rows.Scan(&p.JobID, &p.Name, &p.Shell, &p.CreatedBy, &p.CreatedAt, &p.ExpiresAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// CancelJobRun cancels a waiting device of a job; it reports whether it
// was still waiting.
func (s *Store) CancelJobRun(ctx context.Context, jobID, deviceID int64) (bool, error) {
	tag, err := s.db.Exec(ctx, `UPDATE script_job_devices SET status='cancelled', updated_at=$3 WHERE job_id=$1 AND device_id=$2 AND status='pending'`,
		jobID, deviceID, s.now())
	return tag.RowsAffected() == 1, err
}

// AccountResetText is the result of work that was cancelled with its creator.
const AccountResetText = "cancelled: an administrator reset or disabled the account that started it"

// cancelWorkOf cancels what a user queued, also through API tokens, and
// what has not started yet (schedules and policies are not of a user).
func cancelWorkOf(ctx context.Context, tx pgx.Tx, userID int64, now time.Time) error {
	// created_by is `alice` or `alice (API token "name")`.
	const mine = `(lower(created_by)=lower(u.username) OR starts_with(lower(created_by), lower(u.username) || ' (api token '))`
	if _, err := tx.Exec(ctx, `UPDATE device_tasks SET status='cancelled', result=$2, result_args='{}', finished_at=$3 FROM users u
		WHERE u.id=$1 AND status IN ('queued', 'pending_approval') AND `+mine, userID, AccountResetText, now); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE script_job_devices jd SET status='cancelled', updated_at=$2 FROM script_jobs j, users u
		WHERE u.id=$1 AND jd.job_id=j.id AND jd.status='pending' AND j.schedule_id IS NULL AND `+mine, userID, now)
	return err
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
