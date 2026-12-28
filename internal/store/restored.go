package store

import "strings"

// SettingRestored holds the state of a restored console: held_since while
// its automatic work waits for an administrator, resumed_at from then on
// (time slots before it are not made up).
const SettingRestored = "restored"

// afterRestoreSQL cancels what waited to run in a database that was put back
// and ends its sessions: it may have run since, and sessions ended since
// would work again. It runs on the schema of any version.
func afterRestoreSQL(why string) string {
	return strings.ReplaceAll(`DO $do$ BEGIN
	IF to_regclass('public.device_tasks') IS NOT NULL AND to_regclass('public.policy_marks') IS NOT NULL THEN
		-- The work of policies that did not run is decided again (ExpireTasks).
		DELETE FROM policy_marks m USING device_tasks t WHERE t.status='queued' AND t.created_by LIKE 'policy %' AND (
			t.kind='apps.update' AND m.key='apps:' || t.device_id
			OR t.kind='power' AND (m.key IN ('restart:' || t.device_id, 'restartlate:' || t.device_id)
				OR m.key=(SELECT p.key FROM policy_marks p WHERE p.key IN ('restart1:' || t.device_id, 'restart2:' || t.device_id) ORDER BY p.marked_at DESC, p.key DESC LIMIT 1)));
	END IF;
	IF to_regclass('public.device_tasks') IS NOT NULL THEN
		UPDATE device_tasks SET status='cancelled', result='cancelled: the console was WHY', result_args='{}', finished_at=now()
			WHERE status IN ('queued', 'pending_approval');
		UPDATE script_job_devices SET status='cancelled', updated_at=now() WHERE status='pending';
	ELSIF to_regclass('public.script_job_devices') IS NOT NULL THEN
		UPDATE script_job_devices SET status='expired', updated_at=now() WHERE status='pending';
	END IF;
	IF to_regclass('public.lan_passages') IS NOT NULL THEN
		UPDATE lan_passages SET status='ended', ended_at=now(), end_reason='the console was WHY' WHERE status IN ('pending_approval', 'open');
	END IF;
	DELETE FROM sessions;
END $do$;`, "WHY", why)
}

// AfterRollbackSQL is what the helper runs after it put the database back
// that was saved before an update. The console goes on by itself.
var AfterRollbackSQL = afterRestoreSQL("put back to its state before an update") + `
	INSERT INTO settings(key, value) VALUES('` + SettingRestored + `', jsonb_build_object('resumed_at', now()))
	ON CONFLICT (key) DO UPDATE SET value=settings.value || EXCLUDED.value;`
