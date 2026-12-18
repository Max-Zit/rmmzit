-- The script run of a task (a script typed in the console or sent through
-- the API, or a job run), so the API can hand out its output.
ALTER TABLE device_tasks ADD COLUMN run_id bigint NULL REFERENCES script_runs(id) ON DELETE SET NULL;
