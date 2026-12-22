-- The API token that queued a task or job (NULL: queued in the console or
-- by the server). No foreign key: the ID stays when the token is deleted,
-- and work of a deleted token no longer runs.
ALTER TABLE device_tasks ADD COLUMN token_id bigint;
ALTER TABLE script_jobs ADD COLUMN token_id bigint;
